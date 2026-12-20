//! R24-F80: Autonomous Natural-Language AI Execution.
//!
//! Real ACID LMDB-backed store (`heed 0.23.0`) for tenant-scoped autonomous
//! execution plans produced by a deterministic MCP planner. Enforces:
//! - Mandatory JWT tenant isolation (`jwt_tenant_isolation_enforced == true`)
//! - Hard embedding budget caps (`estimated_cost_usd <= max_embed_usd`)
//! - P99 latency SLA guardrails (`p99_latency_ms_sla > 0`)
//! - Human-in-the-loop (HITL) approval prior to executing ranking/schema swaps
//! - Instant atomic rollback support (permitted even during degraded mode)
//! - Optimistic concurrency control, idempotent creation, per-tenant degraded
//!   mode gating, and immutable CloudEvents 1.0 audit records.

use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use heed::{types::Str, CommitOrAbort, Database, Env, EnvOpenOptions, WithoutTls};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub const FEATURE_ID: &str = "R24-F80";
pub const EVENT_SOURCE: &str = "granola://nl-ai-exec/r24-f80";
pub const SCHEMA_VERSION: &str = "v1";

const DB_PLANS: &str = "plans";
const DB_IDEMPOTENCY: &str = "idempotency";
const DB_DEGRADED: &str = "degraded";
const DB_EVENTS: &str = "events";
const DB_META: &str = "meta";
const META_SCHEMA_VERSION_KEY: &str = "schema_version";

const MAX_MAP_SIZE: usize = 64 * 1024 * 1024;
const MAX_DBS: u32 = 8;

const TOOL_CONFIGURE_HYBRID_INDEX: &str = "configure_hybrid_index";
const TOOL_INGEST_AND_EMBED_BATCH: &str = "ingest_and_embed_batch";
const TOOL_QUERY_HYBRID_RAG_CHAT: &str = "query_hybrid_rag_chat";
const TOOL_MINT_JWT_TENANT_TOKEN: &str = "mint_jwt_tenant_token";
const TOOL_TUNE_RANKING_AND_SYNONYMS: &str = "tune_ranking_and_synonyms";

pub const ALLOWED_MCP_TOOLS: &[&str] = &[
    TOOL_CONFIGURE_HYBRID_INDEX,
    TOOL_INGEST_AND_EMBED_BATCH,
    TOOL_QUERY_HYBRID_RAG_CHAT,
    TOOL_MINT_JWT_TENANT_TOKEN,
    TOOL_TUNE_RANKING_AND_SYNONYMS,
];

#[derive(Debug, Error)]
pub enum NlAiExecError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("version conflict: expected {expected}, actual {actual}")]
    VersionConflict { expected: u64, actual: u64 },
    #[error("human approval required before execution: {0}")]
    ApprovalRequired(String),
    #[error("budget exceeded: estimated {estimated:.4} USD exceeds max {max:.4} USD")]
    BudgetExceeded { estimated: f64, max: f64 },
    #[error("degraded mode active for tenant: {0}")]
    DegradedMode(String),
    #[error("storage error: {0}")]
    Storage(String),
    #[error("serialization error: {0}")]
    Serialization(String),
}

impl From<heed::Error> for NlAiExecError {
    fn from(err: heed::Error) -> Self {
        Self::Storage(err.to_string())
    }
}

impl From<serde_json::Error> for NlAiExecError {
    fn from(err: serde_json::Error) -> Self {
        Self::Serialization(err.to_string())
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionStatus {
    PendingApproval,
    Approved,
    Executed,
    RolledBack,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ExecutionStep {
    pub tool_name: String,
    pub deterministic: bool,
    pub summary: String,
    pub estimated_cost_usd: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ExecutionPlan {
    pub id: String,
    pub tenant_id: String,
    pub goal: String,
    pub mcp_tools: Vec<String>,
    pub steps: Vec<ExecutionStep>,
    pub estimated_cost_usd: f64,
    pub max_embed_usd: f64,
    pub p99_latency_ms_sla: u32,
    pub jwt_tenant_isolation_enforced: bool,
    pub status: ExecutionStatus,
    pub approved_by: Option<String>,
    pub plan_sha256: String,
    pub version: u64,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateExecutionPlanRequest {
    pub goal: String,
    pub max_embed_usd: f64,
    pub p99_latency_ms_sla: u32,
    pub jwt_tenant_isolation_enforced: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpdateExecutionPlanRequest {
    pub expected_version: u64,
    pub goal: Option<String>,
    pub max_embed_usd: Option<f64>,
    pub p99_latency_ms_sla: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovePlanRequest {
    pub expected_version: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CloudEventRecord {
    pub specversion: String,
    pub id: String,
    pub source: String,
    pub event_type: String,
    pub subject: String,
    pub tenant_id: String,
    pub time_ms: u64,
    pub data: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct IdempotencyRecord {
    plan_id: String,
    request_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DegradedRecord {
    enabled: bool,
    updated_at_ms: u64,
}

pub struct NlAiExecStore {
    env: Env<WithoutTls>,
    plans: Database<'static, Str, Str>,
    idempotency: Database<'static, Str, Str>,
    degraded: Database<'static, Str, Str>,
    events: Database<'static, Str, Str>,
    meta: Database<'static, Str, Str>,
}

impl NlAiExecStore {
    pub fn open(path: &Path) -> Result<Self, NlAiExecError> {
        fs::create_dir_all(path).map_err(|e| NlAiExecError::Storage(e.to_string()))?;

        let env = unsafe {
            EnvOpenOptions::new()
                .read_txn_without_tls()
                .map_size(MAX_MAP_SIZE)
                .max_dbs(MAX_DBS)
                .open(path)?
        };

        let wtxn = env.write_txn()?;
        let CommitOrAbort::Commit((plans, idempotency, degraded, events, meta)) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, heed::Error> {
                let plans = dbo.create_database::<Str, Str>(wtxn, Some(DB_PLANS))?;
                let idempotency = dbo.create_database::<Str, Str>(wtxn, Some(DB_IDEMPOTENCY))?;
                let degraded = dbo.create_database::<Str, Str>(wtxn, Some(DB_DEGRADED))?;
                let events = dbo.create_database::<Str, Str>(wtxn, Some(DB_EVENTS))?;
                let meta = dbo.create_database::<Str, Str>(wtxn, Some(DB_META))?;
                Ok(CommitOrAbort::<_, ()>::Commit((plans, idempotency, degraded, events, meta)))
            })
            .map_err(|e| NlAiExecError::Storage(format!("lmdb init failed: {e:?}")))?
        else {
            return Err(NlAiExecError::Storage("aborted db init".to_string()));
        };

        let mut wtxn = env.write_txn()?;
        match meta.get(&wtxn, META_SCHEMA_VERSION_KEY)? {
            Some(existing) if existing != SCHEMA_VERSION => {
                return Err(NlAiExecError::Storage(format!(
                    "incompatible schema version: expected {SCHEMA_VERSION}, found {existing}"
                )));
            }
            Some(_) => {}
            None => {
                meta.put(&mut wtxn, META_SCHEMA_VERSION_KEY, SCHEMA_VERSION)?;
            }
        }
        wtxn.commit()?;

        Ok(Self { env, plans, idempotency, degraded, events, meta })
    }

    pub fn schema_version(&self) -> Result<String, NlAiExecError> {
        let rtxn = self.env.read_txn()?;
        let version = self
            .meta
            .get(&rtxn, META_SCHEMA_VERSION_KEY)?
            .ok_or_else(|| NlAiExecError::Storage("missing schema_version metadata".to_string()))?;
        Ok(version.to_string())
    }

    pub fn create_plan(
        &self,
        tenant_id: &str,
        actor: &str,
        idempotency_key: Option<&str>,
        req: CreateExecutionPlanRequest,
    ) -> Result<(ExecutionPlan, bool), NlAiExecError> {
        let tenant = validate_non_empty("tenant_id", tenant_id)?;
        let actor = validate_non_empty("actor", actor)?;
        validate_goal(&req.goal)?;
        validate_budget(req.max_embed_usd)?;
        validate_latency_sla(req.p99_latency_ms_sla)?;
        if !req.jwt_tenant_isolation_enforced {
            return Err(NlAiExecError::Validation(
                "jwt_tenant_isolation_enforced must be true".to_string(),
            ));
        }

        let request_hash = compute_request_hash(&req)?;
        let mut wtxn = self.env.write_txn()?;
        self.ensure_not_degraded(&wtxn, tenant)?;

        if let Some(raw_key) = idempotency_key {
            let idem_key = validate_non_empty("idempotency_key", raw_key)?;
            let composite_idem = composite_key(tenant, idem_key);
            if let Some(existing_json) = self.idempotency.get(&wtxn, &composite_idem)? {
                let record: IdempotencyRecord = serde_json::from_str(existing_json)?;
                if record.request_hash != request_hash {
                    return Err(NlAiExecError::Validation(
                        "idempotency key reused with a different request payload".to_string(),
                    ));
                }
                let plan_key = composite_key(tenant, &record.plan_id);
                let plan_json = self.plans.get(&wtxn, &plan_key)?.ok_or_else(|| {
                    NlAiExecError::NotFound(format!("plan '{}' not found", record.plan_id))
                })?;
                let existing_plan: ExecutionPlan = serde_json::from_str(plan_json)?;
                return Ok((existing_plan, true));
            }
        }

        let goal = req.goal.trim().to_string();
        let (mcp_tools, steps, estimated_cost_usd) = build_deterministic_plan(&goal);
        if estimated_cost_usd > req.max_embed_usd {
            return Err(NlAiExecError::BudgetExceeded {
                estimated: estimated_cost_usd,
                max: req.max_embed_usd,
            });
        }

        let now_ms = current_time_ms();
        let id = Uuid::new_v4().to_string();
        let plan_sha256 = compute_plan_sha256(
            tenant,
            &goal,
            &mcp_tools,
            &steps,
            req.max_embed_usd,
            req.p99_latency_ms_sla,
            req.jwt_tenant_isolation_enforced,
        )?;

        let plan = ExecutionPlan {
            id: id.clone(),
            tenant_id: tenant.to_string(),
            goal,
            mcp_tools,
            steps,
            estimated_cost_usd,
            max_embed_usd: req.max_embed_usd,
            p99_latency_ms_sla: req.p99_latency_ms_sla,
            jwt_tenant_isolation_enforced: req.jwt_tenant_isolation_enforced,
            status: ExecutionStatus::PendingApproval,
            approved_by: None,
            plan_sha256,
            version: 1,
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
        };

        let plan_key = composite_key(tenant, &id);
        let plan_json = serde_json::to_string(&plan)?;
        self.plans.put(&mut wtxn, &plan_key, &plan_json)?;

        if let Some(raw_key) = idempotency_key {
            let idem_key = raw_key.trim();
            let composite_idem = composite_key(tenant, idem_key);
            let record = IdempotencyRecord { plan_id: id.clone(), request_hash };
            self.idempotency.put(&mut wtxn, &composite_idem, &serde_json::to_string(&record)?)?;
        }

        self.emit_event(
            &mut wtxn,
            tenant,
            "plan.created",
            &id,
            now_ms,
            serde_json::json!({
                "actor": actor,
                "version": plan.version,
                "status": plan.status,
                "estimated_cost_usd": plan.estimated_cost_usd,
                "max_embed_usd": plan.max_embed_usd,
                "plan_sha256": plan.plan_sha256,
                "mcp_tools": plan.mcp_tools,
            }),
        )?;

        wtxn.commit()?;
        Ok((plan, false))
    }

    pub fn list_plans(&self, tenant_id: &str) -> Result<Vec<ExecutionPlan>, NlAiExecError> {
        let tenant = validate_non_empty("tenant_id", tenant_id)?;
        let prefix = format!("{tenant}::");
        let rtxn = self.env.read_txn()?;
        let mut results = Vec::new();
        for entry in self.plans.prefix_iter(&rtxn, &prefix)? {
            let (_key, val) = entry?;
            let plan: ExecutionPlan = serde_json::from_str(val)?;
            results.push(plan);
        }
        Ok(results)
    }

    pub fn get_plan(&self, tenant_id: &str, id: &str) -> Result<ExecutionPlan, NlAiExecError> {
        let tenant = validate_non_empty("tenant_id", tenant_id)?;
        let plan_id = validate_non_empty("id", id)?;
        let key = composite_key(tenant, plan_id);
        let rtxn = self.env.read_txn()?;
        let raw = self
            .plans
            .get(&rtxn, &key)?
            .ok_or_else(|| NlAiExecError::NotFound(format!("plan '{plan_id}' not found")))?;
        Ok(serde_json::from_str(raw)?)
    }

    pub fn update_plan(
        &self,
        tenant_id: &str,
        actor: &str,
        id: &str,
        req: UpdateExecutionPlanRequest,
    ) -> Result<ExecutionPlan, NlAiExecError> {
        let tenant = validate_non_empty("tenant_id", tenant_id)?;
        let actor = validate_non_empty("actor", actor)?;
        let plan_id = validate_non_empty("id", id)?;
        let key = composite_key(tenant, plan_id);

        let mut wtxn = self.env.write_txn()?;
        self.ensure_not_degraded(&wtxn, tenant)?;

        let raw = self
            .plans
            .get(&wtxn, &key)?
            .ok_or_else(|| NlAiExecError::NotFound(format!("plan '{plan_id}' not found")))?;
        let mut plan: ExecutionPlan = serde_json::from_str(raw)?;

        if plan.version != req.expected_version {
            return Err(NlAiExecError::VersionConflict {
                expected: req.expected_version,
                actual: plan.version,
            });
        }

        if plan.status == ExecutionStatus::Executed {
            return Err(NlAiExecError::Validation(
                "cannot update an executed plan; rollback or create a new plan".to_string(),
            ));
        }

        if let Some(goal) = req.goal {
            validate_goal(&goal)?;
            plan.goal = goal.trim().to_string();
        }
        if let Some(max_embed_usd) = req.max_embed_usd {
            validate_budget(max_embed_usd)?;
            plan.max_embed_usd = max_embed_usd;
        }
        if let Some(p99_latency_ms_sla) = req.p99_latency_ms_sla {
            validate_latency_sla(p99_latency_ms_sla)?;
            plan.p99_latency_ms_sla = p99_latency_ms_sla;
        }

        let (mcp_tools, steps, estimated_cost_usd) = build_deterministic_plan(&plan.goal);
        if estimated_cost_usd > plan.max_embed_usd {
            return Err(NlAiExecError::BudgetExceeded {
                estimated: estimated_cost_usd,
                max: plan.max_embed_usd,
            });
        }

        let now_ms = current_time_ms();
        plan.mcp_tools = mcp_tools;
        plan.steps = steps;
        plan.estimated_cost_usd = estimated_cost_usd;
        plan.status = ExecutionStatus::PendingApproval;
        plan.approved_by = None;
        plan.plan_sha256 = compute_plan_sha256(
            tenant,
            &plan.goal,
            &plan.mcp_tools,
            &plan.steps,
            plan.max_embed_usd,
            plan.p99_latency_ms_sla,
            plan.jwt_tenant_isolation_enforced,
        )?;
        plan.version += 1;
        plan.updated_at_ms = now_ms;

        self.plans.put(&mut wtxn, &key, &serde_json::to_string(&plan)?)?;

        self.emit_event(
            &mut wtxn,
            tenant,
            "plan.updated",
            plan_id,
            now_ms,
            serde_json::json!({
                "actor": actor,
                "version": plan.version,
                "status": plan.status,
                "estimated_cost_usd": plan.estimated_cost_usd,
                "max_embed_usd": plan.max_embed_usd,
                "plan_sha256": plan.plan_sha256,
            }),
        )?;

        wtxn.commit()?;
        Ok(plan)
    }

    pub fn approve_plan(
        &self,
        tenant_id: &str,
        actor: &str,
        id: &str,
        req: ApprovePlanRequest,
    ) -> Result<ExecutionPlan, NlAiExecError> {
        let tenant = validate_non_empty("tenant_id", tenant_id)?;
        let actor = validate_non_empty("actor", actor)?;
        let plan_id = validate_non_empty("id", id)?;
        let key = composite_key(tenant, plan_id);

        let mut wtxn = self.env.write_txn()?;
        self.ensure_not_degraded(&wtxn, tenant)?;

        let raw = self
            .plans
            .get(&wtxn, &key)?
            .ok_or_else(|| NlAiExecError::NotFound(format!("plan '{plan_id}' not found")))?;
        let mut plan: ExecutionPlan = serde_json::from_str(raw)?;

        if plan.version != req.expected_version {
            return Err(NlAiExecError::VersionConflict {
                expected: req.expected_version,
                actual: plan.version,
            });
        }

        if plan.status != ExecutionStatus::PendingApproval {
            return Err(NlAiExecError::Validation(format!(
                "plan '{plan_id}' cannot be approved from status {:?}",
                plan.status
            )));
        }

        let now_ms = current_time_ms();
        plan.status = ExecutionStatus::Approved;
        plan.approved_by = Some(actor.to_string());
        plan.version += 1;
        plan.updated_at_ms = now_ms;

        self.plans.put(&mut wtxn, &key, &serde_json::to_string(&plan)?)?;

        self.emit_event(
            &mut wtxn,
            tenant,
            "plan.approved",
            plan_id,
            now_ms,
            serde_json::json!({
                "actor": actor,
                "approved_by": actor,
                "version": plan.version,
                "status": plan.status,
                "plan_sha256": plan.plan_sha256,
            }),
        )?;

        wtxn.commit()?;
        Ok(plan)
    }

    pub fn execute_plan(
        &self,
        tenant_id: &str,
        actor: &str,
        id: &str,
    ) -> Result<ExecutionPlan, NlAiExecError> {
        let tenant = validate_non_empty("tenant_id", tenant_id)?;
        let actor = validate_non_empty("actor", actor)?;
        let plan_id = validate_non_empty("id", id)?;
        let key = composite_key(tenant, plan_id);

        let mut wtxn = self.env.write_txn()?;
        self.ensure_not_degraded(&wtxn, tenant)?;

        let raw = self
            .plans
            .get(&wtxn, &key)?
            .ok_or_else(|| NlAiExecError::NotFound(format!("plan '{plan_id}' not found")))?;
        let mut plan: ExecutionPlan = serde_json::from_str(raw)?;

        if plan.status != ExecutionStatus::Approved {
            return Err(NlAiExecError::ApprovalRequired(format!(
                "plan '{plan_id}' must be approved before execution (current status: {:?})",
                plan.status
            )));
        }

        if !plan.jwt_tenant_isolation_enforced {
            return Err(NlAiExecError::Validation(
                "jwt_tenant_isolation_enforced must be true".to_string(),
            ));
        }

        if plan.estimated_cost_usd > plan.max_embed_usd {
            return Err(NlAiExecError::BudgetExceeded {
                estimated: plan.estimated_cost_usd,
                max: plan.max_embed_usd,
            });
        }

        let now_ms = current_time_ms();
        plan.status = ExecutionStatus::Executed;
        plan.version += 1;
        plan.updated_at_ms = now_ms;

        self.plans.put(&mut wtxn, &key, &serde_json::to_string(&plan)?)?;

        self.emit_event(
            &mut wtxn,
            tenant,
            "plan.executed",
            plan_id,
            now_ms,
            serde_json::json!({
                "actor": actor,
                "approved_by": plan.approved_by,
                "version": plan.version,
                "status": plan.status,
                "estimated_cost_usd": plan.estimated_cost_usd,
                "mcp_tools": plan.mcp_tools,
            }),
        )?;

        wtxn.commit()?;
        Ok(plan)
    }

    pub fn rollback_plan(
        &self,
        tenant_id: &str,
        actor: &str,
        id: &str,
    ) -> Result<ExecutionPlan, NlAiExecError> {
        let tenant = validate_non_empty("tenant_id", tenant_id)?;
        let actor = validate_non_empty("actor", actor)?;
        let plan_id = validate_non_empty("id", id)?;
        let key = composite_key(tenant, plan_id);

        let mut wtxn = self.env.write_txn()?;
        let raw = self
            .plans
            .get(&wtxn, &key)?
            .ok_or_else(|| NlAiExecError::NotFound(format!("plan '{plan_id}' not found")))?;
        let mut plan: ExecutionPlan = serde_json::from_str(raw)?;

        match plan.status {
            ExecutionStatus::Executed | ExecutionStatus::Approved => {}
            ExecutionStatus::RolledBack => {
                return Err(NlAiExecError::Validation(format!(
                    "plan '{plan_id}' is already rolled back"
                )));
            }
            ExecutionStatus::PendingApproval => {
                return Err(NlAiExecError::Validation(format!(
                    "plan '{plan_id}' cannot be rolled back before approval or execution"
                )));
            }
        }

        let previous_status = plan.status;
        let now_ms = current_time_ms();
        plan.status = ExecutionStatus::RolledBack;
        plan.version += 1;
        plan.updated_at_ms = now_ms;

        self.plans.put(&mut wtxn, &key, &serde_json::to_string(&plan)?)?;

        self.emit_event(
            &mut wtxn,
            tenant,
            "plan.rolled_back",
            plan_id,
            now_ms,
            serde_json::json!({
                "actor": actor,
                "previous_status": previous_status,
                "version": plan.version,
                "status": plan.status,
            }),
        )?;

        wtxn.commit()?;
        Ok(plan)
    }

    pub fn delete_plan(
        &self,
        tenant_id: &str,
        actor: &str,
        id: &str,
    ) -> Result<bool, NlAiExecError> {
        let tenant = validate_non_empty("tenant_id", tenant_id)?;
        let actor = validate_non_empty("actor", actor)?;
        let plan_id = validate_non_empty("id", id)?;
        let key = composite_key(tenant, plan_id);

        let mut wtxn = self.env.write_txn()?;
        let deleted = self.plans.delete(&mut wtxn, &key)?;
        if deleted {
            let now_ms = current_time_ms();
            self.emit_event(
                &mut wtxn,
                tenant,
                "plan.deleted",
                plan_id,
                now_ms,
                serde_json::json!({ "actor": actor }),
            )?;
        }
        wtxn.commit()?;
        Ok(deleted)
    }

    pub fn set_degraded_mode(
        &self,
        tenant_id: &str,
        actor: &str,
        enabled: bool,
    ) -> Result<bool, NlAiExecError> {
        let tenant = validate_non_empty("tenant_id", tenant_id)?;
        let actor = validate_non_empty("actor", actor)?;
        let now_ms = current_time_ms();
        let record = DegradedRecord { enabled, updated_at_ms: now_ms };

        let mut wtxn = self.env.write_txn()?;
        self.degraded.put(&mut wtxn, tenant, &serde_json::to_string(&record)?)?;

        self.emit_event(
            &mut wtxn,
            tenant,
            "tenant.degraded_mode_changed",
            tenant,
            now_ms,
            serde_json::json!({
                "actor": actor,
                "enabled": enabled,
            }),
        )?;

        wtxn.commit()?;
        Ok(enabled)
    }

    pub fn is_degraded(&self, tenant_id: &str) -> Result<bool, NlAiExecError> {
        let tenant = validate_non_empty("tenant_id", tenant_id)?;
        let rtxn = self.env.read_txn()?;
        match self.degraded.get(&rtxn, tenant)? {
            Some(raw) => {
                let record: DegradedRecord = serde_json::from_str(raw)?;
                Ok(record.enabled)
            }
            None => Ok(false),
        }
    }

    pub fn list_events(&self, tenant_id: &str) -> Result<Vec<CloudEventRecord>, NlAiExecError> {
        let tenant = validate_non_empty("tenant_id", tenant_id)?;
        let prefix = format!("{tenant}::");
        let rtxn = self.env.read_txn()?;
        let mut events = Vec::new();
        for entry in self.events.prefix_iter(&rtxn, &prefix)? {
            let (_key, val) = entry?;
            let event: CloudEventRecord = serde_json::from_str(val)?;
            events.push(event);
        }
        Ok(events)
    }

    fn ensure_not_degraded(
        &self,
        txn: &heed::RwTxn<'_>,
        tenant_id: &str,
    ) -> Result<(), NlAiExecError> {
        if let Some(raw) = self.degraded.get(txn, tenant_id)? {
            let record: DegradedRecord = serde_json::from_str(raw)?;
            if record.enabled {
                return Err(NlAiExecError::DegradedMode(tenant_id.to_string()));
            }
        }
        Ok(())
    }

    fn emit_event(
        &self,
        wtxn: &mut heed::RwTxn<'_>,
        tenant_id: &str,
        event_type: &str,
        subject: &str,
        time_ms: u64,
        data: serde_json::Value,
    ) -> Result<(), NlAiExecError> {
        let event_id = Uuid::new_v4().to_string();
        let event = CloudEventRecord {
            specversion: "1.0".to_string(),
            id: event_id.clone(),
            source: EVENT_SOURCE.to_string(),
            event_type: event_type.to_string(),
            subject: subject.to_string(),
            tenant_id: tenant_id.to_string(),
            time_ms,
            data,
        };
        let key = format!("{tenant_id}::{time_ms:020}::{event_id}");
        self.events.put(wtxn, &key, &serde_json::to_string(&event)?)?;
        Ok(())
    }
}

/// Deterministic keyword-based MCP planner mapping natural-language goals
/// onto allowlisted tools with fixed per-step cost estimates.
fn build_deterministic_plan(goal: &str) -> (Vec<String>, Vec<ExecutionStep>, f64) {
    let lower = goal.to_lowercase();
    let mut steps = Vec::new();

    if contains_any(&lower, &["jwt", "token", "tenant", "isolation", "auth", "acl", "rbac"]) {
        steps.push(ExecutionStep {
            tool_name: TOOL_MINT_JWT_TENANT_TOKEN.to_string(),
            deterministic: true,
            summary: "Mint tenant-scoped JWT token enforcing strict isolation".to_string(),
            estimated_cost_usd: 0.01,
        });
    }

    if contains_any(&lower, &["index", "schema", "hybrid", "vector", "bm25", "swap", "configure"]) {
        steps.push(ExecutionStep {
            tool_name: TOOL_CONFIGURE_HYBRID_INDEX.to_string(),
            deterministic: true,
            summary: "Configure hybrid lexical + vector index settings".to_string(),
            estimated_cost_usd: 0.05,
        });
    }

    if contains_any(&lower, &["ingest", "embed", "batch", "import", "load", "upload", "documents"])
    {
        steps.push(ExecutionStep {
            tool_name: TOOL_INGEST_AND_EMBED_BATCH.to_string(),
            deterministic: true,
            summary: "Ingest documents and compute batch embeddings within budget".to_string(),
            estimated_cost_usd: 0.25,
        });
    }

    if contains_any(
        &lower,
        &["rank", "ranking", "synonym", "synonyms", "relevance", "tune", "boost"],
    ) {
        steps.push(ExecutionStep {
            tool_name: TOOL_TUNE_RANKING_AND_SYNONYMS.to_string(),
            deterministic: true,
            summary: "Tune ranking rules and synonym mappings with rollback snapshot".to_string(),
            estimated_cost_usd: 0.04,
        });
    }

    if contains_any(&lower, &["query", "search", "rag", "chat", "ask", "answer", "retrieve"]) {
        steps.push(ExecutionStep {
            tool_name: TOOL_QUERY_HYBRID_RAG_CHAT.to_string(),
            deterministic: true,
            summary: "Execute grounded hybrid RAG query verification".to_string(),
            estimated_cost_usd: 0.03,
        });
    }

    // Default safe deterministic baseline when no specific keywords matched.
    if steps.is_empty() {
        steps.push(ExecutionStep {
            tool_name: TOOL_MINT_JWT_TENANT_TOKEN.to_string(),
            deterministic: true,
            summary: "Mint tenant-scoped JWT token enforcing strict isolation".to_string(),
            estimated_cost_usd: 0.01,
        });
        steps.push(ExecutionStep {
            tool_name: TOOL_QUERY_HYBRID_RAG_CHAT.to_string(),
            deterministic: true,
            summary: "Execute grounded hybrid RAG query verification".to_string(),
            estimated_cost_usd: 0.03,
        });
    }

    let mcp_tools: Vec<String> = steps.iter().map(|s| s.tool_name.clone()).collect();
    let total_cost: f64 = steps.iter().map(|s| s.estimated_cost_usd).sum();
    let rounded_cost = (total_cost * 10_000.0).round() / 10_000.0;
    (mcp_tools, steps, rounded_cost)
}

fn contains_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|needle| haystack.contains(needle))
}

fn validate_non_empty<'a>(field: &str, value: &'a str) -> Result<&'a str, NlAiExecError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(NlAiExecError::Validation(format!("{field} cannot be empty")));
    }
    if trimmed.contains("::") {
        return Err(NlAiExecError::Validation(format!("{field} cannot contain '::'")));
    }
    Ok(trimmed)
}

fn validate_goal(goal: &str) -> Result<(), NlAiExecError> {
    let trimmed = goal.trim();
    if trimmed.is_empty() {
        return Err(NlAiExecError::Validation("goal cannot be empty".to_string()));
    }
    Ok(())
}

fn validate_budget(max_embed_usd: f64) -> Result<(), NlAiExecError> {
    if !max_embed_usd.is_finite() || max_embed_usd < 0.0 {
        return Err(NlAiExecError::Validation(
            "max_embed_usd must be a finite non-negative number".to_string(),
        ));
    }
    Ok(())
}

fn validate_latency_sla(p99_latency_ms_sla: u32) -> Result<(), NlAiExecError> {
    if p99_latency_ms_sla == 0 {
        return Err(NlAiExecError::Validation(
            "p99_latency_ms_sla must be greater than zero".to_string(),
        ));
    }
    Ok(())
}

fn composite_key(tenant_id: &str, id: &str) -> String {
    format!("{tenant_id}::{id}")
}

fn current_time_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

fn compute_request_hash(req: &CreateExecutionPlanRequest) -> Result<String, NlAiExecError> {
    let payload = serde_json::to_vec(req)?;
    let mut hasher = Sha256::new();
    hasher.update(payload);
    Ok(hex::encode(hasher.finalize()))
}

fn compute_plan_sha256(
    tenant_id: &str,
    goal: &str,
    mcp_tools: &[String],
    steps: &[ExecutionStep],
    max_embed_usd: f64,
    p99_latency_ms_sla: u32,
    jwt_tenant_isolation_enforced: bool,
) -> Result<String, NlAiExecError> {
    let canonical = serde_json::json!({
        "tenant_id": tenant_id,
        "goal": goal,
        "mcp_tools": mcp_tools,
        "steps": steps,
        "max_embed_usd": max_embed_usd,
        "p99_latency_ms_sla": p99_latency_ms_sla,
        "jwt_tenant_isolation_enforced": jwt_tenant_isolation_enforced,
    });
    let bytes = serde_json::to_vec(&canonical)?;
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    Ok(hex::encode(hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn open_temp_store() -> (tempfile::TempDir, NlAiExecStore) {
        let dir = tempdir().expect("create tempdir");
        let store = NlAiExecStore::open(dir.path()).expect("open store");
        (dir, store)
    }

    fn sample_req(goal: &str, max_embed_usd: f64) -> CreateExecutionPlanRequest {
        CreateExecutionPlanRequest {
            goal: goal.to_string(),
            max_embed_usd,
            p99_latency_ms_sla: 250,
            jwt_tenant_isolation_enforced: true,
        }
    }

    #[test]
    fn crud_lifecycle_and_schema_version() {
        let (_dir, store) = open_temp_store();
        assert_eq!(store.schema_version().expect("schema version"), "v1");

        let (created, replayed) = store
            .create_plan(
                "tenant-a",
                "alice",
                None,
                sample_req("Configure hybrid index and tune ranking synonyms", 1.0),
            )
            .expect("create plan");
        assert!(!replayed);
        assert_eq!(created.version, 1);
        assert_eq!(created.status, ExecutionStatus::PendingApproval);
        assert!(created.mcp_tools.contains(&TOOL_CONFIGURE_HYBRID_INDEX.to_string()));
        assert!(created.mcp_tools.contains(&TOOL_TUNE_RANKING_AND_SYNONYMS.to_string()));
        assert!(created.mcp_tools.iter().all(|t| ALLOWED_MCP_TOOLS.contains(&t.as_str())));

        let fetched = store.get_plan("tenant-a", &created.id).expect("get plan");
        assert_eq!(fetched, created);

        let listed = store.list_plans("tenant-a").expect("list plans");
        assert_eq!(listed.len(), 1);

        let updated = store
            .update_plan(
                "tenant-a",
                "alice",
                &created.id,
                UpdateExecutionPlanRequest {
                    expected_version: 1,
                    goal: Some("Ingest and embed batch documents then query RAG chat".to_string()),
                    max_embed_usd: Some(2.0),
                    p99_latency_ms_sla: Some(200),
                },
            )
            .expect("update plan");
        assert_eq!(updated.version, 2);
        assert_eq!(updated.p99_latency_ms_sla, 200);
        assert_eq!(updated.status, ExecutionStatus::PendingApproval);
        assert!(updated.mcp_tools.contains(&TOOL_INGEST_AND_EMBED_BATCH.to_string()));
        assert!(updated.mcp_tools.contains(&TOOL_QUERY_HYBRID_RAG_CHAT.to_string()));

        assert!(store.delete_plan("tenant-a", "alice", &created.id).expect("delete plan"));
        assert!(!store.delete_plan("tenant-a", "alice", &created.id).expect("delete missing plan"));
        assert!(matches!(store.get_plan("tenant-a", &created.id), Err(NlAiExecError::NotFound(_))));

        let events = store.list_events("tenant-a").expect("list events");
        assert!(events.iter().any(|e| e.event_type == "plan.created"));
        assert!(events.iter().any(|e| e.event_type == "plan.updated"));
        assert!(events.iter().any(|e| e.event_type == "plan.deleted"));
    }

    #[test]
    fn idempotency_replays_and_rejects_mismatch() {
        let (_dir, store) = open_temp_store();
        let req = sample_req("Mint JWT tenant token and query hybrid RAG", 1.0);

        let (first, replayed_first) = store
            .create_plan("tenant-a", "alice", Some("idem-1"), req.clone())
            .expect("first create");
        assert!(!replayed_first);

        let (second, replayed_second) =
            store.create_plan("tenant-a", "alice", Some("idem-1"), req).expect("replayed create");
        assert!(replayed_second);
        assert_eq!(first.id, second.id);
        assert_eq!(first.plan_sha256, second.plan_sha256);

        let different = sample_req("Ingest batch embeddings", 1.0);
        let err = store
            .create_plan("tenant-a", "alice", Some("idem-1"), different)
            .expect_err("mismatched idempotency payload must fail");
        assert!(matches!(err, NlAiExecError::Validation(_)));
    }

    #[test]
    fn optimistic_locking_version_conflict() {
        let (_dir, store) = open_temp_store();
        let (plan, _) = store
            .create_plan("tenant-a", "alice", None, sample_req("Configure hybrid index", 1.0))
            .expect("create");

        let err = store
            .update_plan(
                "tenant-a",
                "alice",
                &plan.id,
                UpdateExecutionPlanRequest {
                    expected_version: 99,
                    goal: Some("Tune ranking rules".to_string()),
                    max_embed_usd: None,
                    p99_latency_ms_sla: None,
                },
            )
            .expect_err("stale update must conflict");
        assert!(matches!(err, NlAiExecError::VersionConflict { expected: 99, actual: 1 }));

        let err = store
            .approve_plan(
                "tenant-a",
                "approver",
                &plan.id,
                ApprovePlanRequest { expected_version: 42 },
            )
            .expect_err("stale approve must conflict");
        assert!(matches!(err, NlAiExecError::VersionConflict { expected: 42, actual: 1 }));
    }

    #[test]
    fn tenant_isolation_boundaries() {
        let (_dir, store) = open_temp_store();
        let (plan_a, _) = store
            .create_plan("tenant-a", "alice", None, sample_req("Configure hybrid index", 1.0))
            .expect("create tenant-a");
        let (_plan_b, _) = store
            .create_plan("tenant-b", "bob", None, sample_req("Query RAG chat", 1.0))
            .expect("create tenant-b");

        assert!(matches!(store.get_plan("tenant-b", &plan_a.id), Err(NlAiExecError::NotFound(_))));
        assert_eq!(store.list_plans("tenant-a").expect("list a").len(), 1);
        assert_eq!(store.list_plans("tenant-b").expect("list b").len(), 1);
        assert!(!store.delete_plan("tenant-b", "bob", &plan_a.id).expect("cross-tenant delete"));
        assert!(store.get_plan("tenant-a", &plan_a.id).is_ok());

        let events_b = store.list_events("tenant-b").expect("events b");
        assert!(events_b.iter().all(|e| e.tenant_id == "tenant-b"));
    }

    #[test]
    fn hitl_approval_required_before_execution() {
        let (_dir, store) = open_temp_store();
        let (plan, _) = store
            .create_plan(
                "tenant-a",
                "alice",
                None,
                sample_req("Tune ranking and synonyms for production swap", 1.0),
            )
            .expect("create");

        let err = store
            .execute_plan("tenant-a", "alice", &plan.id)
            .expect_err("unapproved execute must fail");
        assert!(matches!(err, NlAiExecError::ApprovalRequired(_)));

        let approved = store
            .approve_plan(
                "tenant-a",
                "security-lead",
                &plan.id,
                ApprovePlanRequest { expected_version: plan.version },
            )
            .expect("approve");
        assert_eq!(approved.status, ExecutionStatus::Approved);
        assert_eq!(approved.approved_by.as_deref(), Some("security-lead"));

        let executed = store.execute_plan("tenant-a", "ops-bot", &plan.id).expect("execute");
        assert_eq!(executed.status, ExecutionStatus::Executed);
        assert_eq!(executed.version, 3);
    }

    #[test]
    fn rollback_lifecycle_works_and_is_atomic() {
        let (_dir, store) = open_temp_store();
        let (plan, _) = store
            .create_plan("tenant-a", "alice", None, sample_req("Configure hybrid index swap", 1.0))
            .expect("create");

        let err = store
            .rollback_plan("tenant-a", "alice", &plan.id)
            .expect_err("cannot rollback pending plan");
        assert!(matches!(err, NlAiExecError::Validation(_)));

        let approved = store
            .approve_plan(
                "tenant-a",
                "lead",
                &plan.id,
                ApprovePlanRequest { expected_version: plan.version },
            )
            .expect("approve");
        let executed = store.execute_plan("tenant-a", "ops", &approved.id).expect("execute");
        assert_eq!(executed.status, ExecutionStatus::Executed);

        // Rollback must succeed even when degraded mode is enabled.
        store.set_degraded_mode("tenant-a", "sre", true).expect("enable degraded mode");
        let rolled_back = store.rollback_plan("tenant-a", "sre", &executed.id).expect("rollback");
        assert_eq!(rolled_back.status, ExecutionStatus::RolledBack);

        let err = store
            .rollback_plan("tenant-a", "sre", &executed.id)
            .expect_err("double rollback must fail");
        assert!(matches!(err, NlAiExecError::Validation(_)));

        let events = store.list_events("tenant-a").expect("list events");
        assert!(events.iter().any(|e| e.event_type == "plan.approved"));
        assert!(events.iter().any(|e| e.event_type == "plan.executed"));
        assert!(events.iter().any(|e| e.event_type == "plan.rolled_back"));
    }

    #[test]
    fn budget_exceeded_and_jwt_isolation_validation() {
        let (_dir, store) = open_temp_store();

        let err = store
            .create_plan(
                "tenant-a",
                "alice",
                None,
                CreateExecutionPlanRequest {
                    goal: "Query RAG chat".to_string(),
                    max_embed_usd: 1.0,
                    p99_latency_ms_sla: 250,
                    jwt_tenant_isolation_enforced: false,
                },
            )
            .expect_err("jwt_tenant_isolation_enforced=false must fail");
        assert!(matches!(err, NlAiExecError::Validation(_)));

        let err = store
            .create_plan(
                "tenant-a",
                "alice",
                None,
                sample_req("Ingest and embed batch documents", 0.05),
            )
            .expect_err("over-budget plan must fail");
        assert!(matches!(err, NlAiExecError::BudgetExceeded { .. }));
    }

    #[test]
    fn degraded_mode_blocks_mutations_and_execution() {
        let (_dir, store) = open_temp_store();
        let (plan, _) = store
            .create_plan("tenant-a", "alice", None, sample_req("Configure hybrid index", 1.0))
            .expect("create");
        let approved = store
            .approve_plan(
                "tenant-a",
                "lead",
                &plan.id,
                ApprovePlanRequest { expected_version: plan.version },
            )
            .expect("approve");

        assert!(!store.is_degraded("tenant-a").expect("initial degraded"));
        store.set_degraded_mode("tenant-a", "sre", true).expect("enable degraded");
        assert!(store.is_degraded("tenant-a").expect("degraded enabled"));

        assert!(matches!(
            store.create_plan("tenant-a", "alice", None, sample_req("Query RAG", 1.0)),
            Err(NlAiExecError::DegradedMode(_))
        ));
        assert!(matches!(
            store.execute_plan("tenant-a", "ops", &approved.id),
            Err(NlAiExecError::DegradedMode(_))
        ));
        // Other tenants remain unaffected.
        assert!(!store.is_degraded("tenant-b").expect("tenant-b degraded"));
        assert!(store.create_plan("tenant-b", "bob", None, sample_req("Query RAG", 1.0)).is_ok());

        store.set_degraded_mode("tenant-a", "sre", false).expect("disable degraded");
        assert!(!store.is_degraded("tenant-a").expect("degraded disabled"));
        let executed =
            store.execute_plan("tenant-a", "ops", &approved.id).expect("execute after recovery");
        assert_eq!(executed.status, ExecutionStatus::Executed);
    }
}
