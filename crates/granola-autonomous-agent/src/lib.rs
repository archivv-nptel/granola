//! Granola `R24-F35` — Self-Optimizing Autonomous Domain Agent v2 (`internal.core.v1`).
//!
//! ACID LMDB (`heed 0.23.0`) persistence for tenant-scoped bounded ReAct / plan-execute
//! autonomous agent runs with Kahn topological DAG cycle validation (rejecting cyclic
//! plans with validation error -> HTTP 400), `< 1500ms` sandbox spin-up SLA tracking,
//! bounded step/token budgets, deterministic SHA-256 plan digests, HMAC-SHA256 step
//! attestations, `Idempotency-Key` deduplication, optimistic locking (`expected_version`
//! -> 409 Conflict), cascading deletes without resurrection, per-tenant degraded mode,
//! and an immutable CloudEvents 1.0 audit ledger.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use heed::types::{SerdeJson, Str};
use heed::{Database, Env, EnvOpenOptions, WithoutTls};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub const FEATURE_ID: &str = "R24-F35";
pub const CONTRACT_ID: &str = "internal.core.v1";
pub const CLOUDEVENT_TYPE: &str = "com.strataiq.r24.self_optimizing_autonomous_domain_agent_v2.v1";
pub const TABLE_NAME: &str = "granola_autonomous_agent_runs_f35";

const MAX_LMDB_DBS: u32 = 8;
const LMDB_MAP_SIZE: usize = 64 * 1024 * 1024;
const SANDBOX_SPINUP_SLA_MS: u32 = 1500;
const MAX_ALLOWED_STEPS: u32 = 64;
const MAX_ALLOWED_TOKEN_BUDGET: u64 = 500_000;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Error)]
pub enum AutonomousAgentError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("agent run not found: {0}")]
    NotFound(String),
    #[error("version conflict: expected {expected}, actual {actual}")]
    VersionConflict { expected: u64, actual: u64 },
    #[error("storage error: {0}")]
    Storage(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PlanStepNode {
    pub step_id: String,
    pub tool_name: String,
    pub depends_on: Vec<String>,
    pub estimated_tokens: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CreateAgentRunInput {
    pub goal: String,
    pub domain: String,
    pub max_steps: u32,
    pub token_budget: u64,
    pub sandbox_spinup_ms: u32,
    pub plan_nodes: Vec<PlanStepNode>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct UpdateAgentRunInput {
    pub expected_version: u64,
    pub status: Option<String>,
    pub reward_score: Option<f64>,
    pub tokens_consumed: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EvaluateFeedbackInput {
    pub expected_version: u64,
    pub step_id: String,
    pub tokens_used: u64,
    pub quality_score: f64,
    pub latency_ms: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EvaluateFeedbackResult {
    pub run_id: String,
    pub step_id: String,
    pub cumulative_tokens: u64,
    pub budget_remaining: u64,
    pub updated_reward_score: f64,
    pub policy_adjustment: String,
    pub attestation_hmac: String,
    pub new_version: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AgentRunRecord {
    pub id: String,
    pub tenant_id: String,
    pub goal: String,
    pub domain: String,
    pub max_steps: u32,
    pub token_budget: u64,
    pub tokens_consumed: u64,
    pub sandbox_spinup_ms: u32,
    pub sla_met: bool,
    pub plan_nodes: Vec<PlanStepNode>,
    pub execution_order: Vec<String>,
    pub plan_sha256: String,
    pub reward_score: f64,
    pub completed_steps: Vec<String>,
    pub status: String,
    pub version: u64,
    pub created_by: String,
    pub updated_by: String,
    pub created_at: u64,
    pub updated_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CloudEventEnvelope {
    pub specversion: String,
    pub id: String,
    pub source: String,
    #[serde(rename = "type")]
    pub event_type: String,
    pub subject: String,
    pub time: String,
    pub datacontenttype: String,
    pub tenant_id: String,
    pub actor_id: String,
    pub contract_id: String,
    pub action: String,
    pub data: serde_json::Value,
}

pub struct AutonomousAgentStore {
    env: Env<WithoutTls>,
    runs: Database<'static, Str, SerdeJson<AgentRunRecord>>,
    idempotency: Database<'static, Str, SerdeJson<String>>,
    events: Database<'static, Str, SerdeJson<CloudEventEnvelope>>,
    degraded: Database<'static, Str, SerdeJson<bool>>,
}

impl AutonomousAgentStore {
    pub fn open(path: &Path) -> Result<Self, AutonomousAgentError> {
        fs::create_dir_all(path).map_err(|e| AutonomousAgentError::Storage(e.to_string()))?;
        let mut options = EnvOpenOptions::new().read_txn_without_tls();
        options.map_size(LMDB_MAP_SIZE).max_dbs(MAX_LMDB_DBS);
        // SAFETY: Environment is owned exclusively by this store instance with WithoutTls enabled.
        let env = unsafe { options.open(path) }
            .map_err(|e| AutonomousAgentError::Storage(e.to_string()))?;
        let wtxn = env.write_txn().map_err(|e| AutonomousAgentError::Storage(e.to_string()))?;
        let heed::CommitOrAbort::Commit((runs, idempotency, events, degraded)) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, heed::Error> {
                let runs = dbo.create_database(wtxn, Some("granola_f35_runs"))?;
                let idempotency = dbo.create_database(wtxn, Some("granola_f35_idempotency"))?;
                let events = dbo.create_database(wtxn, Some("granola_f35_events"))?;
                let degraded = dbo.create_database(wtxn, Some("granola_f35_degraded"))?;
                Ok(heed::CommitOrAbort::<_, ()>::Commit((runs, idempotency, events, degraded)))
            })
            .map_err(|e| AutonomousAgentError::Storage(format!("lmdb init failed: {e:?}")))?
        else {
            return Err(AutonomousAgentError::Storage("lmdb init aborted".to_string()));
        };
        Ok(Self { env, runs, idempotency, events, degraded })
    }

    /// Validates the ReAct/plan-execute state graph with Kahn's topological sort.
    /// Rejects missing dependencies, duplicate step IDs, self-loops, and cycles.
    pub fn kahn_validate_plan(nodes: &[PlanStepNode]) -> Result<Vec<String>, AutonomousAgentError> {
        if nodes.is_empty() {
            return Err(AutonomousAgentError::Validation(
                "plan_nodes must contain at least one step".to_string(),
            ));
        }

        let mut indegree: BTreeMap<String, usize> = BTreeMap::new();
        let mut adj: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut seen: BTreeSet<String> = BTreeSet::new();

        for node in nodes {
            if node.step_id.trim().is_empty() || node.tool_name.trim().is_empty() {
                return Err(AutonomousAgentError::Validation(
                    "plan_nodes step_id and tool_name must not be empty".to_string(),
                ));
            }
            if !seen.insert(node.step_id.clone()) {
                return Err(AutonomousAgentError::Validation(format!(
                    "duplicate step_id in plan_nodes: {}",
                    node.step_id
                )));
            }
            indegree.insert(node.step_id.clone(), 0);
            adj.insert(node.step_id.clone(), Vec::new());
        }

        for node in nodes {
            for dep in &node.depends_on {
                if dep == &node.step_id {
                    return Err(AutonomousAgentError::Validation(format!(
                        "cycle detected: step {} depends on itself",
                        node.step_id
                    )));
                }
                if !seen.contains(dep) {
                    return Err(AutonomousAgentError::Validation(format!(
                        "step {} references unknown dependency {}",
                        node.step_id, dep
                    )));
                }
                if let Some(children) = adj.get_mut(dep) {
                    children.push(node.step_id.clone());
                }
                if let Some(deg) = indegree.get_mut(&node.step_id) {
                    *deg += 1;
                }
            }
        }

        let mut queue: VecDeque<String> = indegree
            .iter()
            .filter_map(|(id, &deg)| if deg == 0 { Some(id.clone()) } else { None })
            .collect();
        let mut order = Vec::with_capacity(nodes.len());

        while let Some(curr) = queue.pop_front() {
            order.push(curr.clone());
            if let Some(children) = adj.get(&curr) {
                for next in children {
                    if let Some(deg) = indegree.get_mut(next) {
                        *deg -= 1;
                        if *deg == 0 {
                            queue.push_back(next.clone());
                        }
                    }
                }
            }
        }

        if order.len() != nodes.len() {
            return Err(AutonomousAgentError::Validation(
                "cycle detected in autonomous agent plan graph (Kahn DAG validation failed)"
                    .to_string(),
            ));
        }

        Ok(order)
    }

    fn now_secs() -> u64 {
        SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
    }

    fn tenant_key(tenant_id: &str, id: &str) -> String {
        format!("{tenant_id}\0{id}")
    }

    fn tenant_prefix(tenant_id: &str) -> String {
        format!("{tenant_id}\0")
    }

    fn validate_identifier(field: &str, value: &str) -> Result<(), AutonomousAgentError> {
        if value.trim().is_empty() {
            return Err(AutonomousAgentError::Validation(format!("{field} must not be empty")));
        }
        if value.contains('\0') {
            return Err(AutonomousAgentError::Validation(format!(
                "{field} must not contain null bytes"
            )));
        }
        Ok(())
    }

    fn compute_plan_sha256(
        goal: &str,
        domain: &str,
        execution_order: &[String],
        nodes: &[PlanStepNode],
    ) -> String {
        let mut hasher = Sha256::new();
        hasher.update(goal.as_bytes());
        hasher.update(b"|");
        hasher.update(domain.as_bytes());
        for step in execution_order {
            hasher.update(b"|");
            hasher.update(step.as_bytes());
        }
        for node in nodes {
            hasher.update(b"|");
            hasher.update(node.step_id.as_bytes());
            hasher.update(b":");
            hasher.update(node.tool_name.as_bytes());
            hasher.update(b":");
            hasher.update(node.estimated_tokens.to_be_bytes());
        }
        hex::encode(hasher.finalize())
    }

    fn sign_attestation(
        signing_secret: &[u8],
        payload: &str,
    ) -> Result<String, AutonomousAgentError> {
        if signing_secret.is_empty() {
            return Err(AutonomousAgentError::Validation(
                "signing_secret must not be empty".to_string(),
            ));
        }
        let mut mac = HmacSha256::new_from_slice(signing_secret)
            .map_err(|e| AutonomousAgentError::Validation(format!("hmac init failed: {e}")))?;
        mac.update(payload.as_bytes());
        Ok(hex::encode(mac.finalize().into_bytes()))
    }

    fn build_event(
        tenant_id: &str,
        actor_id: &str,
        subject: &str,
        action: &str,
        data: serde_json::Value,
    ) -> CloudEventEnvelope {
        CloudEventEnvelope {
            specversion: "1.0".to_string(),
            id: Uuid::new_v4().to_string(),
            source: format!("/granola/{FEATURE_ID}"),
            event_type: CLOUDEVENT_TYPE.to_string(),
            subject: subject.to_string(),
            time: format!("{}", Self::now_secs()),
            datacontenttype: "application/json".to_string(),
            tenant_id: tenant_id.to_string(),
            actor_id: actor_id.to_string(),
            contract_id: CONTRACT_ID.to_string(),
            action: action.to_string(),
            data,
        }
    }

    fn append_event(
        &self,
        wtxn: &mut heed::RwTxn<'_>,
        event: &CloudEventEnvelope,
    ) -> Result<(), AutonomousAgentError> {
        let key = format!("{}\0{:020}\0{}", event.tenant_id, Self::now_secs(), event.id);
        self.events.put(wtxn, &key, event).map_err(|e| AutonomousAgentError::Storage(e.to_string()))
    }

    pub fn create_run(
        &self,
        tenant_id: &str,
        actor_id: &str,
        idempotency_key: Option<&str>,
        input: CreateAgentRunInput,
    ) -> Result<(AgentRunRecord, bool), AutonomousAgentError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("actor_id", actor_id)?;
        Self::validate_identifier("goal", &input.goal)?;
        Self::validate_identifier("domain", &input.domain)?;

        if input.max_steps == 0 || input.max_steps > MAX_ALLOWED_STEPS {
            return Err(AutonomousAgentError::Validation(format!(
                "max_steps must be between 1 and {MAX_ALLOWED_STEPS}"
            )));
        }
        if input.token_budget == 0 || input.token_budget > MAX_ALLOWED_TOKEN_BUDGET {
            return Err(AutonomousAgentError::Validation(format!(
                "token_budget must be between 1 and {MAX_ALLOWED_TOKEN_BUDGET}"
            )));
        }
        if input.plan_nodes.len() > input.max_steps as usize {
            return Err(AutonomousAgentError::Validation(
                "plan_nodes length exceeds max_steps".to_string(),
            ));
        }

        let execution_order = Self::kahn_validate_plan(&input.plan_nodes)?;
        let estimated_total: u64 = input.plan_nodes.iter().map(|n| n.estimated_tokens).sum();
        if estimated_total > input.token_budget {
            return Err(AutonomousAgentError::Validation(format!(
                "estimated plan tokens ({estimated_total}) exceed token_budget ({})",
                input.token_budget
            )));
        }

        let mut wtxn =
            self.env.write_txn().map_err(|e| AutonomousAgentError::Storage(e.to_string()))?;

        if let Some(idem) = idempotency_key {
            Self::validate_identifier("idempotency_key", idem)?;
            let ikey = Self::tenant_key(tenant_id, idem);
            if let Some(existing_id) = self
                .idempotency
                .get(&wtxn, &ikey)
                .map_err(|e| AutonomousAgentError::Storage(e.to_string()))?
            {
                let rkey = Self::tenant_key(tenant_id, &existing_id);
                if let Some(existing) = self
                    .runs
                    .get(&wtxn, &rkey)
                    .map_err(|e| AutonomousAgentError::Storage(e.to_string()))?
                {
                    return Ok((existing, true));
                }
            }
        }

        let now = Self::now_secs();
        let id = Uuid::new_v4().to_string();
        let plan_sha256 = Self::compute_plan_sha256(
            &input.goal,
            &input.domain,
            &execution_order,
            &input.plan_nodes,
        );
        let sla_met = input.sandbox_spinup_ms < SANDBOX_SPINUP_SLA_MS;

        let record = AgentRunRecord {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            goal: input.goal,
            domain: input.domain,
            max_steps: input.max_steps,
            token_budget: input.token_budget,
            tokens_consumed: 0,
            sandbox_spinup_ms: input.sandbox_spinup_ms,
            sla_met,
            plan_nodes: input.plan_nodes,
            execution_order,
            plan_sha256,
            reward_score: 0.0,
            completed_steps: Vec::new(),
            status: "planned".to_string(),
            version: 1,
            created_by: actor_id.to_string(),
            updated_by: actor_id.to_string(),
            created_at: now,
            updated_at: now,
        };

        let rkey = Self::tenant_key(tenant_id, &id);
        self.runs
            .put(&mut wtxn, &rkey, &record)
            .map_err(|e| AutonomousAgentError::Storage(e.to_string()))?;

        if let Some(idem) = idempotency_key {
            let ikey = Self::tenant_key(tenant_id, idem);
            self.idempotency
                .put(&mut wtxn, &ikey, &id)
                .map_err(|e| AutonomousAgentError::Storage(e.to_string()))?;
        }

        let ev = Self::build_event(
            tenant_id,
            actor_id,
            &id,
            "agent_run.created",
            serde_json::json!({
                "domain": record.domain,
                "sla_met": record.sla_met,
                "plan_sha256": record.plan_sha256,
                "steps": record.execution_order.len(),
            }),
        );
        self.append_event(&mut wtxn, &ev)?;
        wtxn.commit().map_err(|e| AutonomousAgentError::Storage(e.to_string()))?;
        Ok((record, false))
    }

    pub fn get_run(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<AgentRunRecord, AutonomousAgentError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("id", id)?;
        let rtxn = self.env.read_txn().map_err(|e| AutonomousAgentError::Storage(e.to_string()))?;
        let rkey = Self::tenant_key(tenant_id, id);
        self.runs
            .get(&rtxn, &rkey)
            .map_err(|e| AutonomousAgentError::Storage(e.to_string()))?
            .ok_or_else(|| AutonomousAgentError::NotFound(id.to_string()))
    }

    pub fn list_runs(&self, tenant_id: &str) -> Result<Vec<AgentRunRecord>, AutonomousAgentError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        let rtxn = self.env.read_txn().map_err(|e| AutonomousAgentError::Storage(e.to_string()))?;
        let prefix = Self::tenant_prefix(tenant_id);
        let mut out = Vec::new();
        let iter = self
            .runs
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| AutonomousAgentError::Storage(e.to_string()))?;
        for item in iter {
            let (_, val) = item.map_err(|e| AutonomousAgentError::Storage(e.to_string()))?;
            out.push(val);
        }
        Ok(out)
    }

    pub fn update_run(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        input: UpdateAgentRunInput,
    ) -> Result<AgentRunRecord, AutonomousAgentError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("actor_id", actor_id)?;
        Self::validate_identifier("id", id)?;

        let mut wtxn =
            self.env.write_txn().map_err(|e| AutonomousAgentError::Storage(e.to_string()))?;
        let rkey = Self::tenant_key(tenant_id, id);
        let mut record = self
            .runs
            .get(&wtxn, &rkey)
            .map_err(|e| AutonomousAgentError::Storage(e.to_string()))?
            .ok_or_else(|| AutonomousAgentError::NotFound(id.to_string()))?;

        if record.version != input.expected_version {
            return Err(AutonomousAgentError::VersionConflict {
                expected: input.expected_version,
                actual: record.version,
            });
        }

        if let Some(status) = input.status {
            if !matches!(status.as_str(), "planned" | "running" | "completed" | "halted" | "failed")
            {
                return Err(AutonomousAgentError::Validation(format!(
                    "invalid agent run status: {status}"
                )));
            }
            record.status = status;
        }
        if let Some(score) = input.reward_score {
            if !score.is_finite() || !(0.0..=1.0).contains(&score) {
                return Err(AutonomousAgentError::Validation(
                    "reward_score must be within 0.0..=1.0".to_string(),
                ));
            }
            record.reward_score = score;
        }
        if let Some(tokens) = input.tokens_consumed {
            if tokens > record.token_budget {
                return Err(AutonomousAgentError::Validation(
                    "tokens_consumed exceeds token_budget".to_string(),
                ));
            }
            record.tokens_consumed = tokens;
        }

        record.version += 1;
        record.updated_by = actor_id.to_string();
        record.updated_at = Self::now_secs();

        self.runs
            .put(&mut wtxn, &rkey, &record)
            .map_err(|e| AutonomousAgentError::Storage(e.to_string()))?;

        let ev = Self::build_event(
            tenant_id,
            actor_id,
            id,
            "agent_run.updated",
            serde_json::json!({
                "status": record.status,
                "version": record.version,
                "reward_score": record.reward_score,
            }),
        );
        self.append_event(&mut wtxn, &ev)?;
        wtxn.commit().map_err(|e| AutonomousAgentError::Storage(e.to_string()))?;
        Ok(record)
    }

    pub fn delete_run(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
    ) -> Result<(), AutonomousAgentError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("actor_id", actor_id)?;
        Self::validate_identifier("id", id)?;

        let mut wtxn =
            self.env.write_txn().map_err(|e| AutonomousAgentError::Storage(e.to_string()))?;
        let rkey = Self::tenant_key(tenant_id, id);
        let existed = self
            .runs
            .delete(&mut wtxn, &rkey)
            .map_err(|e| AutonomousAgentError::Storage(e.to_string()))?;
        if !existed {
            return Err(AutonomousAgentError::NotFound(id.to_string()));
        }

        // Cascade delete idempotency pointers to prevent resurrection.
        let prefix = Self::tenant_prefix(tenant_id);
        let keys_to_remove: Vec<String> = {
            let iter = self
                .idempotency
                .prefix_iter(&wtxn, &prefix)
                .map_err(|e| AutonomousAgentError::Storage(e.to_string()))?;
            let mut found = Vec::new();
            for item in iter {
                let (k, v) = item.map_err(|e| AutonomousAgentError::Storage(e.to_string()))?;
                if v == id {
                    found.push(k.to_string());
                }
            }
            found
        };
        for k in keys_to_remove {
            self.idempotency
                .delete(&mut wtxn, &k)
                .map_err(|e| AutonomousAgentError::Storage(e.to_string()))?;
        }

        let ev = Self::build_event(
            tenant_id,
            actor_id,
            id,
            "agent_run.deleted",
            serde_json::json!({ "deleted_id": id }),
        );
        self.append_event(&mut wtxn, &ev)?;
        wtxn.commit().map_err(|e| AutonomousAgentError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn evaluate_feedback(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        signing_secret: &[u8],
        input: EvaluateFeedbackInput,
    ) -> Result<EvaluateFeedbackResult, AutonomousAgentError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("actor_id", actor_id)?;
        Self::validate_identifier("id", id)?;
        Self::validate_identifier("step_id", &input.step_id)?;

        if !input.quality_score.is_finite() || !(0.0..=1.0).contains(&input.quality_score) {
            return Err(AutonomousAgentError::Validation(
                "quality_score must be within 0.0..=1.0".to_string(),
            ));
        }

        let mut wtxn =
            self.env.write_txn().map_err(|e| AutonomousAgentError::Storage(e.to_string()))?;
        let rkey = Self::tenant_key(tenant_id, id);
        let mut record = self
            .runs
            .get(&wtxn, &rkey)
            .map_err(|e| AutonomousAgentError::Storage(e.to_string()))?
            .ok_or_else(|| AutonomousAgentError::NotFound(id.to_string()))?;

        if record.version != input.expected_version {
            return Err(AutonomousAgentError::VersionConflict {
                expected: input.expected_version,
                actual: record.version,
            });
        }
        if !record.execution_order.contains(&input.step_id) {
            return Err(AutonomousAgentError::Validation(format!(
                "step_id {} is not part of this agent run plan",
                input.step_id
            )));
        }

        let cumulative_tokens = record.tokens_consumed.saturating_add(input.tokens_used);
        if cumulative_tokens > record.token_budget {
            return Err(AutonomousAgentError::Validation(format!(
                "step token usage ({cumulative_tokens}) exceeds token_budget ({})",
                record.token_budget
            )));
        }

        record.tokens_consumed = cumulative_tokens;
        if !record.completed_steps.contains(&input.step_id) {
            record.completed_steps.push(input.step_id.clone());
        }

        let n = record.completed_steps.len() as f64;
        let updated_reward = ((record.reward_score * (n - 1.0)) + input.quality_score) / n;
        record.reward_score = (updated_reward * 10_000.0).round() / 10_000.0;
        record.status = if record.completed_steps.len() == record.execution_order.len() {
            "completed".to_string()
        } else {
            "running".to_string()
        };
        record.version += 1;
        record.updated_by = actor_id.to_string();
        record.updated_at = Self::now_secs();

        let policy_adjustment = if record.reward_score >= 0.85 && input.latency_ms < 1000 {
            "promote_fast_path".to_string()
        } else if record.reward_score >= 0.60 {
            "keep_balanced_policy".to_string()
        } else {
            "escalate_verifier_critique".to_string()
        };

        let payload = format!(
            "{}|{}|{}|{}|{:.4}|{}",
            tenant_id, id, input.step_id, cumulative_tokens, record.reward_score, policy_adjustment
        );
        let attestation_hmac = Self::sign_attestation(signing_secret, &payload)?;

        self.runs
            .put(&mut wtxn, &rkey, &record)
            .map_err(|e| AutonomousAgentError::Storage(e.to_string()))?;

        let ev = Self::build_event(
            tenant_id,
            actor_id,
            id,
            "agent_run.feedback_evaluated",
            serde_json::json!({
                "step_id": input.step_id,
                "cumulative_tokens": cumulative_tokens,
                "reward_score": record.reward_score,
                "policy_adjustment": policy_adjustment,
            }),
        );
        self.append_event(&mut wtxn, &ev)?;
        wtxn.commit().map_err(|e| AutonomousAgentError::Storage(e.to_string()))?;

        Ok(EvaluateFeedbackResult {
            run_id: id.to_string(),
            step_id: input.step_id,
            cumulative_tokens,
            budget_remaining: record.token_budget - cumulative_tokens,
            updated_reward_score: record.reward_score,
            policy_adjustment,
            attestation_hmac,
            new_version: record.version,
        })
    }

    pub fn set_degraded_mode(
        &self,
        tenant_id: &str,
        actor_id: &str,
        enabled: bool,
    ) -> Result<bool, AutonomousAgentError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("actor_id", actor_id)?;
        let mut wtxn =
            self.env.write_txn().map_err(|e| AutonomousAgentError::Storage(e.to_string()))?;
        self.degraded
            .put(&mut wtxn, tenant_id, &enabled)
            .map_err(|e| AutonomousAgentError::Storage(e.to_string()))?;
        let ev = Self::build_event(
            tenant_id,
            actor_id,
            tenant_id,
            "tenant.degraded_mode_updated",
            serde_json::json!({ "degraded": enabled }),
        );
        self.append_event(&mut wtxn, &ev)?;
        wtxn.commit().map_err(|e| AutonomousAgentError::Storage(e.to_string()))?;
        Ok(enabled)
    }

    pub fn is_degraded(&self, tenant_id: &str) -> Result<bool, AutonomousAgentError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        let rtxn = self.env.read_txn().map_err(|e| AutonomousAgentError::Storage(e.to_string()))?;
        Ok(self
            .degraded
            .get(&rtxn, tenant_id)
            .map_err(|e| AutonomousAgentError::Storage(e.to_string()))?
            .unwrap_or(false))
    }

    pub fn list_events(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<CloudEventEnvelope>, AutonomousAgentError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        let rtxn = self.env.read_txn().map_err(|e| AutonomousAgentError::Storage(e.to_string()))?;
        let prefix = Self::tenant_prefix(tenant_id);
        let mut out = Vec::new();
        let iter = self
            .events
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| AutonomousAgentError::Storage(e.to_string()))?;
        for item in iter {
            let (_, ev) = item.map_err(|e| AutonomousAgentError::Storage(e.to_string()))?;
            out.push(ev);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn sample_plan() -> Vec<PlanStepNode> {
        vec![
            PlanStepNode {
                step_id: "plan".to_string(),
                tool_name: "hybrid_search".to_string(),
                depends_on: vec![],
                estimated_tokens: 400,
            },
            PlanStepNode {
                step_id: "execute".to_string(),
                tool_name: "graph_enrich".to_string(),
                depends_on: vec!["plan".to_string()],
                estimated_tokens: 600,
            },
            PlanStepNode {
                step_id: "verify".to_string(),
                tool_name: "citation_check".to_string(),
                depends_on: vec!["execute".to_string()],
                estimated_tokens: 300,
            },
        ]
    }

    fn sample_input() -> CreateAgentRunInput {
        CreateAgentRunInput {
            goal: "Synthesize Q4 enterprise security posture".to_string(),
            domain: "security_compliance".to_string(),
            max_steps: 10,
            token_budget: 5000,
            sandbox_spinup_ms: 820,
            plan_nodes: sample_plan(),
        }
    }

    #[test]
    fn crud_kahn_order_and_sla_succeed() {
        let dir = tempdir().unwrap();
        let store = AutonomousAgentStore::open(dir.path()).unwrap();
        let (created, dedup) =
            store.create_run("tenant-a", "actor-1", Some("idem-1"), sample_input()).unwrap();
        assert!(!dedup);
        assert!(created.sla_met);
        assert_eq!(created.execution_order, vec!["plan", "execute", "verify"]);
        assert_eq!(created.plan_sha256.len(), 64);

        let fetched = store.get_run("tenant-a", &created.id).unwrap();
        assert_eq!(fetched.id, created.id);
        assert_eq!(store.list_runs("tenant-a").unwrap().len(), 1);
    }

    #[test]
    fn kahn_rejects_cyclic_plan_graph() {
        let dir = tempdir().unwrap();
        let store = AutonomousAgentStore::open(dir.path()).unwrap();
        let mut inp = sample_input();
        inp.plan_nodes = vec![
            PlanStepNode {
                step_id: "a".to_string(),
                tool_name: "t1".to_string(),
                depends_on: vec!["b".to_string()],
                estimated_tokens: 100,
            },
            PlanStepNode {
                step_id: "b".to_string(),
                tool_name: "t2".to_string(),
                depends_on: vec!["a".to_string()],
                estimated_tokens: 100,
            },
        ];
        let err = store.create_run("tenant-a", "actor-1", None, inp).unwrap_err();
        assert!(matches!(err, AutonomousAgentError::Validation(_)));
    }

    #[test]
    fn kahn_rejects_unknown_dependency_and_budget_overflow() {
        let dir = tempdir().unwrap();
        let store = AutonomousAgentStore::open(dir.path()).unwrap();
        let mut inp = sample_input();
        inp.plan_nodes[0].depends_on = vec!["missing".to_string()];
        assert!(matches!(
            store.create_run("tenant-a", "actor-1", None, inp),
            Err(AutonomousAgentError::Validation(_))
        ));

        let mut over = sample_input();
        over.token_budget = 500;
        assert!(matches!(
            store.create_run("tenant-a", "actor-1", None, over),
            Err(AutonomousAgentError::Validation(_))
        ));
    }

    #[test]
    fn feedback_evaluation_updates_reward_policy_and_signs_hmac() {
        let dir = tempdir().unwrap();
        let store = AutonomousAgentStore::open(dir.path()).unwrap();
        let (created, _) = store.create_run("tenant-a", "actor-1", None, sample_input()).unwrap();
        let res = store
            .evaluate_feedback(
                "tenant-a",
                "actor-1",
                &created.id,
                b"super-secret-signing-key-32bytes!",
                EvaluateFeedbackInput {
                    expected_version: 1,
                    step_id: "plan".to_string(),
                    tokens_used: 350,
                    quality_score: 0.92,
                    latency_ms: 420,
                },
            )
            .unwrap();
        assert_eq!(res.cumulative_tokens, 350);
        assert_eq!(res.budget_remaining, 4650);
        assert_eq!(res.policy_adjustment, "promote_fast_path");
        assert_eq!(res.attestation_hmac.len(), 64);
        assert_eq!(res.new_version, 2);
    }

    #[test]
    fn idempotency_and_optimistic_locking_enforced() {
        let dir = tempdir().unwrap();
        let store = AutonomousAgentStore::open(dir.path()).unwrap();
        let (a, d1) = store.create_run("tenant-a", "actor-1", Some("k1"), sample_input()).unwrap();
        let (b, d2) = store.create_run("tenant-a", "actor-1", Some("k1"), sample_input()).unwrap();
        assert!(!d1);
        assert!(d2);
        assert_eq!(a.id, b.id);

        let err = store
            .update_run(
                "tenant-a",
                "actor-1",
                &a.id,
                UpdateAgentRunInput {
                    expected_version: 99,
                    status: Some("running".to_string()),
                    reward_score: None,
                    tokens_consumed: None,
                },
            )
            .unwrap_err();
        assert!(matches!(err, AutonomousAgentError::VersionConflict { expected: 99, actual: 1 }));
    }

    #[test]
    fn cross_tenant_isolation_cascading_delete_and_degraded_mode() {
        let dir = tempdir().unwrap();
        let store = AutonomousAgentStore::open(dir.path()).unwrap();
        let (created, _) =
            store.create_run("tenant-a", "actor-1", Some("idem-del"), sample_input()).unwrap();
        assert!(matches!(
            store.get_run("tenant-b", &created.id),
            Err(AutonomousAgentError::NotFound(_))
        ));

        store.delete_run("tenant-a", "actor-1", &created.id).unwrap();
        assert!(matches!(
            store.get_run("tenant-a", &created.id),
            Err(AutonomousAgentError::NotFound(_))
        ));
        // Re-using same idempotency key after delete creates a fresh record (no resurrection).
        let (fresh, dedup) =
            store.create_run("tenant-a", "actor-1", Some("idem-del"), sample_input()).unwrap();
        assert!(!dedup);
        assert_ne!(fresh.id, created.id);
        // Immutable audit events survive delete.
        assert!(store.list_events("tenant-a").unwrap().len() >= 3);

        // Per-tenant degraded mode isolation.
        store.set_degraded_mode("tenant-a", "actor-1", true).unwrap();
        assert!(store.is_degraded("tenant-a").unwrap());
        assert!(!store.is_degraded("tenant-b").unwrap());
    }
}
