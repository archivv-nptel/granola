//! R24-F77: Metered High-Volume Hybrid Search & Rerank API.
//!
//! ACID LMDB-backed store for tenant-scoped metered API plans, per-plan
//! burst rate limiting, monthly quota enforcement, immutable HMAC-SHA256
//! signed usage ledger entries, optimistic concurrency control, idempotency
//! keys, per-tenant degraded-mode gating, cascading deletes, and CloudEvents
//! 1.0 audit logs.

use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use heed::{types::Str, CommitOrAbort, Database, Env, EnvOpenOptions, WithoutTls};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub const FEATURE_ID: &str = "R24-F77";
pub const SCHEMA_VERSION: &str = "v1";
pub const EVENT_SOURCE: &str = "granola://metered-api/r24-f77";
pub const DEFAULT_PRICE_PER_1K_USD: f64 = 0.15;

const DB_PLANS: &str = "granola_metered_api_f77_plans_v1";
const DB_LEDGER: &str = "granola_metered_api_f77_ledger_v1";
const DB_IDEMPOTENCY: &str = "granola_metered_api_f77_idempotency_v1";
const DB_DEGRADED: &str = "granola_metered_api_f77_degraded_v1";
const DB_EVENTS: &str = "granola_metered_api_f77_events_v1";
const DB_META: &str = "granola_metered_api_f77_meta_v1";

const META_SCHEMA_VERSION_KEY: &str = "schema_version";
const MINUTE_WINDOW_MS: u64 = 60_000;
const KEY_SEP: &str = "::";

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Error)]
pub enum MeteredApiError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("version conflict: expected {expected}, actual {actual}")]
    VersionConflict { expected: u64, actual: u64 },
    #[error("rate limited: {0}")]
    RateLimited(String),
    #[error("quota exceeded: {0}")]
    QuotaExceeded(String),
    #[error("degraded mode active: {0}")]
    DegradedMode(String),
    #[error("storage error: {0}")]
    Storage(String),
    #[error("serialization error: {0}")]
    Serialization(String),
}

impl From<heed::Error> for MeteredApiError {
    fn from(err: heed::Error) -> Self {
        Self::Storage(err.to_string())
    }
}

impl From<serde_json::Error> for MeteredApiError {
    fn from(err: serde_json::Error) -> Self {
        Self::Serialization(err.to_string())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ApiPlan {
    pub id: String,
    pub tenant_id: String,
    pub name: String,
    pub price_per_1k_usd: f64,
    pub monthly_quota: u64,
    pub used_requests: u64,
    pub burst_limit_per_min: u32,
    pub window_requests: u32,
    pub window_start_ms: u64,
    pub version: u64,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateApiPlanRequest {
    pub name: String,
    pub price_per_1k_usd: f64,
    pub monthly_quota: u64,
    pub burst_limit_per_min: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpdateApiPlanRequest {
    pub expected_version: u64,
    pub name: Option<String>,
    pub price_per_1k_usd: Option<f64>,
    pub monthly_quota: Option<u64>,
    pub burst_limit_per_min: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeterUsageRequest {
    pub plan_id: String,
    pub endpoint: String,
    pub request_count: u64,
    pub include_rerank: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct UsageLedgerEntry {
    pub id: String,
    pub tenant_id: String,
    pub plan_id: String,
    pub endpoint: String,
    pub request_count: u64,
    pub cost_usd: f64,
    pub include_rerank: bool,
    pub hmac_signature: String,
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CloudEventRecord {
    pub specversion: String,
    pub id: String,
    pub source: String,
    #[serde(rename = "type")]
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
struct DegradedStateRecord {
    tenant_id: String,
    enabled: bool,
    updated_at_ms: u64,
}

pub struct MeteredApiStore {
    env: Env<WithoutTls>,
    plans: Database<'static, Str, Str>,
    ledger: Database<'static, Str, Str>,
    idempotency: Database<'static, Str, Str>,
    degraded: Database<'static, Str, Str>,
    events: Database<'static, Str, Str>,
    meta: Database<'static, Str, Str>,
}

impl MeteredApiStore {
    pub fn open(path: &Path) -> Result<Self, MeteredApiError> {
        fs::create_dir_all(path).map_err(|e| MeteredApiError::Storage(e.to_string()))?;

        let env = unsafe {
            EnvOpenOptions::new()
                .read_txn_without_tls()
                .map_size(64 * 1024 * 1024)
                .max_dbs(8)
                .open(path)?
        };

        let wtxn = env.write_txn()?;
        let CommitOrAbort::Commit((plans, ledger, idempotency, degraded, events, meta)) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, heed::Error> {
                let plans = dbo.create_database::<Str, Str>(wtxn, Some(DB_PLANS))?;
                let ledger = dbo.create_database::<Str, Str>(wtxn, Some(DB_LEDGER))?;
                let idempotency = dbo.create_database::<Str, Str>(wtxn, Some(DB_IDEMPOTENCY))?;
                let degraded = dbo.create_database::<Str, Str>(wtxn, Some(DB_DEGRADED))?;
                let events = dbo.create_database::<Str, Str>(wtxn, Some(DB_EVENTS))?;
                let meta = dbo.create_database::<Str, Str>(wtxn, Some(DB_META))?;
                meta.put(wtxn, META_SCHEMA_VERSION_KEY, SCHEMA_VERSION)?;
                Ok(CommitOrAbort::<_, ()>::Commit((
                    plans,
                    ledger,
                    idempotency,
                    degraded,
                    events,
                    meta,
                )))
            })
            .map_err(|e| MeteredApiError::Storage(format!("lmdb init failed: {e:?}")))?
        else {
            return Err(MeteredApiError::Storage("aborted lmdb initialization".to_string()));
        };

        Ok(Self { env, plans, ledger, idempotency, degraded, events, meta })
    }

    pub fn schema_version(&self) -> Result<String, MeteredApiError> {
        let rtxn = self.env.read_txn()?;
        let version = self.meta.get(&rtxn, META_SCHEMA_VERSION_KEY)?.ok_or_else(|| {
            MeteredApiError::Storage("missing schema_version metadata".to_string())
        })?;
        Ok(version.to_string())
    }

    pub fn create_plan(
        &self,
        tenant_id: &str,
        actor: &str,
        idempotency_key: Option<&str>,
        req: CreateApiPlanRequest,
    ) -> Result<(ApiPlan, bool), MeteredApiError> {
        validate_tenant_id(tenant_id)?;
        validate_non_empty("actor", actor)?;
        validate_plan_fields(
            &req.name,
            req.price_per_1k_usd,
            req.monthly_quota,
            req.burst_limit_per_min,
        )?;

        let normalized_key = match idempotency_key {
            Some(key) => {
                validate_non_empty("idempotency_key", key)?;
                Some(key.trim())
            }
            None => None,
        };

        let request_hash = compute_request_hash(&req)?;
        let mut wtxn = self.env.write_txn()?;

        if self.is_degraded_in_txn(&wtxn, tenant_id)? {
            return Err(MeteredApiError::DegradedMode(format!(
                "tenant '{tenant_id}' is in degraded mode"
            )));
        }

        if let Some(key) = normalized_key {
            let idem_key = composite_key(tenant_id, key);
            if let Some(raw_idem) = self.idempotency.get(&wtxn, &idem_key)? {
                let record: IdempotencyRecord = serde_json::from_str(raw_idem)?;
                if record.request_hash != request_hash {
                    return Err(MeteredApiError::Validation(
                        "idempotency key reused with different request payload".to_string(),
                    ));
                }
                let plan_key = composite_key(tenant_id, &record.plan_id);
                if let Some(raw_plan) = self.plans.get(&wtxn, &plan_key)? {
                    let plan: ApiPlan = serde_json::from_str(raw_plan)?;
                    return Ok((plan, true));
                }
            }
        }

        let now_ms = current_time_ms();
        let plan_id = Uuid::new_v4().to_string();
        let plan = ApiPlan {
            id: plan_id.clone(),
            tenant_id: tenant_id.to_string(),
            name: req.name.trim().to_string(),
            price_per_1k_usd: req.price_per_1k_usd,
            monthly_quota: req.monthly_quota,
            used_requests: 0,
            burst_limit_per_min: req.burst_limit_per_min,
            window_requests: 0,
            window_start_ms: now_ms,
            version: 1,
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
        };

        let plan_key = composite_key(tenant_id, &plan_id);
        let plan_json = serde_json::to_string(&plan)?;
        self.plans.put(&mut wtxn, &plan_key, &plan_json)?;

        if let Some(key) = normalized_key {
            let idem_key = composite_key(tenant_id, key);
            let record = IdempotencyRecord { plan_id: plan_id.clone(), request_hash };
            let record_json = serde_json::to_string(&record)?;
            self.idempotency.put(&mut wtxn, &idem_key, &record_json)?;
        }

        self.emit_event(
            &mut wtxn,
            tenant_id,
            "com.granola.metered_api.plan.created",
            &plan_id,
            now_ms,
            serde_json::json!({
                "feature": FEATURE_ID,
                "actor": actor,
                "plan_id": plan_id,
                "name": plan.name,
                "price_per_1k_usd": plan.price_per_1k_usd,
                "monthly_quota": plan.monthly_quota,
                "burst_limit_per_min": plan.burst_limit_per_min,
                "version": plan.version,
            }),
        )?;

        wtxn.commit()?;
        Ok((plan, false))
    }

    pub fn list_plans(&self, tenant_id: &str) -> Result<Vec<ApiPlan>, MeteredApiError> {
        validate_tenant_id(tenant_id)?;
        let prefix = tenant_prefix(tenant_id);
        let rtxn = self.env.read_txn()?;
        let mut results = Vec::new();
        for item in self.plans.prefix_iter(&rtxn, &prefix)? {
            let (_k, v) = item?;
            let plan: ApiPlan = serde_json::from_str(v)?;
            results.push(plan);
        }
        Ok(results)
    }

    pub fn get_plan(&self, tenant_id: &str, id: &str) -> Result<ApiPlan, MeteredApiError> {
        validate_tenant_id(tenant_id)?;
        validate_id("plan_id", id)?;
        let rtxn = self.env.read_txn()?;
        let plan_key = composite_key(tenant_id, id);
        let raw = self.plans.get(&rtxn, &plan_key)?.ok_or_else(|| {
            MeteredApiError::NotFound(format!("plan '{id}' not found for tenant '{tenant_id}'"))
        })?;
        Ok(serde_json::from_str(raw)?)
    }

    pub fn update_plan(
        &self,
        tenant_id: &str,
        actor: &str,
        id: &str,
        req: UpdateApiPlanRequest,
    ) -> Result<ApiPlan, MeteredApiError> {
        validate_tenant_id(tenant_id)?;
        validate_non_empty("actor", actor)?;
        validate_id("plan_id", id)?;

        let mut wtxn = self.env.write_txn()?;
        if self.is_degraded_in_txn(&wtxn, tenant_id)? {
            return Err(MeteredApiError::DegradedMode(format!(
                "tenant '{tenant_id}' is in degraded mode"
            )));
        }

        let plan_key = composite_key(tenant_id, id);
        let raw = self.plans.get(&wtxn, &plan_key)?.ok_or_else(|| {
            MeteredApiError::NotFound(format!("plan '{id}' not found for tenant '{tenant_id}'"))
        })?;
        let mut plan: ApiPlan = serde_json::from_str(raw)?;

        if plan.version != req.expected_version {
            return Err(MeteredApiError::VersionConflict {
                expected: req.expected_version,
                actual: plan.version,
            });
        }

        if let Some(name) = req.name {
            plan.name = name.trim().to_string();
        }
        if let Some(price) = req.price_per_1k_usd {
            plan.price_per_1k_usd = price;
        }
        if let Some(quota) = req.monthly_quota {
            plan.monthly_quota = quota;
        }
        if let Some(burst) = req.burst_limit_per_min {
            plan.burst_limit_per_min = burst;
        }

        validate_plan_fields(
            &plan.name,
            plan.price_per_1k_usd,
            plan.monthly_quota,
            plan.burst_limit_per_min,
        )?;

        let now_ms = current_time_ms();
        plan.version = plan.version.saturating_add(1);
        plan.updated_at_ms = now_ms;

        let plan_json = serde_json::to_string(&plan)?;
        self.plans.put(&mut wtxn, &plan_key, &plan_json)?;

        self.emit_event(
            &mut wtxn,
            tenant_id,
            "com.granola.metered_api.plan.updated",
            id,
            now_ms,
            serde_json::json!({
                "feature": FEATURE_ID,
                "actor": actor,
                "plan_id": id,
                "version": plan.version,
                "price_per_1k_usd": plan.price_per_1k_usd,
                "monthly_quota": plan.monthly_quota,
                "burst_limit_per_min": plan.burst_limit_per_min,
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
    ) -> Result<bool, MeteredApiError> {
        validate_tenant_id(tenant_id)?;
        validate_non_empty("actor", actor)?;
        validate_id("plan_id", id)?;

        let mut wtxn = self.env.write_txn()?;
        if self.is_degraded_in_txn(&wtxn, tenant_id)? {
            return Err(MeteredApiError::DegradedMode(format!(
                "tenant '{tenant_id}' is in degraded mode"
            )));
        }

        let plan_key = composite_key(tenant_id, id);
        let existed = self.plans.delete(&mut wtxn, &plan_key)?;
        if !existed {
            return Ok(false);
        }

        let prefix = tenant_prefix(tenant_id);

        let mut ledger_keys_to_delete = Vec::new();
        for item in self.ledger.prefix_iter(&wtxn, &prefix)? {
            let (k, v) = item?;
            let entry: UsageLedgerEntry = serde_json::from_str(v)?;
            if entry.plan_id == id {
                ledger_keys_to_delete.push(k.to_string());
            }
        }
        let deleted_ledger_entries = ledger_keys_to_delete.len();
        for k in ledger_keys_to_delete {
            self.ledger.delete(&mut wtxn, &k)?;
        }

        let mut idem_keys_to_delete = Vec::new();
        for item in self.idempotency.prefix_iter(&wtxn, &prefix)? {
            let (k, v) = item?;
            let rec: IdempotencyRecord = serde_json::from_str(v)?;
            if rec.plan_id == id {
                idem_keys_to_delete.push(k.to_string());
            }
        }
        let deleted_idempotency_keys = idem_keys_to_delete.len();
        for k in idem_keys_to_delete {
            self.idempotency.delete(&mut wtxn, &k)?;
        }

        let now_ms = current_time_ms();
        self.emit_event(
            &mut wtxn,
            tenant_id,
            "com.granola.metered_api.plan.deleted",
            id,
            now_ms,
            serde_json::json!({
                "feature": FEATURE_ID,
                "actor": actor,
                "plan_id": id,
                "deleted_ledger_entries": deleted_ledger_entries,
                "deleted_idempotency_keys": deleted_idempotency_keys,
            }),
        )?;

        wtxn.commit()?;
        Ok(true)
    }

    pub fn meter_request(
        &self,
        tenant_id: &str,
        actor: &str,
        signing_key: &[u8],
        req: MeterUsageRequest,
    ) -> Result<UsageLedgerEntry, MeteredApiError> {
        validate_tenant_id(tenant_id)?;
        validate_non_empty("actor", actor)?;
        if signing_key.is_empty() {
            return Err(MeteredApiError::Validation("signing_key must not be empty".to_string()));
        }
        validate_id("plan_id", &req.plan_id)?;
        validate_non_empty("endpoint", &req.endpoint)?;
        if req.request_count == 0 {
            return Err(MeteredApiError::Validation(
                "request_count must be greater than 0".to_string(),
            ));
        }

        let mut wtxn = self.env.write_txn()?;
        if self.is_degraded_in_txn(&wtxn, tenant_id)? {
            return Err(MeteredApiError::DegradedMode(format!(
                "tenant '{tenant_id}' is in degraded mode"
            )));
        }

        let plan_key = composite_key(tenant_id, &req.plan_id);
        let raw = self.plans.get(&wtxn, &plan_key)?.ok_or_else(|| {
            MeteredApiError::NotFound(format!(
                "plan '{}' not found for tenant '{tenant_id}'",
                req.plan_id
            ))
        })?;
        let mut plan: ApiPlan = serde_json::from_str(raw)?;

        let now_ms = current_time_ms();
        let window_elapsed = now_ms.saturating_sub(plan.window_start_ms) >= MINUTE_WINDOW_MS;
        let (window_start_ms, current_window_requests) = if window_elapsed {
            (now_ms, 0u32)
        } else {
            (plan.window_start_ms, plan.window_requests)
        };

        let next_window_u64 = u64::from(current_window_requests).saturating_add(req.request_count);
        if next_window_u64 > u64::from(plan.burst_limit_per_min) {
            return Err(MeteredApiError::RateLimited(format!(
                "burst limit exceeded for plan '{}': {} + {} > {}/min",
                plan.id, current_window_requests, req.request_count, plan.burst_limit_per_min
            )));
        }
        let next_window_requests = u32::try_from(next_window_u64).map_err(|_| {
            MeteredApiError::RateLimited(format!("burst limit overflow for plan '{}'", plan.id))
        })?;

        let next_used_requests = plan.used_requests.saturating_add(req.request_count);
        if next_used_requests > plan.monthly_quota {
            return Err(MeteredApiError::QuotaExceeded(format!(
                "monthly quota exceeded for plan '{}': {} + {} > {}",
                plan.id, plan.used_requests, req.request_count, plan.monthly_quota
            )));
        }

        plan.window_start_ms = window_start_ms;
        plan.window_requests = next_window_requests;
        plan.used_requests = next_used_requests;
        plan.version = plan.version.saturating_add(1);
        plan.updated_at_ms = now_ms;

        let cost_usd = (req.request_count as f64) * (plan.price_per_1k_usd / 1000.0);
        let entry_id = Uuid::new_v4().to_string();
        let endpoint = req.endpoint.trim().to_string();
        let hmac_signature = compute_ledger_hmac(
            signing_key,
            &entry_id,
            tenant_id,
            &plan.id,
            &endpoint,
            req.request_count,
            cost_usd,
            req.include_rerank,
            now_ms,
        )?;

        let entry = UsageLedgerEntry {
            id: entry_id.clone(),
            tenant_id: tenant_id.to_string(),
            plan_id: plan.id.clone(),
            endpoint,
            request_count: req.request_count,
            cost_usd,
            include_rerank: req.include_rerank,
            hmac_signature,
            created_at_ms: now_ms,
        };

        let plan_json = serde_json::to_string(&plan)?;
        self.plans.put(&mut wtxn, &plan_key, &plan_json)?;

        let ledger_key = composite_key(tenant_id, &entry_id);
        let entry_json = serde_json::to_string(&entry)?;
        self.ledger.put(&mut wtxn, &ledger_key, &entry_json)?;

        self.emit_event(
            &mut wtxn,
            tenant_id,
            "com.granola.metered_api.usage.metered",
            &entry_id,
            now_ms,
            serde_json::json!({
                "feature": FEATURE_ID,
                "actor": actor,
                "plan_id": plan.id,
                "ledger_id": entry_id,
                "endpoint": entry.endpoint,
                "request_count": entry.request_count,
                "cost_usd": entry.cost_usd,
                "include_rerank": entry.include_rerank,
                "used_requests": plan.used_requests,
                "monthly_quota": plan.monthly_quota,
            }),
        )?;

        wtxn.commit()?;
        Ok(entry)
    }

    pub fn list_ledger(
        &self,
        tenant_id: &str,
        plan_id: &str,
    ) -> Result<Vec<UsageLedgerEntry>, MeteredApiError> {
        validate_tenant_id(tenant_id)?;
        validate_id("plan_id", plan_id)?;
        let prefix = tenant_prefix(tenant_id);
        let rtxn = self.env.read_txn()?;
        let mut results = Vec::new();
        for item in self.ledger.prefix_iter(&rtxn, &prefix)? {
            let (_k, v) = item?;
            let entry: UsageLedgerEntry = serde_json::from_str(v)?;
            if entry.plan_id == plan_id {
                results.push(entry);
            }
        }
        Ok(results)
    }

    pub fn set_degraded_mode(
        &self,
        tenant_id: &str,
        actor: &str,
        enabled: bool,
    ) -> Result<bool, MeteredApiError> {
        validate_tenant_id(tenant_id)?;
        validate_non_empty("actor", actor)?;
        let now_ms = current_time_ms();
        let record = DegradedStateRecord {
            tenant_id: tenant_id.to_string(),
            enabled,
            updated_at_ms: now_ms,
        };
        let mut wtxn = self.env.write_txn()?;
        let record_json = serde_json::to_string(&record)?;
        self.degraded.put(&mut wtxn, tenant_id, &record_json)?;

        self.emit_event(
            &mut wtxn,
            tenant_id,
            "com.granola.metered_api.degraded_mode.changed",
            tenant_id,
            now_ms,
            serde_json::json!({
                "feature": FEATURE_ID,
                "actor": actor,
                "enabled": enabled,
            }),
        )?;

        wtxn.commit()?;
        Ok(enabled)
    }

    pub fn is_degraded(&self, tenant_id: &str) -> Result<bool, MeteredApiError> {
        validate_tenant_id(tenant_id)?;
        let rtxn = self.env.read_txn()?;
        self.is_degraded_in_txn(&rtxn, tenant_id)
    }

    pub fn list_events(&self, tenant_id: &str) -> Result<Vec<CloudEventRecord>, MeteredApiError> {
        validate_tenant_id(tenant_id)?;
        let prefix = tenant_prefix(tenant_id);
        let rtxn = self.env.read_txn()?;
        let mut events = Vec::new();
        for item in self.events.prefix_iter(&rtxn, &prefix)? {
            let (_k, v) = item?;
            let event: CloudEventRecord = serde_json::from_str(v)?;
            events.push(event);
        }
        Ok(events)
    }

    fn is_degraded_in_txn(
        &self,
        rtxn: &heed::RoTxn<'_>,
        tenant_id: &str,
    ) -> Result<bool, MeteredApiError> {
        match self.degraded.get(rtxn, tenant_id)? {
            Some(raw) => {
                let record: DegradedStateRecord = serde_json::from_str(raw)?;
                Ok(record.enabled)
            }
            None => Ok(false),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_event(
        &self,
        wtxn: &mut heed::RwTxn<'_>,
        tenant_id: &str,
        event_type: &str,
        subject: &str,
        time_ms: u64,
        data: serde_json::Value,
    ) -> Result<(), MeteredApiError> {
        let id = Uuid::new_v4().to_string();
        let event = CloudEventRecord {
            specversion: "1.0".to_string(),
            id: id.clone(),
            source: EVENT_SOURCE.to_string(),
            event_type: event_type.to_string(),
            subject: subject.to_string(),
            tenant_id: tenant_id.to_string(),
            time_ms,
            data,
        };
        let key = format!("{tenant_id}{KEY_SEP}{time_ms:020}{KEY_SEP}{id}");
        let json = serde_json::to_string(&event)?;
        self.events.put(wtxn, &key, &json)?;
        Ok(())
    }
}

fn validate_non_empty(field: &str, value: &str) -> Result<(), MeteredApiError> {
    if value.trim().is_empty() {
        return Err(MeteredApiError::Validation(format!("{field} must not be empty")));
    }
    Ok(())
}

fn validate_tenant_id(tenant_id: &str) -> Result<(), MeteredApiError> {
    validate_non_empty("tenant_id", tenant_id)?;
    if tenant_id.contains(KEY_SEP) {
        return Err(MeteredApiError::Validation("tenant_id must not contain '::'".to_string()));
    }
    Ok(())
}

fn validate_id(field: &str, id: &str) -> Result<(), MeteredApiError> {
    validate_non_empty(field, id)?;
    if id.contains(KEY_SEP) {
        return Err(MeteredApiError::Validation(format!("{field} must not contain '::'")));
    }
    Ok(())
}

fn validate_plan_fields(
    name: &str,
    price_per_1k_usd: f64,
    monthly_quota: u64,
    burst_limit_per_min: u32,
) -> Result<(), MeteredApiError> {
    validate_non_empty("name", name)?;
    if !price_per_1k_usd.is_finite() || price_per_1k_usd < 0.0 {
        return Err(MeteredApiError::Validation(
            "price_per_1k_usd must be a finite non-negative number".to_string(),
        ));
    }
    if monthly_quota == 0 {
        return Err(MeteredApiError::Validation(
            "monthly_quota must be greater than 0".to_string(),
        ));
    }
    if burst_limit_per_min == 0 {
        return Err(MeteredApiError::Validation(
            "burst_limit_per_min must be greater than 0".to_string(),
        ));
    }
    Ok(())
}

fn composite_key(tenant_id: &str, id: &str) -> String {
    format!("{tenant_id}{KEY_SEP}{id}")
}

fn tenant_prefix(tenant_id: &str) -> String {
    format!("{tenant_id}{KEY_SEP}")
}

fn compute_request_hash(req: &CreateApiPlanRequest) -> Result<String, MeteredApiError> {
    let payload = serde_json::to_vec(req)?;
    let mut hasher = Sha256::new();
    hasher.update(payload);
    Ok(hex::encode(hasher.finalize()))
}

#[allow(clippy::too_many_arguments)]
fn compute_ledger_hmac(
    signing_key: &[u8],
    entry_id: &str,
    tenant_id: &str,
    plan_id: &str,
    endpoint: &str,
    request_count: u64,
    cost_usd: f64,
    include_rerank: bool,
    created_at_ms: u64,
) -> Result<String, MeteredApiError> {
    let mut mac = HmacSha256::new_from_slice(signing_key)
        .map_err(|e| MeteredApiError::Validation(format!("invalid signing key: {e}")))?;
    let canonical = format!(
        "{entry_id}|{tenant_id}|{plan_id}|{endpoint}|{request_count}|{cost_usd:.10}|{include_rerank}|{created_at_ms}"
    );
    mac.update(canonical.as_bytes());
    Ok(hex::encode(mac.finalize().into_bytes()))
}

fn current_time_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn open_temp_store() -> (TempDir, MeteredApiStore) {
        let dir = TempDir::new().expect("tempdir");
        let store = MeteredApiStore::open(dir.path()).expect("open store");
        (dir, store)
    }

    fn default_plan_req(name: &str) -> CreateApiPlanRequest {
        CreateApiPlanRequest {
            name: name.to_string(),
            price_per_1k_usd: DEFAULT_PRICE_PER_1K_USD,
            monthly_quota: 100_000,
            burst_limit_per_min: 10_000,
        }
    }

    #[test]
    fn test_crud_and_schema_version() {
        let (_dir, store) = open_temp_store();
        assert_eq!(store.schema_version().unwrap(), "v1");

        let (created, replayed) =
            store.create_plan("tenant-a", "alice", None, default_plan_req("Pro Search")).unwrap();
        assert!(!replayed);
        assert_eq!(created.version, 1);
        assert_eq!(created.tenant_id, "tenant-a");
        assert!((created.price_per_1k_usd - 0.15).abs() < 1e-12);

        let fetched = store.get_plan("tenant-a", &created.id).unwrap();
        assert_eq!(fetched, created);

        let listed = store.list_plans("tenant-a").unwrap();
        assert_eq!(listed.len(), 1);

        let updated = store
            .update_plan(
                "tenant-a",
                "alice",
                &created.id,
                UpdateApiPlanRequest {
                    expected_version: 1,
                    name: Some("Enterprise Search".to_string()),
                    monthly_quota: Some(250_000),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(updated.version, 2);
        assert_eq!(updated.name, "Enterprise Search");
        assert_eq!(updated.monthly_quota, 250_000);

        let deleted = store.delete_plan("tenant-a", "alice", &created.id).unwrap();
        assert!(deleted);
        let deleted_again = store.delete_plan("tenant-a", "alice", &created.id).unwrap();
        assert!(!deleted_again);
        assert!(matches!(
            store.get_plan("tenant-a", &created.id),
            Err(MeteredApiError::NotFound(_))
        ));

        let events = store.list_events("tenant-a").unwrap();
        let types: Vec<&str> = events.iter().map(|e| e.event_type.as_str()).collect();
        assert!(types.contains(&"com.granola.metered_api.plan.created"));
        assert!(types.contains(&"com.granola.metered_api.plan.updated"));
        assert!(types.contains(&"com.granola.metered_api.plan.deleted"));
    }

    #[test]
    fn test_idempotency_replay_and_payload_mismatch() {
        let (_dir, store) = open_temp_store();
        let req = default_plan_req("Idempotent Plan");

        let (p1, replayed1) =
            store.create_plan("tenant-a", "alice", Some("key-123"), req.clone()).unwrap();
        let (p2, replayed2) = store.create_plan("tenant-a", "alice", Some("key-123"), req).unwrap();
        assert!(!replayed1);
        assert!(replayed2);
        assert_eq!(p1, p2);

        let mut different = default_plan_req("Different Plan");
        different.monthly_quota = 500_000;
        let err = store.create_plan("tenant-a", "alice", Some("key-123"), different).unwrap_err();
        assert!(matches!(err, MeteredApiError::Validation(_)));
    }

    #[test]
    fn test_optimistic_version_conflict() {
        let (_dir, store) = open_temp_store();
        let (plan, _) = store
            .create_plan("tenant-a", "alice", None, default_plan_req("Conflict Plan"))
            .unwrap();

        let err = store
            .update_plan(
                "tenant-a",
                "alice",
                &plan.id,
                UpdateApiPlanRequest {
                    expected_version: 99,
                    name: Some("Stale".to_string()),
                    ..Default::default()
                },
            )
            .unwrap_err();
        assert!(matches!(err, MeteredApiError::VersionConflict { expected: 99, actual: 1 }));
    }

    #[test]
    fn test_tenant_isolation() {
        let (_dir, store) = open_temp_store();
        let (plan_a, _) = store
            .create_plan("tenant-a", "alice", None, default_plan_req("Tenant A Plan"))
            .unwrap();
        let (_plan_b, _) =
            store.create_plan("tenant-b", "bob", None, default_plan_req("Tenant B Plan")).unwrap();

        assert_eq!(store.list_plans("tenant-a").unwrap().len(), 1);
        assert_eq!(store.list_plans("tenant-b").unwrap().len(), 1);
        assert!(matches!(
            store.get_plan("tenant-b", &plan_a.id),
            Err(MeteredApiError::NotFound(_))
        ));

        let err = store
            .meter_request(
                "tenant-b",
                "bob",
                b"secret-key",
                MeterUsageRequest {
                    plan_id: plan_a.id.clone(),
                    endpoint: "/v1/hybrid-search".to_string(),
                    request_count: 10,
                    include_rerank: true,
                },
            )
            .unwrap_err();
        assert!(matches!(err, MeteredApiError::NotFound(_)));
    }

    #[test]
    fn test_degraded_mode_gates_mutations() {
        let (_dir, store) = open_temp_store();
        let (plan, _) =
            store.create_plan("tenant-a", "alice", None, default_plan_req("Normal Plan")).unwrap();
        assert!(!store.is_degraded("tenant-a").unwrap());

        assert!(store.set_degraded_mode("tenant-a", "ops", true).unwrap());
        assert!(store.is_degraded("tenant-a").unwrap());

        assert!(matches!(
            store.create_plan("tenant-a", "alice", None, default_plan_req("Blocked")),
            Err(MeteredApiError::DegradedMode(_))
        ));
        assert!(matches!(
            store.update_plan(
                "tenant-a",
                "alice",
                &plan.id,
                UpdateApiPlanRequest {
                    expected_version: 1,
                    name: Some("Blocked".to_string()),
                    ..Default::default()
                }
            ),
            Err(MeteredApiError::DegradedMode(_))
        ));
        assert!(matches!(
            store.meter_request(
                "tenant-a",
                "alice",
                b"k",
                MeterUsageRequest {
                    plan_id: plan.id.clone(),
                    endpoint: "/v1/hybrid-search".to_string(),
                    request_count: 1,
                    include_rerank: true,
                }
            ),
            Err(MeteredApiError::DegradedMode(_))
        ));
        assert!(matches!(
            store.delete_plan("tenant-a", "alice", &plan.id),
            Err(MeteredApiError::DegradedMode(_))
        ));

        // Other tenants remain unaffected.
        assert!(!store.is_degraded("tenant-b").unwrap());
        assert!(store
            .create_plan("tenant-b", "bob", None, default_plan_req("Tenant B Ok"))
            .is_ok());

        // Restoring normal mode re-enables mutations.
        assert!(!store.set_degraded_mode("tenant-a", "ops", false).unwrap());
        assert!(store.get_plan("tenant-a", &plan.id).is_ok());
    }

    #[test]
    fn test_hmac_sha256_ledger_math_and_empty_key_check() {
        let (_dir, store) = open_temp_store();
        let (plan, _) =
            store.create_plan("tenant-a", "alice", None, default_plan_req("Metered Plan")).unwrap();

        let empty_key_err = store
            .meter_request(
                "tenant-a",
                "alice",
                b"",
                MeterUsageRequest {
                    plan_id: plan.id.clone(),
                    endpoint: "/v1/hybrid-search".to_string(),
                    request_count: 1_000,
                    include_rerank: true,
                },
            )
            .unwrap_err();
        assert!(matches!(empty_key_err, MeteredApiError::Validation(_)));

        let signing_key = b"super-secret-tenant-hmac-key";
        let entry = store
            .meter_request(
                "tenant-a",
                "alice",
                signing_key,
                MeterUsageRequest {
                    plan_id: plan.id.clone(),
                    endpoint: "/v1/hybrid-search".to_string(),
                    request_count: 2_000,
                    include_rerank: true,
                },
            )
            .unwrap();

        // $0.15 / 1K * 2K = $0.30
        assert!((entry.cost_usd - 0.30).abs() < 1e-12);
        assert_eq!(entry.request_count, 2_000);
        assert!(entry.include_rerank);

        let expected_sig = compute_ledger_hmac(
            signing_key,
            &entry.id,
            &entry.tenant_id,
            &entry.plan_id,
            &entry.endpoint,
            entry.request_count,
            entry.cost_usd,
            entry.include_rerank,
            entry.created_at_ms,
        )
        .unwrap();
        assert_eq!(entry.hmac_signature, expected_sig);

        let different_sig = compute_ledger_hmac(
            b"wrong-key",
            &entry.id,
            &entry.tenant_id,
            &entry.plan_id,
            &entry.endpoint,
            entry.request_count,
            entry.cost_usd,
            entry.include_rerank,
            entry.created_at_ms,
        )
        .unwrap();
        assert_ne!(entry.hmac_signature, different_sig);

        let ledger = store.list_ledger("tenant-a", &plan.id).unwrap();
        assert_eq!(ledger, vec![entry]);
    }

    #[test]
    fn test_burst_rate_limit_and_quota_exceeded() {
        let (_dir, store) = open_temp_store();
        let (burst_plan, _) = store
            .create_plan(
                "tenant-a",
                "alice",
                None,
                CreateApiPlanRequest {
                    name: "Burst Plan".to_string(),
                    price_per_1k_usd: DEFAULT_PRICE_PER_1K_USD,
                    monthly_quota: 100,
                    burst_limit_per_min: 50,
                },
            )
            .unwrap();

        store
            .meter_request(
                "tenant-a",
                "alice",
                b"key-1",
                MeterUsageRequest {
                    plan_id: burst_plan.id.clone(),
                    endpoint: "/v1/hybrid-search".to_string(),
                    request_count: 40,
                    include_rerank: true,
                },
            )
            .unwrap();

        let rate_err = store
            .meter_request(
                "tenant-a",
                "alice",
                b"key-1",
                MeterUsageRequest {
                    plan_id: burst_plan.id.clone(),
                    endpoint: "/v1/hybrid-search".to_string(),
                    request_count: 15,
                    include_rerank: true,
                },
            )
            .unwrap_err();
        assert!(matches!(rate_err, MeteredApiError::RateLimited(_)));

        let (quota_plan, _) = store
            .create_plan(
                "tenant-a",
                "alice",
                None,
                CreateApiPlanRequest {
                    name: "Quota Plan".to_string(),
                    price_per_1k_usd: DEFAULT_PRICE_PER_1K_USD,
                    monthly_quota: 100,
                    burst_limit_per_min: 1_000,
                },
            )
            .unwrap();

        store
            .meter_request(
                "tenant-a",
                "alice",
                b"key-1",
                MeterUsageRequest {
                    plan_id: quota_plan.id.clone(),
                    endpoint: "/v1/hybrid-search".to_string(),
                    request_count: 80,
                    include_rerank: false,
                },
            )
            .unwrap();

        let quota_err = store
            .meter_request(
                "tenant-a",
                "alice",
                b"key-1",
                MeterUsageRequest {
                    plan_id: quota_plan.id.clone(),
                    endpoint: "/v1/hybrid-search".to_string(),
                    request_count: 25,
                    include_rerank: true,
                },
            )
            .unwrap_err();
        assert!(matches!(quota_err, MeteredApiError::QuotaExceeded(_)));
    }

    #[test]
    fn test_cascading_delete_removes_ledger_and_idempotency() {
        let (_dir, store) = open_temp_store();
        let req = default_plan_req("Cascade Plan");
        let (plan, _) =
            store.create_plan("tenant-a", "alice", Some("idem-cascade"), req.clone()).unwrap();

        store
            .meter_request(
                "tenant-a",
                "alice",
                b"secret",
                MeterUsageRequest {
                    plan_id: plan.id.clone(),
                    endpoint: "/v1/hybrid-search".to_string(),
                    request_count: 500,
                    include_rerank: true,
                },
            )
            .unwrap();
        assert_eq!(store.list_ledger("tenant-a", &plan.id).unwrap().len(), 1);

        assert!(store.delete_plan("tenant-a", "alice", &plan.id).unwrap());
        assert!(store.list_ledger("tenant-a", &plan.id).unwrap().is_empty());

        // Idempotency key was cascaded away, so reusing it creates a fresh plan.
        let (recreated, replayed) =
            store.create_plan("tenant-a", "alice", Some("idem-cascade"), req).unwrap();
        assert!(!replayed);
        assert_ne!(recreated.id, plan.id);
    }
}
