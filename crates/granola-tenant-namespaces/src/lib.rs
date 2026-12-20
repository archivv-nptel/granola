//! R24-F51: Multi-Tenant Per-Customer Isolated Namespaces
//!
//! ACID LMDB (`heed 0.23.0`) persistence for strictly isolated per-customer
//! tenant namespaces with HNSW parameter bounds, deterministic SHA-256 key-prefix
//! derivation, per-namespace token-bucket QoS rate limiting, vector quota
//! enforcement, optimistic locking, idempotency deduplication, per-tenant
//! degraded-mode isolation, cascading delete without resurrection, and
//! immutable CloudEvents 1.0 audit logging.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use heed::types::{SerdeJson, Str};
use heed::{Database, Env, EnvOpenOptions, WithoutTls};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub const FEATURE_ID: &str = "R24-F51";
pub const CLOUD_EVENT_TYPE: &str =
    "com.strataiq.r24.multi_tenant_per_customer_isolated_namespaces.v1";
pub const SCHEMA_VERSION: &str = "20261219_batch10_f51_v1";

const DB_NAMESPACES: &str = "granola_tenant_namespaces_f51";
const DB_IDEMPOTENCY: &str = "granola_tenant_namespaces_f51_idemp";
const DB_EVENTS: &str = "granola_tenant_namespaces_f51_events";
const DB_META: &str = "granola_tenant_namespaces_f51_meta";
const DB_DEGRADED: &str = "granola_tenant_namespaces_f51_degraded";

const HNSW_M_MIN: u32 = 4;
const HNSW_M_MAX: u32 = 64;
const HNSW_EF_MIN: u32 = 16;
const HNSW_EF_MAX: u32 = 512;

#[derive(Debug, Error)]
pub enum NamespaceError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("version conflict: expected {expected}, actual {actual}")]
    Conflict { expected: u64, actual: u64 },
    #[error("rate limited: {0}")]
    RateLimited(String),
    #[error("quota exceeded: {0}")]
    QuotaExceeded(String),
    #[error("storage error: {0}")]
    Storage(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TenantNamespace {
    pub id: String,
    pub tenant_id: String,
    pub name: String,
    pub hnsw_m: u32,
    pub hnsw_ef_construction: u32,
    pub max_vectors: u64,
    pub current_vectors: u64,
    pub qps_quota: u32,
    pub burst_capacity: u32,
    pub r22_isolation_policy: String,
    pub key_prefix_sha256: String,
    pub version: u64,
    pub created_at: String,
    pub updated_at: String,
    pub created_by: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateTenantNamespaceRequest {
    pub name: String,
    pub hnsw_m: u32,
    pub hnsw_ef_construction: u32,
    pub max_vectors: u64,
    pub qps_quota: u32,
    pub burst_capacity: u32,
    pub r22_isolation_policy: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateTenantNamespaceRequest {
    pub expected_version: u64,
    pub name: Option<String>,
    pub hnsw_m: Option<u32>,
    pub hnsw_ef_construction: Option<u32>,
    pub max_vectors: Option<u64>,
    pub qps_quota: Option<u32>,
    pub burst_capacity: Option<u32>,
    pub r22_isolation_policy: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuotaCheckRequest {
    pub requested_tokens: u32,
    pub requested_vectors_delta: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct QuotaCheckResult {
    pub allowed: bool,
    pub remaining_tokens: u32,
    pub projected_vectors: u64,
    pub qos_throttled: bool,
    pub degraded_mode: bool,
    pub key_prefix_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CloudEvent {
    pub specversion: String,
    pub id: String,
    pub source: String,
    pub r#type: String,
    pub subject: String,
    pub time: String,
    pub tenant_id: String,
    pub actor_id: String,
    pub data: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TokenBucketState {
    tokens: f64,
    last_refill_ms: u64,
}

#[derive(Clone)]
pub struct TenantNamespaceStore {
    env: Env<WithoutTls>,
    namespaces: Database<'static, Str, SerdeJson<TenantNamespace>>,
    idempotency: Database<'static, Str, Str>,
    events: Database<'static, Str, SerdeJson<CloudEvent>>,
    meta: Database<'static, Str, Str>,
    degraded: Database<'static, Str, SerdeJson<bool>>,
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// Formats the current UTC timestamp as RFC 3339 (`YYYY-MM-DDTHH:MM:SSZ`).
fn now_rfc3339() -> String {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let days = (secs / 86_400) as i64;
    let time_of_day = secs % 86_400;
    let hour = time_of_day / 3_600;
    let minute = (time_of_day % 3_600) / 60;
    let second = time_of_day % 60;

    // Civil date conversion from Unix epoch days (Howard Hinnant algorithm).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn scoped_key(tenant_id: &str, key: &str) -> String {
    format!("{tenant_id}::{key}")
}

fn tenant_prefix(tenant_id: &str) -> String {
    format!("{tenant_id}::")
}

fn bucket_meta_key(tenant_id: &str, id: &str) -> String {
    format!("bucket::{tenant_id}::{id}")
}

fn seq_meta_key(tenant_id: &str) -> String {
    format!("seq::{tenant_id}")
}

fn validate_non_empty(value: &str, field: &str) -> Result<(), NamespaceError> {
    if value.trim().is_empty() {
        return Err(NamespaceError::Validation(format!("{field} must not be empty")));
    }
    Ok(())
}

fn validate_tenant_id(tenant_id: &str) -> Result<(), NamespaceError> {
    validate_non_empty(tenant_id, "tenant_id")?;
    if tenant_id.contains("::") {
        return Err(NamespaceError::Validation("tenant_id must not contain '::'".to_string()));
    }
    Ok(())
}

fn validate_hnsw_params(hnsw_m: u32, hnsw_ef_construction: u32) -> Result<(), NamespaceError> {
    if !(HNSW_M_MIN..=HNSW_M_MAX).contains(&hnsw_m) {
        return Err(NamespaceError::Validation(format!(
            "hnsw_m must be between {HNSW_M_MIN} and {HNSW_M_MAX}"
        )));
    }
    if !(HNSW_EF_MIN..=HNSW_EF_MAX).contains(&hnsw_ef_construction) {
        return Err(NamespaceError::Validation(format!(
            "hnsw_ef_construction must be between {HNSW_EF_MIN} and {HNSW_EF_MAX}"
        )));
    }
    Ok(())
}

fn validate_quota_params(
    max_vectors: u64,
    qps_quota: u32,
    burst_capacity: u32,
) -> Result<(), NamespaceError> {
    if max_vectors == 0 {
        return Err(NamespaceError::Validation("max_vectors must be > 0".to_string()));
    }
    if qps_quota == 0 {
        return Err(NamespaceError::Validation("qps_quota must be > 0".to_string()));
    }
    if burst_capacity < qps_quota {
        return Err(NamespaceError::Validation("burst_capacity must be >= qps_quota".to_string()));
    }
    Ok(())
}

fn compute_key_prefix_sha256(tenant_id: &str, name: &str, r22_isolation_policy: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(tenant_id.as_bytes());
    hasher.update(b":");
    hasher.update(name.as_bytes());
    hasher.update(b":");
    hasher.update(r22_isolation_policy.as_bytes());
    hex::encode(hasher.finalize())
}

impl TenantNamespaceStore {
    pub fn open(path: &Path) -> Result<Self, NamespaceError> {
        std::fs::create_dir_all(path)
            .map_err(|e| NamespaceError::Storage(format!("create_dir_all failed: {e}")))?;
        let mut opts = EnvOpenOptions::new().read_txn_without_tls();
        opts.map_size(64 * 1024 * 1024).max_dbs(12);
        let env: Env<WithoutTls> = unsafe { opts.open(path) }
            .map_err(|e| NamespaceError::Storage(format!("open lmdb failed: {e}")))?;
        let wtxn = env
            .write_txn()
            .map_err(|e| NamespaceError::Storage(format!("write_txn failed: {e}")))?;
        let heed::CommitOrAbort::Commit((namespaces, idempotency, events, meta, degraded)) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, heed::Error> {
                let namespaces = dbo.create_database(wtxn, Some(DB_NAMESPACES))?;
                let idempotency = dbo.create_database(wtxn, Some(DB_IDEMPOTENCY))?;
                let events = dbo.create_database(wtxn, Some(DB_EVENTS))?;
                let meta = dbo.create_database(wtxn, Some(DB_META))?;
                let degraded = dbo.create_database(wtxn, Some(DB_DEGRADED))?;
                meta.put(wtxn, "schema_version", SCHEMA_VERSION)?;
                Ok(heed::CommitOrAbort::<_, ()>::Commit((
                    namespaces,
                    idempotency,
                    events,
                    meta,
                    degraded,
                )))
            })
            .map_err(|e| NamespaceError::Storage(format!("lmdb init failed: {e:?}")))?
        else {
            return Err(NamespaceError::Storage("lmdb init aborted".to_string()));
        };
        Ok(Self { env, namespaces, idempotency, events, meta, degraded })
    }

    pub fn schema_version(&self) -> Result<String, NamespaceError> {
        let rtxn = self.env.read_txn().map_err(|e| NamespaceError::Storage(e.to_string()))?;
        Ok(self
            .meta
            .get(&rtxn, "schema_version")
            .map_err(|e| NamespaceError::Storage(e.to_string()))?
            .unwrap_or(SCHEMA_VERSION)
            .to_string())
    }

    fn append_event(
        &self,
        wtxn: &mut heed::RwTxn<'_>,
        tenant_id: &str,
        actor_id: &str,
        subject: &str,
        data: serde_json::Value,
    ) -> Result<(), NamespaceError> {
        let seq_key = seq_meta_key(tenant_id);
        let prev_seq = self
            .meta
            .get(wtxn, &seq_key)
            .map_err(|e| NamespaceError::Storage(e.to_string()))?
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let seq = prev_seq + 1;
        let seq_str = seq.to_string();
        self.meta
            .put(wtxn, &seq_key, &seq_str)
            .map_err(|e| NamespaceError::Storage(e.to_string()))?;

        let key = format!("{tenant_id}::{seq:020}");
        let event = CloudEvent {
            specversion: "1.0".to_string(),
            id: Uuid::new_v4().to_string(),
            source: "/api/v2/granola/multi-tenant-per-customer-isolated-namespaces".to_string(),
            r#type: CLOUD_EVENT_TYPE.to_string(),
            subject: subject.to_string(),
            time: now_rfc3339(),
            tenant_id: tenant_id.to_string(),
            actor_id: actor_id.to_string(),
            data,
        };
        self.events.put(wtxn, &key, &event).map_err(|e| NamespaceError::Storage(e.to_string()))
    }

    pub fn create(
        &self,
        tenant_id: &str,
        actor_id: &str,
        idempotency_key: Option<&str>,
        req: CreateTenantNamespaceRequest,
    ) -> Result<(TenantNamespace, bool), NamespaceError> {
        validate_tenant_id(tenant_id)?;
        validate_non_empty(actor_id, "actor_id")?;
        validate_non_empty(&req.name, "name")?;
        validate_non_empty(&req.r22_isolation_policy, "r22_isolation_policy")?;
        validate_hnsw_params(req.hnsw_m, req.hnsw_ef_construction)?;
        validate_quota_params(req.max_vectors, req.qps_quota, req.burst_capacity)?;

        let mut wtxn = self.env.write_txn().map_err(|e| NamespaceError::Storage(e.to_string()))?;
        if let Some(idem) = idempotency_key.filter(|k| !k.trim().is_empty()) {
            let idem_key = scoped_key(tenant_id, idem);
            if let Some(existing_id) = self
                .idempotency
                .get(&wtxn, &idem_key)
                .map_err(|e| NamespaceError::Storage(e.to_string()))?
            {
                let record_key = scoped_key(tenant_id, existing_id);
                if let Some(existing) = self
                    .namespaces
                    .get(&wtxn, &record_key)
                    .map_err(|e| NamespaceError::Storage(e.to_string()))?
                {
                    return Ok((existing, true));
                }
            }
        }

        let id = Uuid::new_v4().to_string();
        let record_key = scoped_key(tenant_id, &id);
        let now = now_rfc3339();
        let digest = compute_key_prefix_sha256(tenant_id, &req.name, &req.r22_isolation_policy);

        let ns = TenantNamespace {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            name: req.name,
            hnsw_m: req.hnsw_m,
            hnsw_ef_construction: req.hnsw_ef_construction,
            max_vectors: req.max_vectors,
            current_vectors: 0,
            qps_quota: req.qps_quota,
            burst_capacity: req.burst_capacity,
            r22_isolation_policy: req.r22_isolation_policy,
            key_prefix_sha256: digest,
            version: 1,
            created_at: now.clone(),
            updated_at: now,
            created_by: actor_id.to_string(),
        };

        self.namespaces
            .put(&mut wtxn, &record_key, &ns)
            .map_err(|e| NamespaceError::Storage(e.to_string()))?;

        let bucket =
            TokenBucketState { tokens: f64::from(ns.burst_capacity), last_refill_ms: now_ms() };
        let bucket_json =
            serde_json::to_string(&bucket).map_err(|e| NamespaceError::Storage(e.to_string()))?;
        self.meta
            .put(&mut wtxn, &bucket_meta_key(tenant_id, &id), &bucket_json)
            .map_err(|e| NamespaceError::Storage(e.to_string()))?;

        if let Some(idem) = idempotency_key.filter(|k| !k.trim().is_empty()) {
            let idem_key = scoped_key(tenant_id, idem);
            self.idempotency
                .put(&mut wtxn, &idem_key, &id)
                .map_err(|e| NamespaceError::Storage(e.to_string()))?;
        }

        self.append_event(
            &mut wtxn,
            tenant_id,
            actor_id,
            &id,
            serde_json::json!({
                "action": "namespace.created",
                "feature_id": FEATURE_ID,
                "name": ns.name,
                "key_prefix_sha256": ns.key_prefix_sha256,
            }),
        )?;

        wtxn.commit().map_err(|e| NamespaceError::Storage(e.to_string()))?;
        Ok((ns, false))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<TenantNamespace, NamespaceError> {
        validate_tenant_id(tenant_id)?;
        let rtxn = self.env.read_txn().map_err(|e| NamespaceError::Storage(e.to_string()))?;
        let key = scoped_key(tenant_id, id);
        self.namespaces
            .get(&rtxn, &key)
            .map_err(|e| NamespaceError::Storage(e.to_string()))?
            .ok_or_else(|| NamespaceError::NotFound(format!("namespace '{id}' not found")))
    }

    pub fn list(&self, tenant_id: &str) -> Result<Vec<TenantNamespace>, NamespaceError> {
        validate_tenant_id(tenant_id)?;
        let rtxn = self.env.read_txn().map_err(|e| NamespaceError::Storage(e.to_string()))?;
        let prefix = tenant_prefix(tenant_id);
        let mut out = Vec::new();
        for item in self
            .namespaces
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| NamespaceError::Storage(e.to_string()))?
        {
            let (_, val) = item.map_err(|e| NamespaceError::Storage(e.to_string()))?;
            out.push(val);
        }
        Ok(out)
    }

    pub fn update(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        req: UpdateTenantNamespaceRequest,
    ) -> Result<TenantNamespace, NamespaceError> {
        validate_tenant_id(tenant_id)?;
        validate_non_empty(actor_id, "actor_id")?;

        let mut wtxn = self.env.write_txn().map_err(|e| NamespaceError::Storage(e.to_string()))?;
        let key = scoped_key(tenant_id, id);
        let mut ns = self
            .namespaces
            .get(&wtxn, &key)
            .map_err(|e| NamespaceError::Storage(e.to_string()))?
            .ok_or_else(|| NamespaceError::NotFound(format!("namespace '{id}' not found")))?;

        if ns.version != req.expected_version {
            return Err(NamespaceError::Conflict {
                expected: req.expected_version,
                actual: ns.version,
            });
        }

        if let Some(name) = req.name {
            validate_non_empty(&name, "name")?;
            ns.name = name;
        }
        let next_m = req.hnsw_m.unwrap_or(ns.hnsw_m);
        let next_ef = req.hnsw_ef_construction.unwrap_or(ns.hnsw_ef_construction);
        validate_hnsw_params(next_m, next_ef)?;
        ns.hnsw_m = next_m;
        ns.hnsw_ef_construction = next_ef;

        let next_max_vectors = req.max_vectors.unwrap_or(ns.max_vectors);
        let next_qps = req.qps_quota.unwrap_or(ns.qps_quota);
        let next_burst = req.burst_capacity.unwrap_or(ns.burst_capacity);
        validate_quota_params(next_max_vectors, next_qps, next_burst)?;
        if next_max_vectors < ns.current_vectors {
            return Err(NamespaceError::Validation(
                "max_vectors cannot be less than current_vectors".to_string(),
            ));
        }
        ns.max_vectors = next_max_vectors;
        ns.qps_quota = next_qps;
        ns.burst_capacity = next_burst;

        if let Some(policy) = req.r22_isolation_policy {
            validate_non_empty(&policy, "r22_isolation_policy")?;
            ns.r22_isolation_policy = policy;
        }

        ns.key_prefix_sha256 =
            compute_key_prefix_sha256(tenant_id, &ns.name, &ns.r22_isolation_policy);
        ns.version += 1;
        ns.updated_at = now_rfc3339();

        self.namespaces
            .put(&mut wtxn, &key, &ns)
            .map_err(|e| NamespaceError::Storage(e.to_string()))?;

        // Clamp existing token bucket down if burst capacity was lowered.
        let bkey = bucket_meta_key(tenant_id, id);
        if let Some(raw) =
            self.meta.get(&wtxn, &bkey).map_err(|e| NamespaceError::Storage(e.to_string()))?
        {
            if let Ok(mut bucket) = serde_json::from_str::<TokenBucketState>(raw) {
                let cap = f64::from(ns.burst_capacity);
                if bucket.tokens > cap {
                    bucket.tokens = cap;
                    let json = serde_json::to_string(&bucket)
                        .map_err(|e| NamespaceError::Storage(e.to_string()))?;
                    self.meta
                        .put(&mut wtxn, &bkey, &json)
                        .map_err(|e| NamespaceError::Storage(e.to_string()))?;
                }
            }
        }

        self.append_event(
            &mut wtxn,
            tenant_id,
            actor_id,
            id,
            serde_json::json!({
                "action": "namespace.updated",
                "feature_id": FEATURE_ID,
                "version": ns.version,
                "key_prefix_sha256": ns.key_prefix_sha256,
            }),
        )?;

        wtxn.commit().map_err(|e| NamespaceError::Storage(e.to_string()))?;
        Ok(ns)
    }

    pub fn delete(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
    ) -> Result<bool, NamespaceError> {
        validate_tenant_id(tenant_id)?;
        validate_non_empty(actor_id, "actor_id")?;

        let mut wtxn = self.env.write_txn().map_err(|e| NamespaceError::Storage(e.to_string()))?;
        let key = scoped_key(tenant_id, id);
        if self
            .namespaces
            .get(&wtxn, &key)
            .map_err(|e| NamespaceError::Storage(e.to_string()))?
            .is_none()
        {
            return Err(NamespaceError::NotFound(format!("namespace '{id}' not found")));
        }

        self.namespaces
            .delete(&mut wtxn, &key)
            .map_err(|e| NamespaceError::Storage(e.to_string()))?;

        // Remove token-bucket state to prevent stale resurrection.
        let bkey = bucket_meta_key(tenant_id, id);
        let _ = self
            .meta
            .delete(&mut wtxn, &bkey)
            .map_err(|e| NamespaceError::Storage(e.to_string()))?;

        // Cascade-delete idempotency mappings pointing to this namespace.
        let prefix = tenant_prefix(tenant_id);
        let mut idem_to_delete = Vec::new();
        for item in self
            .idempotency
            .prefix_iter(&wtxn, &prefix)
            .map_err(|e| NamespaceError::Storage(e.to_string()))?
        {
            let (k, v) = item.map_err(|e| NamespaceError::Storage(e.to_string()))?;
            if v == id {
                idem_to_delete.push(k.to_string());
            }
        }
        for k in idem_to_delete {
            self.idempotency
                .delete(&mut wtxn, &k)
                .map_err(|e| NamespaceError::Storage(e.to_string()))?;
        }

        // CloudEvents audit trail is immutable and intentionally survives delete.
        self.append_event(
            &mut wtxn,
            tenant_id,
            actor_id,
            id,
            serde_json::json!({
                "action": "namespace.deleted",
                "feature_id": FEATURE_ID,
            }),
        )?;

        wtxn.commit().map_err(|e| NamespaceError::Storage(e.to_string()))?;
        Ok(true)
    }

    pub fn check_qos_quota(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        req: QuotaCheckRequest,
    ) -> Result<QuotaCheckResult, NamespaceError> {
        validate_tenant_id(tenant_id)?;
        validate_non_empty(actor_id, "actor_id")?;

        let mut wtxn = self.env.write_txn().map_err(|e| NamespaceError::Storage(e.to_string()))?;
        let degraded_mode = self
            .degraded
            .get(&wtxn, tenant_id)
            .map_err(|e| NamespaceError::Storage(e.to_string()))?
            .unwrap_or(false);

        let key = scoped_key(tenant_id, id);
        let mut ns = self
            .namespaces
            .get(&wtxn, &key)
            .map_err(|e| NamespaceError::Storage(e.to_string()))?
            .ok_or_else(|| NamespaceError::NotFound(format!("namespace '{id}' not found")))?;

        let bkey = bucket_meta_key(tenant_id, id);
        let current_ms = now_ms();
        let cap = f64::from(ns.burst_capacity);
        let mut bucket = match self
            .meta
            .get(&wtxn, &bkey)
            .map_err(|e| NamespaceError::Storage(e.to_string()))?
        {
            Some(raw) => serde_json::from_str::<TokenBucketState>(raw)
                .unwrap_or(TokenBucketState { tokens: cap, last_refill_ms: current_ms }),
            None => TokenBucketState { tokens: cap, last_refill_ms: current_ms },
        };

        // Refill tokens based on elapsed time and configured QPS quota.
        let elapsed_secs = current_ms.saturating_sub(bucket.last_refill_ms) as f64 / 1000.0;
        if elapsed_secs > 0.0 {
            bucket.tokens = (bucket.tokens + elapsed_secs * f64::from(ns.qps_quota)).min(cap);
            bucket.last_refill_ms = current_ms;
        }

        let needed = f64::from(req.requested_tokens);
        if bucket.tokens < needed {
            return Err(NamespaceError::RateLimited(format!(
                "insufficient QoS tokens: requested {}, available {:.2}",
                req.requested_tokens, bucket.tokens
            )));
        }

        let projected = ns
            .current_vectors
            .checked_add(req.requested_vectors_delta)
            .ok_or_else(|| NamespaceError::QuotaExceeded("vector count overflow".to_string()))?;
        if projected > ns.max_vectors {
            return Err(NamespaceError::QuotaExceeded(format!(
                "projected vectors {projected} exceed max_vectors {}",
                ns.max_vectors
            )));
        }

        bucket.tokens = (bucket.tokens - needed).max(0.0);
        let remaining_tokens = bucket.tokens.floor() as u32;
        let bucket_json =
            serde_json::to_string(&bucket).map_err(|e| NamespaceError::Storage(e.to_string()))?;
        self.meta
            .put(&mut wtxn, &bkey, &bucket_json)
            .map_err(|e| NamespaceError::Storage(e.to_string()))?;

        ns.current_vectors = projected;
        ns.updated_at = now_rfc3339();
        self.namespaces
            .put(&mut wtxn, &key, &ns)
            .map_err(|e| NamespaceError::Storage(e.to_string()))?;

        self.append_event(
            &mut wtxn,
            tenant_id,
            actor_id,
            id,
            serde_json::json!({
                "action": "namespace.quota_checked",
                "feature_id": FEATURE_ID,
                "requested_tokens": req.requested_tokens,
                "requested_vectors_delta": req.requested_vectors_delta,
                "remaining_tokens": remaining_tokens,
                "projected_vectors": projected,
                "degraded_mode": degraded_mode,
            }),
        )?;

        wtxn.commit().map_err(|e| NamespaceError::Storage(e.to_string()))?;

        Ok(QuotaCheckResult {
            allowed: true,
            remaining_tokens,
            projected_vectors: projected,
            qos_throttled: false,
            degraded_mode,
            key_prefix_sha256: ns.key_prefix_sha256,
        })
    }

    pub fn set_degraded_mode(
        &self,
        tenant_id: &str,
        actor_id: &str,
        enabled: bool,
    ) -> Result<(), NamespaceError> {
        validate_tenant_id(tenant_id)?;
        validate_non_empty(actor_id, "actor_id")?;

        let mut wtxn = self.env.write_txn().map_err(|e| NamespaceError::Storage(e.to_string()))?;
        self.degraded
            .put(&mut wtxn, tenant_id, &enabled)
            .map_err(|e| NamespaceError::Storage(e.to_string()))?;
        self.append_event(
            &mut wtxn,
            tenant_id,
            actor_id,
            tenant_id,
            serde_json::json!({
                "action": "namespace.degraded_mode_updated",
                "feature_id": FEATURE_ID,
                "enabled": enabled,
            }),
        )?;
        wtxn.commit().map_err(|e| NamespaceError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn is_degraded(&self, tenant_id: &str) -> Result<bool, NamespaceError> {
        validate_tenant_id(tenant_id)?;
        let rtxn = self.env.read_txn().map_err(|e| NamespaceError::Storage(e.to_string()))?;
        Ok(self
            .degraded
            .get(&rtxn, tenant_id)
            .map_err(|e| NamespaceError::Storage(e.to_string()))?
            .unwrap_or(false))
    }

    pub fn list_events(&self, tenant_id: &str) -> Result<Vec<CloudEvent>, NamespaceError> {
        validate_tenant_id(tenant_id)?;
        let rtxn = self.env.read_txn().map_err(|e| NamespaceError::Storage(e.to_string()))?;
        let prefix = tenant_prefix(tenant_id);
        let mut out = Vec::new();
        for item in self
            .events
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| NamespaceError::Storage(e.to_string()))?
        {
            let (_, val) = item.map_err(|e| NamespaceError::Storage(e.to_string()))?;
            out.push(val);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn sample_req(name: &str) -> CreateTenantNamespaceRequest {
        CreateTenantNamespaceRequest {
            name: name.to_string(),
            hnsw_m: 16,
            hnsw_ef_construction: 200,
            max_vectors: 100_000,
            qps_quota: 50,
            burst_capacity: 100,
            r22_isolation_policy: "strict-tenant-prefix-v1".to_string(),
        }
    }

    #[test]
    fn crud_and_persistence_across_reopen() {
        let dir = tempdir().unwrap();
        let created_id = {
            let store = TenantNamespaceStore::open(dir.path()).unwrap();
            assert_eq!(store.schema_version().unwrap(), SCHEMA_VERSION);
            let (ns, dedup) =
                store.create("tenant-a", "actor-1", None, sample_req("orders")).unwrap();
            assert!(!dedup);
            assert_eq!(ns.tenant_id, "tenant-a");
            assert_eq!(ns.name, "orders");
            assert_eq!(ns.version, 1);
            assert_eq!(ns.current_vectors, 0);
            assert_eq!(ns.created_by, "actor-1");
            ns.id
        };

        let reopened = TenantNamespaceStore::open(dir.path()).unwrap();
        let fetched = reopened.get("tenant-a", &created_id).unwrap();
        assert_eq!(fetched.name, "orders");
        assert_eq!(reopened.list("tenant-a").unwrap().len(), 1);

        let updated = reopened
            .update(
                "tenant-a",
                "actor-2",
                &created_id,
                UpdateTenantNamespaceRequest {
                    expected_version: 1,
                    name: Some("orders-v2".to_string()),
                    hnsw_m: Some(32),
                    hnsw_ef_construction: Some(256),
                    max_vectors: Some(250_000),
                    qps_quota: None,
                    burst_capacity: None,
                    r22_isolation_policy: None,
                },
            )
            .unwrap();
        assert_eq!(updated.version, 2);
        assert_eq!(updated.name, "orders-v2");
        assert_eq!(updated.hnsw_m, 32);

        assert!(reopened.delete("tenant-a", "actor-2", &created_id).unwrap());
        assert!(matches!(reopened.get("tenant-a", &created_id), Err(NamespaceError::NotFound(_))));
        assert!(reopened.list("tenant-a").unwrap().is_empty());
    }

    #[test]
    fn idempotency_deduplication_returns_existing() {
        let dir = tempdir().unwrap();
        let store = TenantNamespaceStore::open(dir.path()).unwrap();
        let (first, dedup1) =
            store.create("tenant-a", "actor-1", Some("idem-key-1"), sample_req("docs")).unwrap();
        let (second, dedup2) =
            store.create("tenant-a", "actor-1", Some("idem-key-1"), sample_req("docs-2")).unwrap();

        assert!(!dedup1);
        assert!(dedup2);
        assert_eq!(first.id, second.id);
        assert_eq!(second.name, "docs");
        assert_eq!(store.list("tenant-a").unwrap().len(), 1);
    }

    #[test]
    fn cross_tenant_idor_isolation_returns_not_found() {
        let dir = tempdir().unwrap();
        let store = TenantNamespaceStore::open(dir.path()).unwrap();
        let (ns, _) = store.create("tenant-a", "actor-a", None, sample_req("private")).unwrap();

        assert!(matches!(store.get("tenant-b", &ns.id), Err(NamespaceError::NotFound(_))));
        assert!(store.list("tenant-b").unwrap().is_empty());
        assert!(matches!(
            store.delete("tenant-b", "actor-b", &ns.id),
            Err(NamespaceError::NotFound(_))
        ));
        assert!(matches!(
            store.update(
                "tenant-b",
                "actor-b",
                &ns.id,
                UpdateTenantNamespaceRequest {
                    expected_version: 1,
                    name: Some("hijacked".to_string()),
                    hnsw_m: None,
                    hnsw_ef_construction: None,
                    max_vectors: None,
                    qps_quota: None,
                    burst_capacity: None,
                    r22_isolation_policy: None,
                },
            ),
            Err(NamespaceError::NotFound(_))
        ));
    }

    #[test]
    fn optimistic_locking_conflict_detected() {
        let dir = tempdir().unwrap();
        let store = TenantNamespaceStore::open(dir.path()).unwrap();
        let (ns, _) = store.create("tenant-a", "actor-1", None, sample_req("idx")).unwrap();

        let err = store
            .update(
                "tenant-a",
                "actor-1",
                &ns.id,
                UpdateTenantNamespaceRequest {
                    expected_version: 5,
                    name: Some("idx-new".to_string()),
                    hnsw_m: None,
                    hnsw_ef_construction: None,
                    max_vectors: None,
                    qps_quota: None,
                    burst_capacity: None,
                    r22_isolation_policy: None,
                },
            )
            .unwrap_err();
        assert!(matches!(err, NamespaceError::Conflict { expected: 5, actual: 1 }));
    }

    #[test]
    fn validation_rejects_invalid_bounds_and_empty_fields() {
        let dir = tempdir().unwrap();
        let store = TenantNamespaceStore::open(dir.path()).unwrap();

        let mut bad_m = sample_req("bad-m");
        bad_m.hnsw_m = 2;
        assert!(matches!(
            store.create("t1", "u1", None, bad_m),
            Err(NamespaceError::Validation(_))
        ));

        let mut bad_ef = sample_req("bad-ef");
        bad_ef.hnsw_ef_construction = 1024;
        assert!(matches!(
            store.create("t1", "u1", None, bad_ef),
            Err(NamespaceError::Validation(_))
        ));

        let mut bad_burst = sample_req("bad-burst");
        bad_burst.qps_quota = 50;
        bad_burst.burst_capacity = 25;
        assert!(matches!(
            store.create("t1", "u1", None, bad_burst),
            Err(NamespaceError::Validation(_))
        ));

        let mut bad_max = sample_req("bad-max");
        bad_max.max_vectors = 0;
        assert!(matches!(
            store.create("t1", "u1", None, bad_max),
            Err(NamespaceError::Validation(_))
        ));

        let mut bad_policy = sample_req("bad-policy");
        bad_policy.r22_isolation_policy = "   ".to_string();
        assert!(matches!(
            store.create("t1", "u1", None, bad_policy),
            Err(NamespaceError::Validation(_))
        ));

        assert!(matches!(
            store.create("bad::tenant", "u1", None, sample_req("ok")),
            Err(NamespaceError::Validation(_))
        ));
    }

    #[test]
    fn token_bucket_qos_rate_limiting() {
        let dir = tempdir().unwrap();
        let store = TenantNamespaceStore::open(dir.path()).unwrap();
        let req = CreateTenantNamespaceRequest {
            name: "qos-ns".to_string(),
            hnsw_m: 16,
            hnsw_ef_construction: 128,
            max_vectors: 10_000,
            qps_quota: 5,
            burst_capacity: 10,
            r22_isolation_policy: "strict-v1".to_string(),
        };
        let (ns, _) = store.create("t1", "u1", None, req).unwrap();

        let ok = store
            .check_qos_quota(
                "t1",
                "u1",
                &ns.id,
                QuotaCheckRequest { requested_tokens: 7, requested_vectors_delta: 100 },
            )
            .unwrap();
        assert!(ok.allowed);
        assert!(!ok.qos_throttled);
        assert_eq!(ok.projected_vectors, 100);
        assert!(ok.remaining_tokens <= 3);

        let err = store
            .check_qos_quota(
                "t1",
                "u1",
                &ns.id,
                QuotaCheckRequest { requested_tokens: 6, requested_vectors_delta: 1 },
            )
            .unwrap_err();
        assert!(matches!(err, NamespaceError::RateLimited(_)));

        // Rejected rate-limited call must not increment current_vectors.
        assert_eq!(store.get("t1", &ns.id).unwrap().current_vectors, 100);
    }

    #[test]
    fn vector_quota_enforcement() {
        let dir = tempdir().unwrap();
        let store = TenantNamespaceStore::open(dir.path()).unwrap();
        let mut req = sample_req("capped");
        req.max_vectors = 500;
        let (ns, _) = store.create("t1", "u1", None, req).unwrap();

        let res = store
            .check_qos_quota(
                "t1",
                "u1",
                &ns.id,
                QuotaCheckRequest { requested_tokens: 1, requested_vectors_delta: 400 },
            )
            .unwrap();
        assert_eq!(res.projected_vectors, 400);

        let err = store
            .check_qos_quota(
                "t1",
                "u1",
                &ns.id,
                QuotaCheckRequest { requested_tokens: 1, requested_vectors_delta: 101 },
            )
            .unwrap_err();
        assert!(matches!(err, NamespaceError::QuotaExceeded(_)));
        assert_eq!(store.get("t1", &ns.id).unwrap().current_vectors, 400);
    }

    #[test]
    fn per_tenant_degraded_mode_isolation() {
        let dir = tempdir().unwrap();
        let store = TenantNamespaceStore::open(dir.path()).unwrap();
        let (ns_a, _) = store.create("tenant-a", "u1", None, sample_req("a")).unwrap();
        let (ns_b, _) = store.create("tenant-b", "u2", None, sample_req("b")).unwrap();

        assert!(!store.is_degraded("tenant-a").unwrap());
        assert!(!store.is_degraded("tenant-b").unwrap());

        store.set_degraded_mode("tenant-a", "ops", true).unwrap();
        assert!(store.is_degraded("tenant-a").unwrap());
        assert!(!store.is_degraded("tenant-b").unwrap());

        let res_a = store
            .check_qos_quota(
                "tenant-a",
                "u1",
                &ns_a.id,
                QuotaCheckRequest { requested_tokens: 1, requested_vectors_delta: 1 },
            )
            .unwrap();
        let res_b = store
            .check_qos_quota(
                "tenant-b",
                "u2",
                &ns_b.id,
                QuotaCheckRequest { requested_tokens: 1, requested_vectors_delta: 1 },
            )
            .unwrap();
        assert!(res_a.degraded_mode);
        assert!(!res_b.degraded_mode);
    }

    #[test]
    fn sha256_key_prefix_digest_is_deterministic() {
        let dir = tempdir().unwrap();
        let store = TenantNamespaceStore::open(dir.path()).unwrap();
        let (ns1, _) = store.create("tenant-x", "u1", None, sample_req("catalog")).unwrap();
        let (ns2, _) = store.create("tenant-x", "u1", None, sample_req("catalog")).unwrap();
        let (ns3, _) = store.create("tenant-y", "u1", None, sample_req("catalog")).unwrap();

        assert_eq!(ns1.key_prefix_sha256.len(), 64);
        assert_eq!(ns1.key_prefix_sha256, ns2.key_prefix_sha256);
        assert_ne!(ns1.key_prefix_sha256, ns3.key_prefix_sha256);

        let expected = compute_key_prefix_sha256("tenant-x", "catalog", "strict-tenant-prefix-v1");
        assert_eq!(ns1.key_prefix_sha256, expected);
    }

    #[test]
    fn cloudevents_audit_ledger_survives_delete() {
        let dir = tempdir().unwrap();
        let store = TenantNamespaceStore::open(dir.path()).unwrap();
        let (ns, _) =
            store.create("tenant-a", "actor-1", Some("idem-del"), sample_req("temp")).unwrap();
        store
            .check_qos_quota(
                "tenant-a",
                "actor-1",
                &ns.id,
                QuotaCheckRequest { requested_tokens: 2, requested_vectors_delta: 10 },
            )
            .unwrap();
        store.delete("tenant-a", "actor-2", &ns.id).unwrap();

        let events = store.list_events("tenant-a").unwrap();
        assert_eq!(events.len(), 3);
        assert!(events.iter().all(|e| e.specversion == "1.0" && e.r#type == CLOUD_EVENT_TYPE));
        assert_eq!(events[0].data["action"], "namespace.created");
        assert_eq!(events[1].data["action"], "namespace.quota_checked");
        assert_eq!(events[2].data["action"], "namespace.deleted");

        // Deleting namespace must not leak events to another tenant.
        assert!(store.list_events("tenant-b").unwrap().is_empty());

        // Re-creating with the same idempotency key must not resurrect deleted namespace.
        let (recreated, dedup) =
            store.create("tenant-a", "actor-1", Some("idem-del"), sample_req("temp")).unwrap();
        assert!(!dedup);
        assert_ne!(recreated.id, ns.id);
    }

    #[test]
    fn tenant_prefix_does_not_collide_between_similar_ids() {
        let dir = tempdir().unwrap();
        let store = TenantNamespaceStore::open(dir.path()).unwrap();
        store.create("t1", "u1", None, sample_req("ns1")).unwrap();
        store.create("t10", "u1", None, sample_req("ns2")).unwrap();

        assert_eq!(store.list("t1").unwrap().len(), 1);
        assert_eq!(store.list("t10").unwrap().len(), 1);
        assert_eq!(store.list_events("t1").unwrap().len(), 1);
        assert_eq!(store.list_events("t10").unwrap().len(), 1);
    }
}
