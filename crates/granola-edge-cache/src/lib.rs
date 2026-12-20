//! Granola `R24-F21` — Edge Caching, Streaming & Latency Optimization (`internal.core.v1`).
//!
//! Provides ACID LMDB (`heed`) persistence for edge cache policy records
//! (`granola_perf_benchmark_runs_f21`), deterministic SHA-256 singleflight request-coalescing
//! keys, P95 latency reduction & SLA evaluation (`>= 40%`), per-tenant sliding-window circuit
//! breaker (5 failures in 30s), adaptive token-bucket rate limiter, `Idempotency-Key`
//! deduplication, optimistic locking, per-tenant `[SES-2]` degraded-mode flags, cascading deletes
//! without resurrection, and an immutable CloudEvents 1.0 audit ledger.

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use heed::types::{SerdeJson, Str};
use heed::{Database, Env, EnvOpenOptions, WithoutTls};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub const FEATURE_ID: &str = "R24-F21";
pub const CONTRACT_ID: &str = "internal.core.v1";
pub const CLOUDEVENT_TYPE: &str = "com.strataiq.r24.edge_caching_streaming_latency_optimization.v1";
pub const TABLE_NAME: &str = "granola_perf_benchmark_runs_f21";

const MAX_LMDB_DBS: u32 = 8;
const LMDB_MAP_SIZE: usize = 64 * 1024 * 1024;
const MIN_TTL_SECS: u64 = 1;
const MAX_TTL_SECS: u64 = 86_400;
const SLA_MIN_REDUCTION_PCT: i64 = 40;
const CIRCUIT_FAILURE_THRESHOLD: usize = 5;
const CIRCUIT_WINDOW: Duration = Duration::from_secs(30);
const DEFAULT_BUCKET_CAPACITY: f64 = 20.0;
const DEFAULT_REFILL_PER_SEC: f64 = 10.0;
const VALID_STATUSES: &[&str] = &["active", "paused", "degraded"];

#[derive(Debug, Error)]
pub enum EdgeCacheError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("edge cache policy not found: {0}")]
    NotFound(String),
    #[error("version conflict: expected {expected}, actual {actual}")]
    VersionConflict { expected: u64, actual: u64 },
    #[error("rate limited: {0}")]
    RateLimited(String),
    #[error("circuit open: {0}")]
    CircuitOpen(String),
    #[error("storage error: {0}")]
    Storage(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateEdgePolicyInput {
    pub route_pattern: String,
    pub ttl_secs: u64,
    pub singleflight_enabled: bool,
    pub baseline_p95_ms: u64,
    pub observed_p95_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateEdgePolicyInput {
    pub expected_version: u64,
    pub ttl_secs: Option<u64>,
    pub singleflight_enabled: Option<bool>,
    pub observed_p95_ms: Option<u64>,
    pub status: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EdgeCachePolicyRecord {
    pub id: String,
    pub tenant_id: String,
    pub route_pattern: String,
    pub singleflight_key: String,
    pub ttl_secs: u64,
    pub singleflight_enabled: bool,
    pub baseline_p95_ms: u64,
    pub observed_p95_ms: u64,
    pub latency_reduction_pct: i64,
    pub sla_met: bool,
    pub status: String,
    pub version: u64,
    pub created_by: String,
    pub updated_by: String,
    pub created_at: u64,
    pub updated_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CloudEventEnvelope {
    pub specversion: String,
    pub id: String,
    #[serde(rename = "type")]
    pub event_type: String,
    pub source: String,
    pub subject: String,
    pub time: u64,
    pub tenant_id: String,
    pub actor_id: String,
    pub action: String,
    pub data: serde_json::Value,
}

#[derive(Debug, Clone)]
struct TokenBucket {
    tokens: f64,
    capacity: f64,
    refill_per_sec: f64,
    last_refill: Instant,
}

impl TokenBucket {
    fn new(capacity: f64, refill_per_sec: f64) -> Self {
        Self { tokens: capacity, capacity, refill_per_sec, last_refill: Instant::now() }
    }

    fn try_consume(&mut self, amount: f64, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.last_refill).as_secs_f64();
        self.tokens = (self.tokens + elapsed * self.refill_per_sec).min(self.capacity);
        self.last_refill = now;
        if self.tokens >= amount {
            self.tokens -= amount;
            true
        } else {
            false
        }
    }
}

/// Computes a deterministic SHA-256 singleflight request-coalescing digest for a tenant and route.
pub fn compute_singleflight_key(tenant_id: &str, route_pattern: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(tenant_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(route_pattern.trim().as_bytes());
    hex::encode(hasher.finalize())
}

/// Computes P95 latency reduction percentage and whether the `>= 40%` SLA target is met.
///
/// Uses `i128` arithmetic to avoid underflow when `observed_p95_ms > baseline_p95_ms`.
pub fn compute_latency_reduction(
    baseline_p95_ms: u64,
    observed_p95_ms: u64,
) -> Result<(i64, bool), EdgeCacheError> {
    if baseline_p95_ms == 0 {
        return Err(EdgeCacheError::Validation(
            "baseline_p95_ms must be greater than 0".to_string(),
        ));
    }
    let reduction = ((i128::from(baseline_p95_ms) - i128::from(observed_p95_ms)) * 100)
        / i128::from(baseline_p95_ms);
    let reduction_pct = i64::try_from(reduction).map_err(|_| {
        EdgeCacheError::Validation("latency reduction percentage overflowed i64".to_string())
    })?;
    Ok((reduction_pct, reduction_pct >= SLA_MIN_REDUCTION_PCT))
}

pub struct EdgeCacheStore {
    env: Env<WithoutTls>,
    policies: Database<'static, Str, SerdeJson<EdgeCachePolicyRecord>>,
    idempotency: Database<'static, Str, SerdeJson<String>>,
    events: Database<'static, Str, SerdeJson<CloudEventEnvelope>>,
    degraded: Database<'static, Str, SerdeJson<bool>>,
    circuit_failures: Mutex<HashMap<String, VecDeque<Instant>>>,
    rate_limiters: Mutex<HashMap<String, TokenBucket>>,
    bucket_capacity: f64,
    bucket_refill_per_sec: f64,
}

impl EdgeCacheStore {
    pub fn open(path: &Path) -> Result<Self, EdgeCacheError> {
        Self::open_with_rate_limit(path, DEFAULT_BUCKET_CAPACITY, DEFAULT_REFILL_PER_SEC)
    }

    pub fn open_with_rate_limit(
        path: &Path,
        bucket_capacity: f64,
        bucket_refill_per_sec: f64,
    ) -> Result<Self, EdgeCacheError> {
        if bucket_capacity <= 0.0 || bucket_refill_per_sec < 0.0 {
            return Err(EdgeCacheError::Validation(
                "invalid rate limiter configuration".to_string(),
            ));
        }
        fs::create_dir_all(path).map_err(|e| EdgeCacheError::Storage(e.to_string()))?;
        let mut options = EnvOpenOptions::new().read_txn_without_tls();
        options.map_size(LMDB_MAP_SIZE).max_dbs(MAX_LMDB_DBS);
        // SAFETY: Environment is owned exclusively by this store instance with WithoutTls enabled.
        let env =
            unsafe { options.open(path) }.map_err(|e| EdgeCacheError::Storage(e.to_string()))?;
        let wtxn = env.write_txn().map_err(|e| EdgeCacheError::Storage(e.to_string()))?;
        let heed::CommitOrAbort::Commit((policies, idempotency, events, degraded)) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, heed::Error> {
                let policies = dbo.create_database(wtxn, Some("policies"))?;
                let idempotency = dbo.create_database(wtxn, Some("idempotency"))?;
                let events = dbo.create_database(wtxn, Some("events"))?;
                let degraded = dbo.create_database(wtxn, Some("degraded"))?;
                Ok(heed::CommitOrAbort::<_, ()>::Commit((policies, idempotency, events, degraded)))
            })
            .map_err(|e| EdgeCacheError::Storage(format!("lmdb init failed: {e:?}")))?
        else {
            return Err(EdgeCacheError::Storage("lmdb init aborted".to_string()));
        };
        Ok(Self {
            env,
            policies,
            idempotency,
            events,
            degraded,
            circuit_failures: Mutex::new(HashMap::new()),
            rate_limiters: Mutex::new(HashMap::new()),
            bucket_capacity,
            bucket_refill_per_sec,
        })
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

    fn validate_identifier(label: &str, value: &str) -> Result<(), EdgeCacheError> {
        if value.trim().is_empty() {
            return Err(EdgeCacheError::Validation(format!("{label} cannot be empty")));
        }
        if value.contains('\0') {
            return Err(EdgeCacheError::Validation(format!("{label} cannot contain NUL byte")));
        }
        Ok(())
    }

    fn validate_ttl(ttl_secs: u64) -> Result<(), EdgeCacheError> {
        if !(MIN_TTL_SECS..=MAX_TTL_SECS).contains(&ttl_secs) {
            return Err(EdgeCacheError::Validation(format!(
                "ttl_secs must be between {MIN_TTL_SECS} and {MAX_TTL_SECS}"
            )));
        }
        Ok(())
    }

    fn validate_status(status: &str) -> Result<(), EdgeCacheError> {
        if !VALID_STATUSES.contains(&status) {
            return Err(EdgeCacheError::Validation(format!(
                "unsupported status '{status}'; allowed: {VALID_STATUSES:?}"
            )));
        }
        Ok(())
    }

    fn prune_failures(failures: &mut VecDeque<Instant>, now: Instant) {
        while let Some(&front) = failures.front() {
            if now.saturating_duration_since(front) > CIRCUIT_WINDOW {
                failures.pop_front();
            } else {
                break;
            }
        }
    }

    fn check_circuit_closed(&self, tenant_id: &str) -> Result<(), EdgeCacheError> {
        let now = Instant::now();
        let mut guard = self.circuit_failures.lock().unwrap_or_else(|e| e.into_inner());
        let failures = guard.entry(tenant_id.to_string()).or_default();
        Self::prune_failures(failures, now);
        if failures.len() >= CIRCUIT_FAILURE_THRESHOLD {
            return Err(EdgeCacheError::CircuitOpen(format!(
                "tenant '{tenant_id}' circuit breaker open ({} failures in {}s)",
                failures.len(),
                CIRCUIT_WINDOW.as_secs()
            )));
        }
        Ok(())
    }

    fn record_failure(&self, tenant_id: &str) {
        let now = Instant::now();
        let mut guard = self.circuit_failures.lock().unwrap_or_else(|e| e.into_inner());
        let failures = guard.entry(tenant_id.to_string()).or_default();
        Self::prune_failures(failures, now);
        failures.push_back(now);
    }

    fn check_rate_limit(&self, tenant_id: &str) -> Result<(), EdgeCacheError> {
        let now = Instant::now();
        let mut guard = self.rate_limiters.lock().unwrap_or_else(|e| e.into_inner());
        let bucket = guard
            .entry(tenant_id.to_string())
            .or_insert_with(|| TokenBucket::new(self.bucket_capacity, self.bucket_refill_per_sec));
        if !bucket.try_consume(1.0, now) {
            return Err(EdgeCacheError::RateLimited(format!(
                "tenant '{tenant_id}' exceeded adaptive token-bucket rate limit"
            )));
        }
        Ok(())
    }

    fn make_event(
        tenant_id: &str,
        subject: &str,
        action: &str,
        actor_id: &str,
        data: serde_json::Value,
    ) -> CloudEventEnvelope {
        CloudEventEnvelope {
            specversion: "1.0".to_string(),
            id: Uuid::new_v4().to_string(),
            event_type: CLOUDEVENT_TYPE.to_string(),
            source: format!("/granola/{FEATURE_ID}/{CONTRACT_ID}"),
            subject: subject.to_string(),
            time: Self::now_secs(),
            tenant_id: tenant_id.to_string(),
            actor_id: actor_id.to_string(),
            action: action.to_string(),
            data,
        }
    }

    pub fn create_policy(
        &self,
        tenant_id: &str,
        actor_id: &str,
        input: CreateEdgePolicyInput,
        idempotency_key: Option<&str>,
    ) -> Result<EdgeCachePolicyRecord, EdgeCacheError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("actor_id", actor_id)?;
        self.check_circuit_closed(tenant_id)?;
        self.check_rate_limit(tenant_id)?;

        if input.route_pattern.trim().is_empty() {
            return Err(EdgeCacheError::Validation("route_pattern cannot be empty".to_string()));
        }
        Self::validate_ttl(input.ttl_secs)?;
        let (latency_reduction_pct, sla_met) =
            compute_latency_reduction(input.baseline_p95_ms, input.observed_p95_ms)?;

        let mut wtxn = self.env.write_txn().map_err(|e| EdgeCacheError::Storage(e.to_string()))?;

        if let Some(idem) = idempotency_key {
            Self::validate_identifier("idempotency_key", idem)?;
            let ikey = Self::tenant_key(tenant_id, idem);
            if let Some(existing_id) = self
                .idempotency
                .get(&wtxn, &ikey)
                .map_err(|e| EdgeCacheError::Storage(e.to_string()))?
            {
                let pkey = Self::tenant_key(tenant_id, &existing_id);
                if let Some(existing) = self
                    .policies
                    .get(&wtxn, &pkey)
                    .map_err(|e| EdgeCacheError::Storage(e.to_string()))?
                {
                    return Ok(existing);
                }
            }
        }

        let now = Self::now_secs();
        let id = Uuid::new_v4().to_string();
        let route_pattern = input.route_pattern.trim().to_string();
        let singleflight_key = compute_singleflight_key(tenant_id, &route_pattern);
        let degraded = self
            .degraded
            .get(&wtxn, tenant_id)
            .map_err(|e| EdgeCacheError::Storage(e.to_string()))?
            .unwrap_or(false);
        let status = if degraded { "degraded".to_string() } else { "active".to_string() };

        let record = EdgeCachePolicyRecord {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            route_pattern,
            singleflight_key: singleflight_key.clone(),
            ttl_secs: input.ttl_secs,
            singleflight_enabled: input.singleflight_enabled,
            baseline_p95_ms: input.baseline_p95_ms,
            observed_p95_ms: input.observed_p95_ms,
            latency_reduction_pct,
            sla_met,
            status,
            version: 1,
            created_by: actor_id.to_string(),
            updated_by: actor_id.to_string(),
            created_at: now,
            updated_at: now,
        };

        let pkey = Self::tenant_key(tenant_id, &id);
        self.policies
            .put(&mut wtxn, &pkey, &record)
            .map_err(|e| EdgeCacheError::Storage(e.to_string()))?;

        if let Some(idem) = idempotency_key {
            let ikey = Self::tenant_key(tenant_id, idem);
            self.idempotency
                .put(&mut wtxn, &ikey, &id)
                .map_err(|e| EdgeCacheError::Storage(e.to_string()))?;
        }

        let event = Self::make_event(
            tenant_id,
            &id,
            "edge_policy.created",
            actor_id,
            serde_json::json!({
                "table": TABLE_NAME,
                "singleflight_key": singleflight_key,
                "ttl_secs": input.ttl_secs,
                "latency_reduction_pct": latency_reduction_pct,
                "sla_met": sla_met,
                "version": 1
            }),
        );
        let ekey = Self::tenant_key(tenant_id, &event.id);
        self.events
            .put(&mut wtxn, &ekey, &event)
            .map_err(|e| EdgeCacheError::Storage(e.to_string()))?;

        wtxn.commit().map_err(|e| EdgeCacheError::Storage(e.to_string()))?;
        Ok(record)
    }

    pub fn record_probe(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        observed_p95_ms: u64,
        failed: bool,
    ) -> Result<EdgeCachePolicyRecord, EdgeCacheError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("actor_id", actor_id)?;
        Self::validate_identifier("id", id)?;
        self.check_circuit_closed(tenant_id)?;
        self.check_rate_limit(tenant_id)?;

        if failed {
            self.record_failure(tenant_id);
            let mut wtxn =
                self.env.write_txn().map_err(|e| EdgeCacheError::Storage(e.to_string()))?;
            let event = Self::make_event(
                tenant_id,
                id,
                "edge_policy.probe_failed",
                actor_id,
                serde_json::json!({ "observed_p95_ms": observed_p95_ms }),
            );
            let ekey = Self::tenant_key(tenant_id, &event.id);
            self.events
                .put(&mut wtxn, &ekey, &event)
                .map_err(|e| EdgeCacheError::Storage(e.to_string()))?;
            wtxn.commit().map_err(|e| EdgeCacheError::Storage(e.to_string()))?;
            return Err(EdgeCacheError::Validation(format!(
                "probe failed for policy '{id}' (recorded in circuit breaker window)"
            )));
        }

        let mut wtxn = self.env.write_txn().map_err(|e| EdgeCacheError::Storage(e.to_string()))?;
        let pkey = Self::tenant_key(tenant_id, id);
        let mut record = self
            .policies
            .get(&wtxn, &pkey)
            .map_err(|e| EdgeCacheError::Storage(e.to_string()))?
            .ok_or_else(|| EdgeCacheError::NotFound(id.to_string()))?;

        let (reduction_pct, sla_met) =
            compute_latency_reduction(record.baseline_p95_ms, observed_p95_ms)?;
        record.observed_p95_ms = observed_p95_ms;
        record.latency_reduction_pct = reduction_pct;
        record.sla_met = sla_met;
        record.version += 1;
        record.updated_by = actor_id.to_string();
        record.updated_at = Self::now_secs();

        self.policies
            .put(&mut wtxn, &pkey, &record)
            .map_err(|e| EdgeCacheError::Storage(e.to_string()))?;

        let event = Self::make_event(
            tenant_id,
            id,
            "edge_policy.probe_recorded",
            actor_id,
            serde_json::json!({
                "observed_p95_ms": observed_p95_ms,
                "latency_reduction_pct": reduction_pct,
                "sla_met": sla_met,
                "version": record.version
            }),
        );
        let ekey = Self::tenant_key(tenant_id, &event.id);
        self.events
            .put(&mut wtxn, &ekey, &event)
            .map_err(|e| EdgeCacheError::Storage(e.to_string()))?;

        wtxn.commit().map_err(|e| EdgeCacheError::Storage(e.to_string()))?;
        Ok(record)
    }

    pub fn get_policy(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<EdgeCachePolicyRecord, EdgeCacheError> {
        let rtxn = self.env.read_txn().map_err(|e| EdgeCacheError::Storage(e.to_string()))?;
        let pkey = Self::tenant_key(tenant_id, id);
        self.policies
            .get(&rtxn, &pkey)
            .map_err(|e| EdgeCacheError::Storage(e.to_string()))?
            .ok_or_else(|| EdgeCacheError::NotFound(id.to_string()))
    }

    pub fn list_policies(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<EdgeCachePolicyRecord>, EdgeCacheError> {
        let rtxn = self.env.read_txn().map_err(|e| EdgeCacheError::Storage(e.to_string()))?;
        let prefix = Self::tenant_prefix(tenant_id);
        let mut out = Vec::new();
        for item in self
            .policies
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| EdgeCacheError::Storage(e.to_string()))?
        {
            let (_, record) = item.map_err(|e| EdgeCacheError::Storage(e.to_string()))?;
            out.push(record);
        }
        Ok(out)
    }

    pub fn update_policy(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        input: UpdateEdgePolicyInput,
    ) -> Result<EdgeCachePolicyRecord, EdgeCacheError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("actor_id", actor_id)?;
        Self::validate_identifier("id", id)?;

        if let Some(ttl) = input.ttl_secs {
            Self::validate_ttl(ttl)?;
        }
        if let Some(ref status) = input.status {
            Self::validate_status(status)?;
        }

        let mut wtxn = self.env.write_txn().map_err(|e| EdgeCacheError::Storage(e.to_string()))?;
        let pkey = Self::tenant_key(tenant_id, id);
        let mut record = self
            .policies
            .get(&wtxn, &pkey)
            .map_err(|e| EdgeCacheError::Storage(e.to_string()))?
            .ok_or_else(|| EdgeCacheError::NotFound(id.to_string()))?;

        if record.version != input.expected_version {
            return Err(EdgeCacheError::VersionConflict {
                expected: input.expected_version,
                actual: record.version,
            });
        }

        if let Some(ttl) = input.ttl_secs {
            record.ttl_secs = ttl;
        }
        if let Some(enabled) = input.singleflight_enabled {
            record.singleflight_enabled = enabled;
        }
        if let Some(observed) = input.observed_p95_ms {
            let (reduction_pct, sla_met) =
                compute_latency_reduction(record.baseline_p95_ms, observed)?;
            record.observed_p95_ms = observed;
            record.latency_reduction_pct = reduction_pct;
            record.sla_met = sla_met;
        }
        if let Some(status) = input.status {
            record.status = status;
        }

        record.version += 1;
        record.updated_by = actor_id.to_string();
        record.updated_at = Self::now_secs();

        self.policies
            .put(&mut wtxn, &pkey, &record)
            .map_err(|e| EdgeCacheError::Storage(e.to_string()))?;

        let event = Self::make_event(
            tenant_id,
            id,
            "edge_policy.updated",
            actor_id,
            serde_json::json!({
                "ttl_secs": record.ttl_secs,
                "singleflight_enabled": record.singleflight_enabled,
                "observed_p95_ms": record.observed_p95_ms,
                "latency_reduction_pct": record.latency_reduction_pct,
                "sla_met": record.sla_met,
                "status": record.status,
                "version": record.version
            }),
        );
        let ekey = Self::tenant_key(tenant_id, &event.id);
        self.events
            .put(&mut wtxn, &ekey, &event)
            .map_err(|e| EdgeCacheError::Storage(e.to_string()))?;

        wtxn.commit().map_err(|e| EdgeCacheError::Storage(e.to_string()))?;
        Ok(record)
    }

    pub fn delete_policy(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
    ) -> Result<(), EdgeCacheError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("actor_id", actor_id)?;
        Self::validate_identifier("id", id)?;

        let mut wtxn = self.env.write_txn().map_err(|e| EdgeCacheError::Storage(e.to_string()))?;
        let pkey = Self::tenant_key(tenant_id, id);
        let record = self
            .policies
            .get(&wtxn, &pkey)
            .map_err(|e| EdgeCacheError::Storage(e.to_string()))?
            .ok_or_else(|| EdgeCacheError::NotFound(id.to_string()))?;

        self.policies
            .delete(&mut wtxn, &pkey)
            .map_err(|e| EdgeCacheError::Storage(e.to_string()))?;

        // Cascade delete idempotency entries referencing this policy so it cannot resurrect.
        let prefix = Self::tenant_prefix(tenant_id);
        let mut stale_keys = Vec::new();
        for item in self
            .idempotency
            .prefix_iter(&wtxn, &prefix)
            .map_err(|e| EdgeCacheError::Storage(e.to_string()))?
        {
            let (k, target_id) = item.map_err(|e| EdgeCacheError::Storage(e.to_string()))?;
            if target_id == id {
                stale_keys.push(k.to_string());
            }
        }
        for k in stale_keys {
            self.idempotency
                .delete(&mut wtxn, &k)
                .map_err(|e| EdgeCacheError::Storage(e.to_string()))?;
        }

        // Immutable CloudEvents audit ledger entry survives deletion.
        let event = Self::make_event(
            tenant_id,
            id,
            "edge_policy.deleted",
            actor_id,
            serde_json::json!({ "version": record.version }),
        );
        let ekey = Self::tenant_key(tenant_id, &event.id);
        self.events
            .put(&mut wtxn, &ekey, &event)
            .map_err(|e| EdgeCacheError::Storage(e.to_string()))?;

        wtxn.commit().map_err(|e| EdgeCacheError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn set_degraded(&self, tenant_id: &str, degraded: bool) -> Result<(), EdgeCacheError> {
        let mut wtxn = self.env.write_txn().map_err(|e| EdgeCacheError::Storage(e.to_string()))?;
        self.degraded
            .put(&mut wtxn, tenant_id, &degraded)
            .map_err(|e| EdgeCacheError::Storage(e.to_string()))?;
        wtxn.commit().map_err(|e| EdgeCacheError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn is_degraded(&self, tenant_id: &str) -> Result<bool, EdgeCacheError> {
        let rtxn = self.env.read_txn().map_err(|e| EdgeCacheError::Storage(e.to_string()))?;
        Ok(self
            .degraded
            .get(&rtxn, tenant_id)
            .map_err(|e| EdgeCacheError::Storage(e.to_string()))?
            .unwrap_or(false))
    }

    pub fn list_events(&self, tenant_id: &str) -> Result<Vec<CloudEventEnvelope>, EdgeCacheError> {
        let rtxn = self.env.read_txn().map_err(|e| EdgeCacheError::Storage(e.to_string()))?;
        let prefix = Self::tenant_prefix(tenant_id);
        let mut out = Vec::new();
        for item in self
            .events
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| EdgeCacheError::Storage(e.to_string()))?
        {
            let (_, ev) = item.map_err(|e| EdgeCacheError::Storage(e.to_string()))?;
            out.push(ev);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn sample_input() -> CreateEdgePolicyInput {
        CreateEdgePolicyInput {
            route_pattern: "/api/v1/meetings/*".to_string(),
            ttl_secs: 300,
            singleflight_enabled: true,
            baseline_p95_ms: 200,
            observed_p95_ms: 100,
        }
    }

    #[test]
    fn crud_lifecycle_works_end_to_end() {
        let dir = tempdir().unwrap();
        let store = EdgeCacheStore::open(dir.path()).unwrap();

        let created = store.create_policy("tenant-a", "alice", sample_input(), None).unwrap();
        assert_eq!(created.version, 1);
        assert_eq!(created.status, "active");
        assert_eq!(created.latency_reduction_pct, 50);
        assert!(created.sla_met);

        let fetched = store.get_policy("tenant-a", &created.id).unwrap();
        assert_eq!(fetched, created);

        let list = store.list_policies("tenant-a").unwrap();
        assert_eq!(list.len(), 1);

        let updated = store
            .update_policy(
                "tenant-a",
                "bob",
                &created.id,
                UpdateEdgePolicyInput {
                    expected_version: 1,
                    ttl_secs: Some(600),
                    singleflight_enabled: Some(false),
                    observed_p95_ms: Some(150),
                    status: Some("paused".to_string()),
                },
            )
            .unwrap();
        assert_eq!(updated.version, 2);
        assert_eq!(updated.ttl_secs, 600);
        assert!(!updated.singleflight_enabled);
        assert_eq!(updated.latency_reduction_pct, 25);
        assert!(!updated.sla_met);
        assert_eq!(updated.status, "paused");

        store.delete_policy("tenant-a", "alice", &created.id).unwrap();
        assert!(matches!(
            store.get_policy("tenant-a", &created.id),
            Err(EdgeCacheError::NotFound(_))
        ));
    }

    #[test]
    fn singleflight_sha256_is_deterministic_and_tenant_scoped() {
        let k1 = compute_singleflight_key("tenant-a", "/api/v1/stream");
        let k2 = compute_singleflight_key("tenant-a", " /api/v1/stream ");
        let k3 = compute_singleflight_key("tenant-b", "/api/v1/stream");
        assert_eq!(k1, k2);
        assert_ne!(k1, k3);
        assert_eq!(k1.len(), 64);
    }

    #[test]
    fn sla_math_enforces_40_percent_p95_reduction() {
        let (pct, met) = compute_latency_reduction(250, 150).unwrap();
        assert_eq!(pct, 40);
        assert!(met);

        let (pct_miss, met_miss) = compute_latency_reduction(250, 151).unwrap();
        assert_eq!(pct_miss, 39);
        assert!(!met_miss);

        let (pct_regressed, met_regressed) = compute_latency_reduction(100, 120).unwrap();
        assert_eq!(pct_regressed, -20);
        assert!(!met_regressed);
    }

    #[test]
    fn validation_rejects_invalid_baseline_ttl_route_and_status() {
        let dir = tempdir().unwrap();
        let store = EdgeCacheStore::open(dir.path()).unwrap();

        let mut bad_baseline = sample_input();
        bad_baseline.baseline_p95_ms = 0;
        assert!(matches!(
            store.create_policy("tenant-a", "alice", bad_baseline, None),
            Err(EdgeCacheError::Validation(_))
        ));

        let mut bad_ttl_low = sample_input();
        bad_ttl_low.ttl_secs = 0;
        assert!(matches!(
            store.create_policy("tenant-a", "alice", bad_ttl_low, None),
            Err(EdgeCacheError::Validation(_))
        ));

        let mut bad_ttl_high = sample_input();
        bad_ttl_high.ttl_secs = 86_401;
        assert!(matches!(
            store.create_policy("tenant-a", "alice", bad_ttl_high, None),
            Err(EdgeCacheError::Validation(_))
        ));

        let mut bad_route = sample_input();
        bad_route.route_pattern = "   ".to_string();
        assert!(matches!(
            store.create_policy("tenant-a", "alice", bad_route, None),
            Err(EdgeCacheError::Validation(_))
        ));

        let created = store.create_policy("tenant-a", "alice", sample_input(), None).unwrap();
        assert!(matches!(
            store.update_policy(
                "tenant-a",
                "alice",
                &created.id,
                UpdateEdgePolicyInput {
                    expected_version: 1,
                    ttl_secs: None,
                    singleflight_enabled: None,
                    observed_p95_ms: None,
                    status: Some("invalid".to_string()),
                },
            ),
            Err(EdgeCacheError::Validation(_))
        ));
    }

    #[test]
    fn persists_across_store_restart() {
        let dir = tempdir().unwrap();
        let id = {
            let store = EdgeCacheStore::open(dir.path()).unwrap();
            let rec =
                store.create_policy("tenant-a", "alice", sample_input(), Some("k-1")).unwrap();
            store.set_degraded("tenant-a", true).unwrap();
            rec.id
        };

        let reopened = EdgeCacheStore::open(dir.path()).unwrap();
        let fetched = reopened.get_policy("tenant-a", &id).unwrap();
        assert_eq!(fetched.id, id);
        assert!(reopened.is_degraded("tenant-a").unwrap());
        assert_eq!(reopened.list_events("tenant-a").unwrap().len(), 1);
    }

    #[test]
    fn idempotency_key_replays_existing_record() {
        let dir = tempdir().unwrap();
        let store = EdgeCacheStore::open(dir.path()).unwrap();

        let first =
            store.create_policy("tenant-a", "alice", sample_input(), Some("idem-123")).unwrap();
        let second =
            store.create_policy("tenant-a", "alice", sample_input(), Some("idem-123")).unwrap();
        assert_eq!(first, second);
        assert_eq!(store.list_policies("tenant-a").unwrap().len(), 1);
    }

    #[test]
    fn optimistic_locking_returns_version_conflict() {
        let dir = tempdir().unwrap();
        let store = EdgeCacheStore::open(dir.path()).unwrap();
        let created = store.create_policy("tenant-a", "alice", sample_input(), None).unwrap();

        let err = store
            .update_policy(
                "tenant-a",
                "alice",
                &created.id,
                UpdateEdgePolicyInput {
                    expected_version: 9,
                    ttl_secs: Some(120),
                    singleflight_enabled: None,
                    observed_p95_ms: None,
                    status: None,
                },
            )
            .unwrap_err();
        assert!(matches!(err, EdgeCacheError::VersionConflict { expected: 9, actual: 1 }));
    }

    #[test]
    fn enforces_strict_tenant_idor_isolation() {
        let dir = tempdir().unwrap();
        let store = EdgeCacheStore::open(dir.path()).unwrap();
        let created = store.create_policy("tenant-a", "alice", sample_input(), None).unwrap();

        assert!(matches!(
            store.get_policy("tenant-b", &created.id),
            Err(EdgeCacheError::NotFound(_))
        ));
        assert!(store.list_policies("tenant-b").unwrap().is_empty());
        assert!(store.list_events("tenant-b").unwrap().is_empty());
        assert!(matches!(
            store.delete_policy("tenant-b", "eve", &created.id),
            Err(EdgeCacheError::NotFound(_))
        ));
        assert!(store.get_policy("tenant-a", &created.id).is_ok());
    }

    #[test]
    fn cascading_delete_prevents_resurrection_and_preserves_event_ledger() {
        let dir = tempdir().unwrap();
        let store = EdgeCacheStore::open(dir.path()).unwrap();

        let created =
            store.create_policy("tenant-a", "alice", sample_input(), Some("idem-del")).unwrap();
        store.delete_policy("tenant-a", "alice", &created.id).unwrap();

        let events = store.list_events("tenant-a").unwrap();
        assert_eq!(events.len(), 2);
        assert!(events.iter().all(|e| e.event_type == CLOUDEVENT_TYPE && e.specversion == "1.0"));
        assert!(events.iter().any(|e| e.action == "edge_policy.created"));
        assert!(events.iter().any(|e| e.action == "edge_policy.deleted"));

        let recreated =
            store.create_policy("tenant-a", "alice", sample_input(), Some("idem-del")).unwrap();
        assert_ne!(recreated.id, created.id);
    }

    #[test]
    fn degraded_mode_is_per_tenant_and_marks_new_policies() {
        let dir = tempdir().unwrap();
        let store = EdgeCacheStore::open(dir.path()).unwrap();

        assert!(!store.is_degraded("tenant-a").unwrap());
        store.set_degraded("tenant-a", true).unwrap();
        assert!(store.is_degraded("tenant-a").unwrap());
        assert!(!store.is_degraded("tenant-b").unwrap());

        let rec_a = store.create_policy("tenant-a", "alice", sample_input(), None).unwrap();
        let rec_b = store.create_policy("tenant-b", "bob", sample_input(), None).unwrap();
        assert_eq!(rec_a.status, "degraded");
        assert_eq!(rec_b.status, "active");
    }

    #[test]
    fn adaptive_token_bucket_rate_limits_per_tenant() {
        let dir = tempdir().unwrap();
        let store = EdgeCacheStore::open_with_rate_limit(dir.path(), 2.0, 0.0).unwrap();

        store.create_policy("tenant-a", "alice", sample_input(), None).unwrap();
        store.create_policy("tenant-a", "alice", sample_input(), None).unwrap();
        let err = store.create_policy("tenant-a", "alice", sample_input(), None).unwrap_err();
        assert!(matches!(err, EdgeCacheError::RateLimited(_)));

        // Other tenant retains its own independent token bucket.
        assert!(store.create_policy("tenant-b", "bob", sample_input(), None).is_ok());
    }

    #[test]
    fn circuit_breaker_opens_after_five_failures_in_window() {
        let dir = tempdir().unwrap();
        let store = EdgeCacheStore::open(dir.path()).unwrap();
        let created = store.create_policy("tenant-a", "alice", sample_input(), None).unwrap();

        for _ in 0..5 {
            let err = store.record_probe("tenant-a", "alice", &created.id, 400, true).unwrap_err();
            assert!(matches!(err, EdgeCacheError::Validation(_)));
        }

        let open_err = store.record_probe("tenant-a", "alice", &created.id, 80, false).unwrap_err();
        assert!(matches!(open_err, EdgeCacheError::CircuitOpen(_)));

        let create_err =
            store.create_policy("tenant-a", "alice", sample_input(), None).unwrap_err();
        assert!(matches!(create_err, EdgeCacheError::CircuitOpen(_)));

        // Tenant B remains unaffected.
        assert!(store.create_policy("tenant-b", "bob", sample_input(), None).is_ok());
    }
}
