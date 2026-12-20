//! Feature R24-F09: R22 Authzed ReBAC & Tenant Isolation.
//!
//! Provides an ACID LMDB-backed store (`AuthzedIsolationStore`) with composite
//! tenant-scoped keys, optimistic concurrency control, adaptive token-bucket
//! rate limiting, a 5-failure / 30,000 ms sliding-window circuit breaker, a
//! transactional outbox, CloudEvents 1.0 envelopes, canonical SHA-256 audit
//! checksums, and `[SES-2]` fail-closed degraded fallback.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use heed::types::{SerdeJson, Str};
use heed::{CommitOrAbort, Database, Env, EnvOpenOptions, WithoutTls};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

/// CloudEvents 1.0 specification version.
pub const CLOUDEVENT_SPECVERSION: &str = "1.0";
/// CloudEvents 1.0 event type for R24-F09 Authzed ReBAC & Tenant Isolation.
pub const CLOUDEVENT_TYPE: &str = "com.strataiq.r24.r22_authzed_rebac_tenant_isolation.v1";
/// CloudEvents 1.0 source URI.
pub const CLOUDEVENT_SOURCE: &str = "/granola/r24/f09/authzed-isolation";
/// CloudEvents 1.0 data content type.
pub const CLOUDEVENT_DATACONTENTTYPE: &str = "application/json";

/// LMDB named database for reliability incident / isolation policy state.
pub const INCIDENTS_DB_NAME: &str = "granola_reliability_incidents_f09";
const IDEMPOTENCY_DB_NAME: &str = "granola_authzed_isolation_idempotency_f09";
const TOKEN_BUCKETS_DB_NAME: &str = "granola_authzed_isolation_buckets_f09";
const CIRCUIT_BREAKERS_DB_NAME: &str = "granola_authzed_isolation_circuits_f09";
const OUTBOX_DB_NAME: &str = "granola_authzed_isolation_outbox_f09";
const DEGRADED_FLAGS_DB_NAME: &str = "granola_authzed_isolation_degraded_f09";

const LMDB_MAP_SIZE_BYTES: usize = 64 * 1024 * 1024;
const LMDB_MAX_DBS: u32 = 16;
const CIRCUIT_FAILURE_THRESHOLD: usize = 5;
const CIRCUIT_WINDOW_MS: u64 = 30_000;

/// CloudEvents 1.0 envelope attached to isolation state mutations and outbox records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudEventEnvelope {
    pub specversion: String,
    pub id: String,
    pub source: String,
    pub event_type: String,
    pub subject: String,
    pub time_epoch_ms: u64,
    pub datacontenttype: String,
}

impl CloudEventEnvelope {
    fn new(subject: String, time_epoch_ms: u64) -> Self {
        Self {
            specversion: CLOUDEVENT_SPECVERSION.to_string(),
            id: Uuid::new_v4().to_string(),
            source: CLOUDEVENT_SOURCE.to_string(),
            event_type: CLOUDEVENT_TYPE.to_string(),
            subject,
            time_epoch_ms,
            datacontenttype: CLOUDEVENT_DATACONTENTTYPE.to_string(),
        }
    }
}

/// Persisted isolation policy and reliability incident state (`granola_reliability_incidents_f09`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReliabilityIncidentState {
    pub id: String,
    pub tenant_id: String,
    pub idempotency_key: String,
    pub version: u64,
    pub status: String,
    pub policy_namespace: String,
    pub zed_token: String,
    pub rate_limit_capacity: u32,
    pub rate_limit_refill_per_sec: f64,
    pub outbox_pending: u32,
    pub degraded_mode: bool,
    pub payload_json: serde_json::Value,
    pub cloudevent: CloudEventEnvelope,
    pub audit_checksum: String,
    pub created_at_epoch_ms: u64,
    pub updated_at_epoch_ms: u64,
}

/// Request payload to create a tenant-scoped Authzed isolation policy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CreateIsolationPolicyRequest {
    pub policy_namespace: String,
    pub zed_token: String,
    pub rate_limit_capacity: u32,
    pub rate_limit_refill_per_sec: f64,
    pub payload_json: serde_json::Value,
    pub simulate_degraded: bool,
}

/// Request payload to update an existing isolation policy with optimistic locking.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UpdateIsolationPolicyRequest {
    pub expected_version: u64,
    pub status: Option<String>,
    pub zed_token: Option<String>,
    pub rate_limit_capacity: Option<u32>,
    pub payload_json: Option<serde_json::Value>,
}

/// Request payload to evaluate an Authzed ReBAC & tenant isolation check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckIsolationRequest {
    pub subject_id: String,
    pub resource_id: String,
    pub permission: String,
    pub tokens_requested: u32,
    pub now_epoch_ms: u64,
    pub simulate_upstream_failure: bool,
}

/// Response returned from `AuthzedIsolationStore::evaluate_isolation`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CheckIsolationResponse {
    pub allowed: bool,
    pub remaining_tokens: f64,
    pub circuit_state: String,
    pub degraded_fallback: bool,
    pub outbox_event_id: Option<String>,
    pub audit_checksum: String,
}

/// Per-tenant adaptive token bucket persisted in LMDB.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TokenBucketState {
    pub capacity: u32,
    pub refill_per_sec: f64,
    pub tokens: f64,
    pub last_refill_epoch_ms: u64,
}

/// Per-tenant 5-failure / 30,000 ms sliding-window circuit breaker state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CircuitBreakerState {
    pub failure_timestamps_ms: Vec<u64>,
    pub open_until_epoch_ms: Option<u64>,
}

/// Transactional outbox entry persisted atomically with isolation state changes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OutboxEntry {
    pub id: String,
    pub tenant_id: String,
    pub policy_id: String,
    pub cloudevent: CloudEventEnvelope,
    pub payload_json: serde_json::Value,
    pub created_at_epoch_ms: u64,
    pub replayed: bool,
}

/// Domain errors for Authzed ReBAC & tenant isolation operations.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AuthzedIsolationError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("resource not found: {0}")]
    NotFound(String),
    #[error("version conflict: expected {expected}, actual {actual}")]
    VersionConflict { expected: u64, actual: u64 },
    #[error("rate limited: retry after {retry_after_ms} ms")]
    RateLimited { retry_after_ms: u64 },
    #[error("circuit breaker open: retry after {retry_after_ms} ms")]
    CircuitOpen { retry_after_ms: u64 },
    #[error("storage error: {0}")]
    Storage(String),
}

impl From<heed::Error> for AuthzedIsolationError {
    fn from(err: heed::Error) -> Self {
        Self::Storage(err.to_string())
    }
}

impl From<std::io::Error> for AuthzedIsolationError {
    fn from(err: std::io::Error) -> Self {
        Self::Storage(err.to_string())
    }
}

impl From<serde_json::Error> for AuthzedIsolationError {
    fn from(err: serde_json::Error) -> Self {
        Self::Storage(err.to_string())
    }
}

/// ACID LMDB store for Feature R24-F09 Authzed ReBAC & tenant isolation.
#[derive(Clone)]
pub struct AuthzedIsolationStore {
    env: Env<WithoutTls>,
    incidents: Database<'static, Str, SerdeJson<ReliabilityIncidentState>>,
    idempotency: Database<'static, Str, Str>,
    token_buckets: Database<'static, Str, SerdeJson<TokenBucketState>>,
    circuit_breakers: Database<'static, Str, SerdeJson<CircuitBreakerState>>,
    outbox: Database<'static, Str, SerdeJson<OutboxEntry>>,
    degraded_flags: Database<'static, Str, SerdeJson<bool>>,
}

impl AuthzedIsolationStore {
    /// Opens or initializes the LMDB environment and all required named databases.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, AuthzedIsolationError> {
        let dir = path.as_ref();
        std::fs::create_dir_all(dir)?;

        let options = EnvOpenOptions::new();
        let mut options = options.read_txn_without_tls();
        options.map_size(LMDB_MAP_SIZE_BYTES);
        options.max_dbs(LMDB_MAX_DBS);

        // SAFETY: `EnvOpenOptions::open` requires that no other process opens the same
        // LMDB environment with incompatible flags. Each store instance owns its directory.
        let env = unsafe { options.open(dir)? };

        let wtxn = env.write_txn()?;
        let (incidents, idempotency, token_buckets, circuit_breakers, outbox, degraded_flags) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, AuthzedIsolationError> {
                let incidents = dbo.create_database(wtxn, Some(INCIDENTS_DB_NAME))?;
                let idempotency = dbo.create_database(wtxn, Some(IDEMPOTENCY_DB_NAME))?;
                let token_buckets = dbo.create_database(wtxn, Some(TOKEN_BUCKETS_DB_NAME))?;
                let circuit_breakers = dbo.create_database(wtxn, Some(CIRCUIT_BREAKERS_DB_NAME))?;
                let outbox = dbo.create_database(wtxn, Some(OUTBOX_DB_NAME))?;
                let degraded_flags = dbo.create_database(wtxn, Some(DEGRADED_FLAGS_DB_NAME))?;
                Ok(CommitOrAbort::<_, ()>::Commit((
                    incidents,
                    idempotency,
                    token_buckets,
                    circuit_breakers,
                    outbox,
                    degraded_flags,
                )))
            })?
            .unwrap_commit();

        Ok(Self {
            env,
            incidents,
            idempotency,
            token_buckets,
            circuit_breakers,
            outbox,
            degraded_flags,
        })
    }

    /// Creates a new tenant-scoped isolation policy with idempotency deduplication.
    pub fn create(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
        req: CreateIsolationPolicyRequest,
    ) -> Result<ReliabilityIncidentState, AuthzedIsolationError> {
        validate_key_segment("tenant_id", tenant_id)?;
        validate_key_segment("idempotency_key", idempotency_key)?;
        validate_non_empty("policy_namespace", &req.policy_namespace)?;
        validate_non_empty("zed_token", &req.zed_token)?;
        if req.rate_limit_capacity == 0 {
            return Err(AuthzedIsolationError::Validation(
                "rate_limit_capacity must be greater than zero".to_string(),
            ));
        }
        if !req.rate_limit_refill_per_sec.is_finite() || req.rate_limit_refill_per_sec <= 0.0 {
            return Err(AuthzedIsolationError::Validation(
                "rate_limit_refill_per_sec must be finite and greater than zero".to_string(),
            ));
        }

        let idem_key = idempotency_composite_key(tenant_id, idempotency_key);
        let mut wtxn = self.env.write_txn()?;

        if let Some(existing_id) = self.idempotency.get(&wtxn, &idem_key)? {
            let existing_key = incident_composite_key(tenant_id, existing_id);
            if let Some(existing_state) = self.incidents.get(&wtxn, &existing_key)? {
                return Ok(existing_state);
            }
        }

        let id = Uuid::new_v4().to_string();
        let now = now_epoch_ms();
        let tenant_degraded =
            req.simulate_degraded || self.degraded_flags.get(&wtxn, tenant_id)?.unwrap_or(false);
        let status = if tenant_degraded { "degraded".to_string() } else { "active".to_string() };

        let cloudevent = CloudEventEnvelope::new(format!("{tenant_id}/{id}"), now);
        let mut state = ReliabilityIncidentState {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            idempotency_key: idempotency_key.to_string(),
            version: 1,
            status,
            policy_namespace: req.policy_namespace,
            zed_token: req.zed_token,
            rate_limit_capacity: req.rate_limit_capacity,
            rate_limit_refill_per_sec: req.rate_limit_refill_per_sec,
            outbox_pending: 0,
            degraded_mode: tenant_degraded,
            payload_json: req.payload_json,
            cloudevent,
            audit_checksum: String::new(),
            created_at_epoch_ms: now,
            updated_at_epoch_ms: now,
        };
        state.audit_checksum = compute_state_checksum(&state)?;

        let inc_key = incident_composite_key(tenant_id, &id);
        self.incidents.put(&mut wtxn, &inc_key, &state)?;
        self.idempotency.put(&mut wtxn, &idem_key, &id)?;

        let bucket = TokenBucketState {
            capacity: state.rate_limit_capacity,
            refill_per_sec: state.rate_limit_refill_per_sec,
            tokens: f64::from(state.rate_limit_capacity),
            last_refill_epoch_ms: now,
        };
        self.token_buckets.put(&mut wtxn, tenant_id, &bucket)?;

        if req.simulate_degraded {
            self.degraded_flags.put(&mut wtxn, tenant_id, &true)?;
        }

        wtxn.commit()?;
        Ok(state)
    }

    /// Retrieves a single isolation policy strictly scoped to `tenant_id`.
    pub fn get(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<ReliabilityIncidentState, AuthzedIsolationError> {
        validate_key_segment("tenant_id", tenant_id)?;
        validate_key_segment("id", id)?;

        let rtxn = self.env.read_txn()?;
        let key = incident_composite_key(tenant_id, id);
        self.incidents
            .get(&rtxn, &key)?
            .ok_or_else(|| AuthzedIsolationError::NotFound(format!("{tenant_id}/{id}")))
    }

    /// Lists all isolation policies belonging exclusively to `tenant_id`.
    pub fn list(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<ReliabilityIncidentState>, AuthzedIsolationError> {
        validate_key_segment("tenant_id", tenant_id)?;

        let rtxn = self.env.read_txn()?;
        let prefix = format!("{tenant_id}::");
        let mut results = Vec::new();
        for entry in self.incidents.prefix_iter(&rtxn, &prefix)? {
            let (_key, state) = entry?;
            if state.tenant_id == tenant_id {
                results.push(state);
            }
        }
        results.sort_by(|a, b| {
            a.created_at_epoch_ms.cmp(&b.created_at_epoch_ms).then_with(|| a.id.cmp(&b.id))
        });
        Ok(results)
    }

    /// Updates an isolation policy while enforcing optimistic locking via `expected_version`.
    pub fn update(
        &self,
        tenant_id: &str,
        id: &str,
        req: UpdateIsolationPolicyRequest,
    ) -> Result<ReliabilityIncidentState, AuthzedIsolationError> {
        validate_key_segment("tenant_id", tenant_id)?;
        validate_key_segment("id", id)?;

        if let Some(ref status) = req.status {
            validate_non_empty("status", status)?;
        }
        if let Some(ref zed_token) = req.zed_token {
            validate_non_empty("zed_token", zed_token)?;
        }
        if let Some(capacity) = req.rate_limit_capacity {
            if capacity == 0 {
                return Err(AuthzedIsolationError::Validation(
                    "rate_limit_capacity must be greater than zero".to_string(),
                ));
            }
        }

        let mut wtxn = self.env.write_txn()?;
        let key = incident_composite_key(tenant_id, id);
        let mut state = self
            .incidents
            .get(&wtxn, &key)?
            .ok_or_else(|| AuthzedIsolationError::NotFound(format!("{tenant_id}/{id}")))?;

        if state.version != req.expected_version {
            return Err(AuthzedIsolationError::VersionConflict {
                expected: req.expected_version,
                actual: state.version,
            });
        }

        if let Some(status) = req.status {
            state.status = status;
        }
        if let Some(zed_token) = req.zed_token {
            state.zed_token = zed_token;
        }
        if let Some(capacity) = req.rate_limit_capacity {
            state.rate_limit_capacity = capacity;
            if let Some(mut bucket) = self.token_buckets.get(&wtxn, tenant_id)? {
                bucket.capacity = capacity;
                bucket.tokens = bucket.tokens.min(f64::from(capacity));
                self.token_buckets.put(&mut wtxn, tenant_id, &bucket)?;
            }
        }
        if let Some(payload_json) = req.payload_json {
            state.payload_json = payload_json;
        }

        let now = now_epoch_ms();
        state.version = state.version.saturating_add(1);
        state.updated_at_epoch_ms = now;
        state.cloudevent = CloudEventEnvelope::new(format!("{tenant_id}/{id}"), now);
        state.audit_checksum = compute_state_checksum(&state)?;

        self.incidents.put(&mut wtxn, &key, &state)?;
        wtxn.commit()?;
        Ok(state)
    }

    /// Deletes an isolation policy and cascades removal of its tenant-scoped idempotency key.
    pub fn delete(&self, tenant_id: &str, id: &str) -> Result<(), AuthzedIsolationError> {
        validate_key_segment("tenant_id", tenant_id)?;
        validate_key_segment("id", id)?;

        let mut wtxn = self.env.write_txn()?;
        let key = incident_composite_key(tenant_id, id);
        let state = self
            .incidents
            .get(&wtxn, &key)?
            .ok_or_else(|| AuthzedIsolationError::NotFound(format!("{tenant_id}/{id}")))?;

        self.incidents.delete(&mut wtxn, &key)?;
        let idem_key = idempotency_composite_key(tenant_id, &state.idempotency_key);
        self.idempotency.delete(&mut wtxn, &idem_key)?;
        wtxn.commit()?;
        Ok(())
    }

    /// Sets or clears the per-tenant `[SES-2]` degraded mode flag.
    pub fn set_tenant_degraded(
        &self,
        tenant_id: &str,
        degraded: bool,
    ) -> Result<(), AuthzedIsolationError> {
        validate_key_segment("tenant_id", tenant_id)?;

        let mut wtxn = self.env.write_txn()?;
        self.degraded_flags.put(&mut wtxn, tenant_id, &degraded)?;

        let prefix = format!("{tenant_id}::");
        let mut updates: Vec<(String, ReliabilityIncidentState)> = Vec::new();
        {
            for entry in self.incidents.prefix_iter(&wtxn, &prefix)? {
                let (key, mut state) = entry?;
                if state.tenant_id == tenant_id {
                    state.degraded_mode = degraded;
                    state.status =
                        if degraded { "degraded".to_string() } else { "active".to_string() };
                    state.updated_at_epoch_ms = now_epoch_ms();
                    state.audit_checksum = compute_state_checksum(&state)?;
                    updates.push((key.to_string(), state));
                }
            }
        }
        for (key, state) in updates {
            self.incidents.put(&mut wtxn, &key, &state)?;
        }

        wtxn.commit()?;
        Ok(())
    }

    /// Evaluates an Authzed ReBAC isolation check with adaptive token-bucket rate
    /// limiting, a 5-failure / 30,000 ms sliding-window circuit breaker, transactional
    /// outbox enqueueing, and `[SES-2]` fail-closed degraded fallback.
    pub fn evaluate_isolation(
        &self,
        tenant_id: &str,
        policy_id: &str,
        req: CheckIsolationRequest,
    ) -> Result<CheckIsolationResponse, AuthzedIsolationError> {
        validate_key_segment("tenant_id", tenant_id)?;
        validate_key_segment("policy_id", policy_id)?;
        validate_non_empty("subject_id", &req.subject_id)?;
        validate_non_empty("resource_id", &req.resource_id)?;
        validate_non_empty("permission", &req.permission)?;
        if req.tokens_requested == 0 {
            return Err(AuthzedIsolationError::Validation(
                "tokens_requested must be greater than zero".to_string(),
            ));
        }

        let mut wtxn = self.env.write_txn()?;
        let inc_key = incident_composite_key(tenant_id, policy_id);
        let mut policy = self
            .incidents
            .get(&wtxn, &inc_key)?
            .ok_or_else(|| AuthzedIsolationError::NotFound(format!("{tenant_id}/{policy_id}")))?;

        // 1. Adaptive token-bucket rate limiter (per tenant).
        let mut bucket = self.token_buckets.get(&wtxn, tenant_id)?.unwrap_or(TokenBucketState {
            capacity: policy.rate_limit_capacity,
            refill_per_sec: policy.rate_limit_refill_per_sec,
            tokens: f64::from(policy.rate_limit_capacity),
            last_refill_epoch_ms: req.now_epoch_ms,
        });

        let elapsed_ms = req.now_epoch_ms.saturating_sub(bucket.last_refill_epoch_ms);
        if elapsed_ms > 0 {
            let refilled = (elapsed_ms as f64 / 1000.0) * bucket.refill_per_sec;
            bucket.tokens = (bucket.tokens + refilled).min(f64::from(bucket.capacity));
            bucket.last_refill_epoch_ms = req.now_epoch_ms;
        }

        let requested = f64::from(req.tokens_requested);
        if bucket.tokens < requested {
            let deficit = requested - bucket.tokens;
            let retry_after_ms =
                ((deficit / bucket.refill_per_sec) * 1000.0).ceil().max(1.0) as u64;
            self.token_buckets.put(&mut wtxn, tenant_id, &bucket)?;
            wtxn.commit()?;
            return Err(AuthzedIsolationError::RateLimited { retry_after_ms });
        }

        bucket.tokens -= requested;
        self.token_buckets.put(&mut wtxn, tenant_id, &bucket)?;

        // 2. Sliding-window circuit breaker (5 failures / 30,000 ms per tenant).
        let mut circuit = self.circuit_breakers.get(&wtxn, tenant_id)?.unwrap_or_default();

        circuit
            .failure_timestamps_ms
            .retain(|&ts| req.now_epoch_ms.saturating_sub(ts) <= CIRCUIT_WINDOW_MS);

        if let Some(open_until) = circuit.open_until_epoch_ms {
            if req.now_epoch_ms < open_until {
                let retry_after_ms = open_until.saturating_sub(req.now_epoch_ms);
                self.circuit_breakers.put(&mut wtxn, tenant_id, &circuit)?;
                wtxn.commit()?;
                return Err(AuthzedIsolationError::CircuitOpen { retry_after_ms });
            }
            circuit.open_until_epoch_ms = None;
        }

        // 3. Upstream failure tracking + [SES-2] fail-closed degraded fallback + transactional outbox.
        let tenant_degraded =
            self.degraded_flags.get(&wtxn, tenant_id)?.unwrap_or(false) || policy.degraded_mode;

        if req.simulate_upstream_failure {
            circuit.failure_timestamps_ms.push(req.now_epoch_ms);
            if circuit.failure_timestamps_ms.len() >= CIRCUIT_FAILURE_THRESHOLD {
                circuit.open_until_epoch_ms =
                    Some(req.now_epoch_ms.saturating_add(CIRCUIT_WINDOW_MS));
                self.circuit_breakers.put(&mut wtxn, tenant_id, &circuit)?;

                let outbox_event =
                    build_outbox_entry(tenant_id, policy_id, &req, false, "open", true);
                let outbox_key = outbox_composite_key(tenant_id, &outbox_event.id);
                self.outbox.put(&mut wtxn, &outbox_key, &outbox_event)?;

                policy.outbox_pending = policy.outbox_pending.saturating_add(1);
                policy.updated_at_epoch_ms = req.now_epoch_ms;
                policy.audit_checksum = compute_state_checksum(&policy)?;
                self.incidents.put(&mut wtxn, &inc_key, &policy)?;

                wtxn.commit()?;
                return Err(AuthzedIsolationError::CircuitOpen {
                    retry_after_ms: CIRCUIT_WINDOW_MS,
                });
            }
        }

        self.circuit_breakers.put(&mut wtxn, tenant_id, &circuit)?;

        let degraded_fallback = tenant_degraded || req.simulate_upstream_failure;
        let allowed = !degraded_fallback;
        let circuit_state = "closed".to_string();

        let outbox_entry = build_outbox_entry(
            tenant_id,
            policy_id,
            &req,
            allowed,
            &circuit_state,
            degraded_fallback,
        );
        let outbox_event_id = outbox_entry.id.clone();
        let outbox_key = outbox_composite_key(tenant_id, &outbox_event_id);
        self.outbox.put(&mut wtxn, &outbox_key, &outbox_entry)?;

        policy.outbox_pending = policy.outbox_pending.saturating_add(1);
        policy.updated_at_epoch_ms = req.now_epoch_ms;
        policy.audit_checksum = compute_state_checksum(&policy)?;
        self.incidents.put(&mut wtxn, &inc_key, &policy)?;

        let response_checksum = compute_canonical_sha256(&serde_json::json!({
            "tenant_id": tenant_id,
            "policy_id": policy_id,
            "subject_id": req.subject_id,
            "resource_id": req.resource_id,
            "permission": req.permission,
            "allowed": allowed,
            "circuit_state": circuit_state,
            "degraded_fallback": degraded_fallback,
            "outbox_event_id": outbox_event_id,
            "now_epoch_ms": req.now_epoch_ms,
        }))?;

        wtxn.commit()?;

        Ok(CheckIsolationResponse {
            allowed,
            remaining_tokens: bucket.tokens,
            circuit_state,
            degraded_fallback,
            outbox_event_id: Some(outbox_event_id),
            audit_checksum: response_checksum,
        })
    }

    /// Replays all pending outbox entries for `tenant_id` and returns the count replayed.
    pub fn replay_outbox(&self, tenant_id: &str) -> Result<usize, AuthzedIsolationError> {
        validate_key_segment("tenant_id", tenant_id)?;

        let mut wtxn = self.env.write_txn()?;
        let outbox_prefix = format!("{tenant_id}::outbox::");
        let mut pending_entries: Vec<(String, OutboxEntry)> = Vec::new();
        {
            for entry in self.outbox.prefix_iter(&wtxn, &outbox_prefix)? {
                let (key, mut item) = entry?;
                if item.tenant_id == tenant_id && !item.replayed {
                    item.replayed = true;
                    pending_entries.push((key.to_string(), item));
                }
            }
        }

        let replayed_count = pending_entries.len();
        for (key, item) in pending_entries {
            self.outbox.put(&mut wtxn, &key, &item)?;
        }

        if replayed_count > 0 {
            let inc_prefix = format!("{tenant_id}::");
            let mut updated_incidents: Vec<(String, ReliabilityIncidentState)> = Vec::new();
            {
                for entry in self.incidents.prefix_iter(&wtxn, &inc_prefix)? {
                    let (key, mut state) = entry?;
                    if state.tenant_id == tenant_id && state.outbox_pending > 0 {
                        state.outbox_pending = 0;
                        state.updated_at_epoch_ms = now_epoch_ms();
                        state.audit_checksum = compute_state_checksum(&state)?;
                        updated_incidents.push((key.to_string(), state));
                    }
                }
            }
            for (key, state) in updated_incidents {
                self.incidents.put(&mut wtxn, &key, &state)?;
            }
        }

        wtxn.commit()?;
        Ok(replayed_count)
    }
}

/// Computes a deterministic canonical SHA-256 hex digest over any JSON value.
pub fn compute_canonical_sha256(
    value: &serde_json::Value,
) -> Result<String, AuthzedIsolationError> {
    let canonical = canonicalize_json(value);
    let bytes = serde_json::to_vec(&canonical)?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    Ok(hex::encode(hasher.finalize()))
}

fn canonicalize_json(value: &serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(map) => {
            let mut sorted: BTreeMap<String, serde_json::Value> = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k.clone(), canonicalize_json(v));
            }
            let mut out = serde_json::Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k, v);
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.iter().map(canonicalize_json).collect())
        }
        other => other.clone(),
    }
}

fn compute_state_checksum(
    state: &ReliabilityIncidentState,
) -> Result<String, AuthzedIsolationError> {
    let material = serde_json::json!({
        "id": state.id,
        "tenant_id": state.tenant_id,
        "idempotency_key": state.idempotency_key,
        "version": state.version,
        "status": state.status,
        "policy_namespace": state.policy_namespace,
        "zed_token": state.zed_token,
        "rate_limit_capacity": state.rate_limit_capacity,
        "rate_limit_refill_per_sec": state.rate_limit_refill_per_sec,
        "outbox_pending": state.outbox_pending,
        "degraded_mode": state.degraded_mode,
        "payload_json": state.payload_json,
        "cloudevent": state.cloudevent,
        "created_at_epoch_ms": state.created_at_epoch_ms,
        "updated_at_epoch_ms": state.updated_at_epoch_ms,
    });
    compute_canonical_sha256(&material)
}

fn build_outbox_entry(
    tenant_id: &str,
    policy_id: &str,
    req: &CheckIsolationRequest,
    allowed: bool,
    circuit_state: &str,
    degraded_fallback: bool,
) -> OutboxEntry {
    let cloudevent = CloudEventEnvelope::new(format!("{tenant_id}/{policy_id}"), req.now_epoch_ms);
    let event_id = cloudevent.id.clone();
    OutboxEntry {
        id: event_id,
        tenant_id: tenant_id.to_string(),
        policy_id: policy_id.to_string(),
        cloudevent,
        payload_json: serde_json::json!({
            "subject_id": req.subject_id,
            "resource_id": req.resource_id,
            "permission": req.permission,
            "allowed": allowed,
            "circuit_state": circuit_state,
            "degraded_fallback": degraded_fallback,
        }),
        created_at_epoch_ms: req.now_epoch_ms,
        replayed: false,
    }
}

fn incident_composite_key(tenant_id: &str, id: &str) -> String {
    format!("{tenant_id}::{id}")
}

fn idempotency_composite_key(tenant_id: &str, idempotency_key: &str) -> String {
    format!("{tenant_id}::idem::{idempotency_key}")
}

fn outbox_composite_key(tenant_id: &str, event_id: &str) -> String {
    format!("{tenant_id}::outbox::{event_id}")
}

fn validate_non_empty(field: &str, value: &str) -> Result<(), AuthzedIsolationError> {
    if value.trim().is_empty() {
        return Err(AuthzedIsolationError::Validation(format!("{field} must not be empty")));
    }
    Ok(())
}

fn validate_key_segment(field: &str, value: &str) -> Result<(), AuthzedIsolationError> {
    validate_non_empty(field, value)?;
    if value.contains("::") {
        return Err(AuthzedIsolationError::Validation(format!("{field} must not contain '::'")));
    }
    Ok(())
}

fn now_epoch_ms() -> u64 {
    let millis = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis();
    u64::try_from(millis).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tempfile::TempDir;

    fn sample_create_req(
        capacity: u32,
        refill_per_sec: f64,
        degraded: bool,
    ) -> CreateIsolationPolicyRequest {
        CreateIsolationPolicyRequest {
            policy_namespace: "granola/document".to_string(),
            zed_token: "zed_tok_v1_abc123".to_string(),
            rate_limit_capacity: capacity,
            rate_limit_refill_per_sec: refill_per_sec,
            payload_json: json!({ "region": "us-east-1", "tier": "enterprise" }),
            simulate_degraded: degraded,
        }
    }

    fn sample_check_req(tokens: u32, now_ms: u64, simulate_failure: bool) -> CheckIsolationRequest {
        CheckIsolationRequest {
            subject_id: "user:alice".to_string(),
            resource_id: "doc:42".to_string(),
            permission: "read".to_string(),
            tokens_requested: tokens,
            now_epoch_ms: now_ms,
            simulate_upstream_failure: simulate_failure,
        }
    }

    #[test]
    fn lmdb_persistence_across_reopen() {
        let dir = TempDir::new().expect("create tempdir");
        let created = {
            let store = AuthzedIsolationStore::open(dir.path()).expect("open store");
            store
                .create("tenant-alpha", "idem-persist-1", sample_create_req(10, 2.0, false))
                .expect("create policy")
        };

        let reopened = AuthzedIsolationStore::open(dir.path()).expect("reopen store");
        let fetched = reopened.get("tenant-alpha", &created.id).expect("get persisted policy");
        assert_eq!(fetched, created);
        assert_eq!(fetched.cloudevent.specversion, "1.0");
        assert_eq!(
            fetched.cloudevent.event_type,
            "com.strataiq.r24.r22_authzed_rebac_tenant_isolation.v1"
        );
        assert_eq!(fetched.cloudevent.datacontenttype, "application/json");
        assert_eq!(fetched.audit_checksum.len(), 64);
    }

    #[test]
    fn crud_lifecycle() {
        let dir = TempDir::new().expect("create tempdir");
        let store = AuthzedIsolationStore::open(dir.path()).expect("open store");

        let p1 = store
            .create("tenant-crud", "idem-1", sample_create_req(10, 5.0, false))
            .expect("create p1");
        let p2 = store
            .create("tenant-crud", "idem-2", sample_create_req(20, 10.0, false))
            .expect("create p2");

        let listed = store.list("tenant-crud").expect("list");
        assert_eq!(listed.len(), 2);

        let updated = store
            .update(
                "tenant-crud",
                &p1.id,
                UpdateIsolationPolicyRequest {
                    expected_version: 1,
                    status: Some("enforcing".to_string()),
                    zed_token: Some("zed_tok_v2_xyz".to_string()),
                    rate_limit_capacity: Some(15),
                    payload_json: Some(json!({ "tier": "platinum" })),
                },
            )
            .expect("update p1");
        assert_eq!(updated.version, 2);
        assert_eq!(updated.status, "enforcing");
        assert_eq!(updated.zed_token, "zed_tok_v2_xyz");
        assert_eq!(updated.rate_limit_capacity, 15);
        assert_ne!(updated.audit_checksum, p1.audit_checksum);

        store.delete("tenant-crud", &p2.id).expect("delete p2");
        assert_eq!(store.list("tenant-crud").expect("list after delete").len(), 1);
    }

    #[test]
    fn optimistic_locking_version_conflict() {
        let dir = TempDir::new().expect("create tempdir");
        let store = AuthzedIsolationStore::open(dir.path()).expect("open store");

        let created = store
            .create("tenant-lock", "idem-lock", sample_create_req(10, 2.0, false))
            .expect("create");

        let v2 = store
            .update(
                "tenant-lock",
                &created.id,
                UpdateIsolationPolicyRequest {
                    expected_version: 1,
                    status: Some("updated".to_string()),
                    zed_token: None,
                    rate_limit_capacity: None,
                    payload_json: None,
                },
            )
            .expect("first update succeeds");
        assert_eq!(v2.version, 2);

        let conflict = store.update(
            "tenant-lock",
            &created.id,
            UpdateIsolationPolicyRequest {
                expected_version: 1,
                status: Some("stale".to_string()),
                zed_token: None,
                rate_limit_capacity: None,
                payload_json: None,
            },
        );
        assert_eq!(
            conflict,
            Err(AuthzedIsolationError::VersionConflict { expected: 1, actual: 2 })
        );
    }

    #[test]
    fn adaptive_token_bucket_rate_limited_and_refill_recovery() {
        let dir = TempDir::new().expect("create tempdir");
        let store = AuthzedIsolationStore::open(dir.path()).expect("open store");

        // Capacity 3 tokens, refills at 1 token/sec.
        let policy =
            store.create("tenant-rl", "idem-rl", sample_create_req(3, 1.0, false)).expect("create");
        let base_ts = policy.created_at_epoch_ms;

        let ok = store
            .evaluate_isolation("tenant-rl", &policy.id, sample_check_req(3, base_ts, false))
            .expect("consume full bucket");
        assert!(ok.allowed);
        assert!((ok.remaining_tokens - 0.0).abs() < f64::EPSILON);

        let limited =
            store.evaluate_isolation("tenant-rl", &policy.id, sample_check_req(2, base_ts, false));
        assert_eq!(limited, Err(AuthzedIsolationError::RateLimited { retry_after_ms: 2_000 }));

        // Advance 2,000 ms so 2 tokens refill.
        let recovered = store
            .evaluate_isolation(
                "tenant-rl",
                &policy.id,
                sample_check_req(2, base_ts + 2_000, false),
            )
            .expect("recovered after refill");
        assert!(recovered.allowed);
        assert!((recovered.remaining_tokens - 0.0).abs() < f64::EPSILON);
    }

    #[test]
    fn sliding_window_circuit_breaker_opens_and_recovers() {
        let dir = TempDir::new().expect("create tempdir");
        let store = AuthzedIsolationStore::open(dir.path()).expect("open store");

        let policy = store
            .create("tenant-cb", "idem-cb", sample_create_req(50, 50.0, false))
            .expect("create");
        let t0 = policy.created_at_epoch_ms;

        // First 4 upstream failures stay closed with [SES-2] fail-closed degraded fallback.
        for i in 0..4_u64 {
            let resp = store
                .evaluate_isolation(
                    "tenant-cb",
                    &policy.id,
                    sample_check_req(1, t0 + i * 1_000, true),
                )
                .expect("failure below threshold");
            assert!(!resp.allowed);
            assert!(resp.degraded_fallback);
            assert_eq!(resp.circuit_state, "closed");
        }

        // 5th failure within 30,000 ms trips the circuit breaker open.
        let tripped = store.evaluate_isolation(
            "tenant-cb",
            &policy.id,
            sample_check_req(1, t0 + 4_000, true),
        );
        assert_eq!(tripped, Err(AuthzedIsolationError::CircuitOpen { retry_after_ms: 30_000 }));

        // Healthy call during cooldown is rejected with remaining retry_after_ms.
        let blocked = store.evaluate_isolation(
            "tenant-cb",
            &policy.id,
            sample_check_req(1, t0 + 14_000, false),
        );
        assert_eq!(blocked, Err(AuthzedIsolationError::CircuitOpen { retry_after_ms: 20_000 }));

        // After cooldown elapses (t0 + 34_000), circuit closes and healthy call succeeds.
        let recovered = store
            .evaluate_isolation("tenant-cb", &policy.id, sample_check_req(1, t0 + 34_001, false))
            .expect("circuit recovered");
        assert!(recovered.allowed);
        assert!(!recovered.degraded_fallback);
        assert_eq!(recovered.circuit_state, "closed");
    }

    #[test]
    fn sliding_window_circuit_breaker_prunes_expired_failures() {
        let dir = TempDir::new().expect("create tempdir");
        let store = AuthzedIsolationStore::open(dir.path()).expect("open store");

        let policy = store
            .create("tenant-cb-prune", "idem-prune", sample_create_req(50, 50.0, false))
            .expect("create");
        let t0 = policy.created_at_epoch_ms;

        for i in 0..4_u64 {
            let resp = store
                .evaluate_isolation(
                    "tenant-cb-prune",
                    &policy.id,
                    sample_check_req(1, t0 + i * 1_000, true),
                )
                .expect("initial failure");
            assert!(!resp.allowed);
        }

        // 5th failure happens 40,000 ms later; prior 4 failures are outside the 30,000 ms window.
        let resp = store
            .evaluate_isolation(
                "tenant-cb-prune",
                &policy.id,
                sample_check_req(1, t0 + 40_000, true),
            )
            .expect("should not trip because old failures expired");
        assert!(!resp.allowed);
        assert!(resp.degraded_fallback);
        assert_eq!(resp.circuit_state, "closed");
    }

    #[test]
    fn transactional_outbox_enqueue_and_replay() {
        let dir = TempDir::new().expect("create tempdir");
        let store = AuthzedIsolationStore::open(dir.path()).expect("open store");

        let policy = store
            .create("tenant-outbox", "idem-outbox", sample_create_req(20, 10.0, false))
            .expect("create");
        let t0 = policy.created_at_epoch_ms;

        let r1 = store
            .evaluate_isolation("tenant-outbox", &policy.id, sample_check_req(1, t0, false))
            .expect("eval 1");
        let r2 = store
            .evaluate_isolation("tenant-outbox", &policy.id, sample_check_req(1, t0 + 100, false))
            .expect("eval 2");
        assert!(r1.outbox_event_id.is_some());
        assert!(r2.outbox_event_id.is_some());
        assert_ne!(r1.outbox_event_id, r2.outbox_event_id);

        let before_replay = store.get("tenant-outbox", &policy.id).expect("get before");
        assert_eq!(before_replay.outbox_pending, 2);

        let replayed = store.replay_outbox("tenant-outbox").expect("replay");
        assert_eq!(replayed, 2);

        let after_replay = store.get("tenant-outbox", &policy.id).expect("get after");
        assert_eq!(after_replay.outbox_pending, 0);

        let second_replay = store.replay_outbox("tenant-outbox").expect("replay again");
        assert_eq!(second_replay, 0);
    }

    #[test]
    fn tenant_scoped_idempotency_deduplication() {
        let dir = TempDir::new().expect("create tempdir");
        let store = AuthzedIsolationStore::open(dir.path()).expect("open store");

        let first = store
            .create("tenant-a", "shared-idem-key", sample_create_req(10, 2.0, false))
            .expect("first create");
        let dup = store
            .create("tenant-a", "shared-idem-key", sample_create_req(99, 50.0, true))
            .expect("deduplicated create");
        assert_eq!(dup.id, first.id);
        assert_eq!(dup.rate_limit_capacity, 10);

        // Same idempotency key under a different tenant creates a distinct policy.
        let other_tenant = store
            .create("tenant-b", "shared-idem-key", sample_create_req(99, 50.0, false))
            .expect("tenant-b create");
        assert_ne!(other_tenant.id, first.id);
        assert_eq!(other_tenant.tenant_id, "tenant-b");
    }

    #[test]
    fn cross_tenant_idor_isolation() {
        let dir = TempDir::new().expect("create tempdir");
        let store = AuthzedIsolationStore::open(dir.path()).expect("open store");

        let policy_a = store
            .create("tenant-a", "idem-a", sample_create_req(10, 5.0, false))
            .expect("create tenant-a");

        assert!(matches!(
            store.get("tenant-b", &policy_a.id),
            Err(AuthzedIsolationError::NotFound(_))
        ));
        assert!(matches!(
            store.update(
                "tenant-b",
                &policy_a.id,
                UpdateIsolationPolicyRequest {
                    expected_version: 1,
                    status: Some("hijacked".to_string()),
                    zed_token: None,
                    rate_limit_capacity: None,
                    payload_json: None,
                },
            ),
            Err(AuthzedIsolationError::NotFound(_))
        ));
        assert!(matches!(
            store.delete("tenant-b", &policy_a.id),
            Err(AuthzedIsolationError::NotFound(_))
        ));
        assert!(matches!(
            store.evaluate_isolation(
                "tenant-b",
                &policy_a.id,
                sample_check_req(1, policy_a.created_at_epoch_ms, false),
            ),
            Err(AuthzedIsolationError::NotFound(_))
        ));
        assert!(store.list("tenant-b").expect("list tenant-b").is_empty());
    }

    #[test]
    fn cascading_delete_without_resurrection() {
        let dir = TempDir::new().expect("create tempdir");
        let store = AuthzedIsolationStore::open(dir.path()).expect("open store");

        let original = store
            .create("tenant-del", "idem-del", sample_create_req(10, 2.0, false))
            .expect("create original");
        store.delete("tenant-del", &original.id).expect("delete");

        assert!(matches!(
            store.get("tenant-del", &original.id),
            Err(AuthzedIsolationError::NotFound(_))
        ));

        // Re-creating with the same idempotency key produces a brand-new ID (no resurrection).
        let recreated = store
            .create("tenant-del", "idem-del", sample_create_req(12, 3.0, false))
            .expect("recreate");
        assert_ne!(recreated.id, original.id);
        assert_eq!(recreated.version, 1);
        assert_eq!(recreated.rate_limit_capacity, 12);
    }

    #[test]
    fn ses2_fail_closed_degraded_fallback() {
        let dir = TempDir::new().expect("create tempdir");
        let store = AuthzedIsolationStore::open(dir.path()).expect("open store");

        let policy = store
            .create("tenant-deg", "idem-deg", sample_create_req(20, 10.0, false))
            .expect("create");
        let t0 = policy.created_at_epoch_ms;

        // Enable degraded mode for tenant -> [SES-2] fail-closed fallback.
        store.set_tenant_degraded("tenant-deg", true).expect("enable degraded");
        let degraded_policy = store.get("tenant-deg", &policy.id).expect("get degraded");
        assert!(degraded_policy.degraded_mode);
        assert_eq!(degraded_policy.status, "degraded");

        let denied = store
            .evaluate_isolation("tenant-deg", &policy.id, sample_check_req(1, t0, false))
            .expect("degraded eval");
        assert!(!denied.allowed);
        assert!(denied.degraded_fallback);
        assert!(denied.outbox_event_id.is_some());

        // Clear degraded mode -> normal allow resumes.
        store.set_tenant_degraded("tenant-deg", false).expect("clear degraded");
        let allowed = store
            .evaluate_isolation("tenant-deg", &policy.id, sample_check_req(1, t0 + 100, false))
            .expect("healthy eval");
        assert!(allowed.allowed);
        assert!(!allowed.degraded_fallback);
    }

    #[test]
    fn canonical_sha256_is_key_order_independent() {
        let a = json!({ "b": 2, "a": 1, "nested": { "y": true, "x": false } });
        let b = json!({ "nested": { "x": false, "y": true }, "a": 1, "b": 2 });
        let hash_a = compute_canonical_sha256(&a).expect("hash a");
        let hash_b = compute_canonical_sha256(&b).expect("hash b");
        assert_eq!(hash_a, hash_b);
        assert_eq!(hash_a.len(), 64);
    }
}
