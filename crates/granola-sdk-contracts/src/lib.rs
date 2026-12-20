//! Granola R24-F16: Frozen v1.0 OpenAPI/gRPC & Typed Client SDKs (`internal.core.v1`).
//!
//! Provides a tenant-isolated, ACID LMDB-backed (`heed 0.23.0`) API key grant store for
//! `granola_api_key_grants_f16` with:
//! - Schema-version freeze lock (`1.0.*`, allowed SDK languages, non-empty scopes)
//! - HMAC-SHA256 signed API key grant tokens with caller-supplied signing secrets and
//!   constant-time verification (`hmac::Mac::verify_slice`)
//! - Per-tenant sliding-window circuit breaker (5 failures in 30s -> `CircuitOpen`)
//! - Per-tenant adaptive token-bucket rate limiter (`RateLimited`)
//! - Persisted `Idempotency-Key` deduplication, optimistic locking (`VersionConflict`),
//!   immutable CloudEvents 1.0 audit ledger surviving cascading delete without resurrection,
//!   strict tenant isolation (zero cross-tenant IDOR), and per-tenant `[SES-2]` degraded mode.

#![deny(clippy::todo)]

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use heed::types::{SerdeJson, Str};
use heed::{CommitOrAbort, Database, Env, EnvOpenOptions, WithoutTls};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub const DOMAIN_ENTITY_F16: &str = "granola_api_key_grants_f16";
pub const CONTRACT_NAME_F16: &str = "internal.core.v1";
pub const CLOUDEVENT_TYPE_F16: &str =
    "com.strataiq.r24.frozen_v1_0_openapi_grpc_typed_client_sdks.v1";
pub const CLOUDEVENT_SOURCE_F16: &str = "urn:granola:sdk-contracts:f16";
pub const ALLOWED_SDK_LANGUAGES: [&str; 5] = ["rust", "typescript", "python", "go", "grpc-proto"];

pub const DEFAULT_CIRCUIT_FAILURE_THRESHOLD: usize = 5;
pub const DEFAULT_CIRCUIT_WINDOW_MS: u64 = 30_000;
pub const DEFAULT_RATE_LIMIT_CAPACITY: f64 = 60.0;
pub const DEFAULT_RATE_LIMIT_REFILL_PER_SEC: f64 = 10.0;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Error)]
pub enum SdkContractError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("api key grant not found: {0}")]
    NotFound(String),
    #[error("optimistic lock conflict: expected version {expected}, actual version {actual}")]
    VersionConflict { expected: u64, actual: u64 },
    #[error("rate limited: {0}")]
    RateLimited(String),
    #[error("circuit breaker open: {0}")]
    CircuitOpen(String),
    #[error("unauthorized: {0}")]
    Unauthorized(String),
    #[error("storage error: {0}")]
    Storage(String),
}

impl From<heed::Error> for SdkContractError {
    fn from(err: heed::Error) -> Self {
        Self::Storage(err.to_string())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CloudEventEnvelope {
    pub specversion: String,
    pub id: String,
    pub source: String,
    #[serde(rename = "type")]
    pub event_type: String,
    pub subject: String,
    pub time_epoch_ms: u64,
    pub datacontenttype: String,
    pub tenant_id: String,
    pub actor_id: String,
    pub action: String,
    pub entity: String,
    pub contract: String,
    pub record_id: String,
    pub record_version: u64,
    pub payload_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GrantTokenClaims {
    pub tenant_id: String,
    pub grant_id: String,
    pub schema_version: String,
    pub sdk_language: String,
    pub scopes: Vec<String>,
    pub version: u64,
    pub contract: String,
    pub expires_at_epoch_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApiKeyGrantRecord {
    pub id: String,
    pub tenant_id: String,
    pub entity: String,
    pub contract: String,
    pub client_name: String,
    pub schema_version: String,
    pub sdk_language: String,
    pub scopes: Vec<String>,
    pub status: String,
    pub version: u64,
    pub expires_at_epoch_secs: u64,
    pub signed_token: String,
    pub token_sha256: String,
    pub idempotency_key: Option<String>,
    pub degraded_mode: bool,
    pub fallback_notice: Option<String>,
    pub created_by: String,
    pub updated_by: String,
    pub created_at_epoch_ms: u64,
    pub updated_at_epoch_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateGrantInput {
    pub client_name: String,
    pub schema_version: String,
    pub sdk_language: String,
    pub scopes: Vec<String>,
    pub expires_at_epoch_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateGrantInput {
    pub expected_version: u64,
    pub client_name: Option<String>,
    pub schema_version: Option<String>,
    pub sdk_language: Option<String>,
    pub scopes: Option<Vec<String>>,
    pub status: Option<String>,
    pub expires_at_epoch_secs: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyGrantInput {
    pub grant_id: String,
    pub token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VerifyGrantResult {
    pub valid: bool,
    pub tenant_id: String,
    pub grant_id: String,
    pub schema_version: String,
    pub sdk_language: String,
    pub scopes: Vec<String>,
    pub version: u64,
    pub contract: String,
    pub degraded_mode: bool,
    pub fallback_notice: Option<String>,
    pub verified_at_epoch_ms: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct ResilienceConfig {
    pub rate_limit_capacity: f64,
    pub rate_limit_refill_per_sec: f64,
    pub circuit_failure_threshold: usize,
    pub circuit_window_ms: u64,
}

impl Default for ResilienceConfig {
    fn default() -> Self {
        Self {
            rate_limit_capacity: DEFAULT_RATE_LIMIT_CAPACITY,
            rate_limit_refill_per_sec: DEFAULT_RATE_LIMIT_REFILL_PER_SEC,
            circuit_failure_threshold: DEFAULT_CIRCUIT_FAILURE_THRESHOLD,
            circuit_window_ms: DEFAULT_CIRCUIT_WINDOW_MS,
        }
    }
}

#[derive(Debug, Clone)]
struct CircuitState {
    failures_ms: VecDeque<u64>,
    open_until_ms: Option<u64>,
}

impl CircuitState {
    fn new() -> Self {
        Self { failures_ms: VecDeque::new(), open_until_ms: None }
    }
}

#[derive(Debug)]
struct SlidingWindowCircuitBreaker {
    threshold: usize,
    window_ms: u64,
    tenants: Mutex<HashMap<String, CircuitState>>,
}

impl SlidingWindowCircuitBreaker {
    fn new(threshold: usize, window_ms: u64) -> Self {
        Self {
            threshold: threshold.max(1),
            window_ms: window_ms.max(1),
            tenants: Mutex::new(HashMap::new()),
        }
    }

    fn check(&self, tenant_id: &str, now_ms: u64) -> Result<(), SdkContractError> {
        let mut guard = self.tenants.lock().unwrap_or_else(|e| e.into_inner());
        let state = guard.entry(tenant_id.to_string()).or_insert_with(CircuitState::new);
        Self::prune(state, now_ms, self.window_ms);

        if let Some(open_until) = state.open_until_ms {
            if now_ms < open_until {
                return Err(SdkContractError::CircuitOpen(format!(
                    "circuit open for tenant '{tenant_id}' until {open_until}ms"
                )));
            }
            state.open_until_ms = None;
        }
        Ok(())
    }

    fn record_failure(&self, tenant_id: &str, now_ms: u64) {
        let mut guard = self.tenants.lock().unwrap_or_else(|e| e.into_inner());
        let state = guard.entry(tenant_id.to_string()).or_insert_with(CircuitState::new);
        Self::prune(state, now_ms, self.window_ms);
        state.failures_ms.push_back(now_ms);
        if state.failures_ms.len() >= self.threshold {
            state.open_until_ms = Some(now_ms.saturating_add(self.window_ms));
        }
    }

    fn record_success(&self, tenant_id: &str, now_ms: u64) {
        let mut guard = self.tenants.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(state) = guard.get_mut(tenant_id) {
            Self::prune(state, now_ms, self.window_ms);
            if let Some(open_until) = state.open_until_ms {
                if now_ms >= open_until {
                    state.open_until_ms = None;
                    state.failures_ms.clear();
                }
            }
        }
    }

    fn recent_failure_count(&self, tenant_id: &str, now_ms: u64) -> usize {
        let mut guard = self.tenants.lock().unwrap_or_else(|e| e.into_inner());
        let Some(state) = guard.get_mut(tenant_id) else {
            return 0;
        };
        Self::prune(state, now_ms, self.window_ms);
        state.failures_ms.len()
    }

    fn prune(state: &mut CircuitState, now_ms: u64, window_ms: u64) {
        let cutoff = now_ms.saturating_sub(window_ms);
        while let Some(&front) = state.failures_ms.front() {
            if front < cutoff {
                state.failures_ms.pop_front();
            } else {
                break;
            }
        }
    }
}

#[derive(Debug, Clone)]
struct BucketState {
    tokens: f64,
    last_refill_ms: u64,
}

#[derive(Debug)]
struct AdaptiveTokenBucketLimiter {
    base_capacity: f64,
    base_refill_per_sec: f64,
    buckets: Mutex<HashMap<String, BucketState>>,
}

impl AdaptiveTokenBucketLimiter {
    fn new(base_capacity: f64, base_refill_per_sec: f64) -> Self {
        Self {
            base_capacity: base_capacity.max(1.0),
            base_refill_per_sec: base_refill_per_sec.max(0.0),
            buckets: Mutex::new(HashMap::new()),
        }
    }

    fn acquire(
        &self,
        tenant_id: &str,
        now_ms: u64,
        degraded: bool,
        recent_failures: usize,
    ) -> Result<(), SdkContractError> {
        let pressure_factor = if degraded || recent_failures >= 2 { 0.5 } else { 1.0 };
        let effective_capacity = (self.base_capacity * pressure_factor).max(1.0);
        let effective_refill_per_sec = self.base_refill_per_sec * pressure_factor;

        let mut guard = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        let bucket = guard
            .entry(tenant_id.to_string())
            .or_insert_with(|| BucketState { tokens: effective_capacity, last_refill_ms: now_ms });

        let elapsed_ms = now_ms.saturating_sub(bucket.last_refill_ms);
        if elapsed_ms > 0 {
            let refill = (elapsed_ms as f64 / 1000.0) * effective_refill_per_sec;
            bucket.tokens = (bucket.tokens + refill).min(effective_capacity);
            bucket.last_refill_ms = now_ms;
        } else if bucket.tokens > effective_capacity {
            bucket.tokens = effective_capacity;
        }

        if bucket.tokens < 1.0 {
            return Err(SdkContractError::RateLimited(format!(
                "token bucket exhausted for tenant '{tenant_id}'"
            )));
        }
        bucket.tokens -= 1.0;
        Ok(())
    }
}

/// Signs API key grant claims with HMAC-SHA256 using a caller-supplied `signing_secret`.
///
/// Format: `<hex_payload>.<hex_hmac_sha256>`.
pub fn sign_grant_token(
    claims: &GrantTokenClaims,
    signing_secret: &[u8],
) -> Result<String, SdkContractError> {
    if signing_secret.is_empty() {
        return Err(SdkContractError::Unauthorized("signing secret must not be empty".to_string()));
    }

    let payload_bytes = serde_json::to_vec(claims)
        .map_err(|e| SdkContractError::Validation(format!("serialize token claims failed: {e}")))?;
    let mut mac = HmacSha256::new_from_slice(signing_secret)
        .map_err(|e| SdkContractError::Unauthorized(format!("invalid signing secret: {e}")))?;
    mac.update(&payload_bytes);
    let tag = mac.finalize().into_bytes();

    Ok(format!("{}.{}", hex::encode(&payload_bytes), hex::encode(tag)))
}

/// Verifies a signed grant token using constant-time HMAC-SHA256 verification and returns
/// the decoded `GrantTokenClaims`.
pub fn verify_signed_token_claims(
    token: &str,
    signing_secret: &[u8],
) -> Result<GrantTokenClaims, SdkContractError> {
    if signing_secret.is_empty() {
        return Err(SdkContractError::Unauthorized("signing secret must not be empty".to_string()));
    }

    let mut parts = token.split('.');
    let Some(payload_hex) = parts.next() else {
        return Err(SdkContractError::Unauthorized("malformed grant token".to_string()));
    };
    let Some(tag_hex) = parts.next() else {
        return Err(SdkContractError::Unauthorized("malformed grant token".to_string()));
    };
    if parts.next().is_some() || payload_hex.is_empty() || tag_hex.is_empty() {
        return Err(SdkContractError::Unauthorized("malformed grant token".to_string()));
    }

    let payload_bytes = hex::decode(payload_hex).map_err(|_| {
        SdkContractError::Unauthorized("malformed grant token payload encoding".to_string())
    })?;
    let tag_bytes = hex::decode(tag_hex).map_err(|_| {
        SdkContractError::Unauthorized("malformed grant token signature encoding".to_string())
    })?;

    let mut mac = HmacSha256::new_from_slice(signing_secret)
        .map_err(|e| SdkContractError::Unauthorized(format!("invalid signing secret: {e}")))?;
    mac.update(&payload_bytes);
    mac.verify_slice(&tag_bytes).map_err(|_| {
        SdkContractError::Unauthorized("invalid grant token HMAC-SHA256 signature".to_string())
    })?;

    serde_json::from_slice(&payload_bytes).map_err(|_| {
        SdkContractError::Unauthorized("malformed grant token claims payload".to_string())
    })
}

#[derive(Clone)]
pub struct SdkContractStore {
    env: Env<WithoutTls>,
    grants: Database<'static, Str, SerdeJson<ApiKeyGrantRecord>>,
    idempotency: Database<'static, Str, Str>,
    events: Database<'static, Str, SerdeJson<CloudEventEnvelope>>,
    degraded: Database<'static, Str, SerdeJson<bool>>,
    circuit_breaker: Arc<SlidingWindowCircuitBreaker>,
    rate_limiter: Arc<AdaptiveTokenBucketLimiter>,
    event_seq: Arc<AtomicU64>,
}

impl SdkContractStore {
    pub fn open(path: &Path) -> Result<Self, SdkContractError> {
        Self::open_with_config(path, ResilienceConfig::default())
    }

    pub fn open_with_config(
        path: &Path,
        config: ResilienceConfig,
    ) -> Result<Self, SdkContractError> {
        fs::create_dir_all(path)
            .map_err(|e| SdkContractError::Storage(format!("create_dir_all failed: {e}")))?;

        let options = EnvOpenOptions::new();
        let mut options = options.read_txn_without_tls();
        options.map_size(64 * 1024 * 1024);
        options.max_dbs(8);

        // SAFETY: `EnvOpenOptions::open` requires that no other process opens the same LMDB
        // environment with incompatible flags. Each store directory is owned exclusively by this
        // process with fixed WithoutTls flags, map size, and max_dbs.
        let env = unsafe {
            options
                .open(path)
                .map_err(|e| SdkContractError::Storage(format!("lmdb open failed: {e}")))?
        };

        let wtxn = env
            .write_txn()
            .map_err(|e| SdkContractError::Storage(format!("write_txn failed: {e}")))?;
        let (grants, idempotency, events, degraded) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, SdkContractError> {
                let grants = dbo.create_database(wtxn, Some("grants")).map_err(|e| {
                    SdkContractError::Storage(format!("create grants db failed: {e}"))
                })?;
                let idempotency = dbo.create_database(wtxn, Some("idempotency")).map_err(|e| {
                    SdkContractError::Storage(format!("create idempotency db failed: {e}"))
                })?;
                let events = dbo.create_database(wtxn, Some("events")).map_err(|e| {
                    SdkContractError::Storage(format!("create events db failed: {e}"))
                })?;
                let degraded = dbo.create_database(wtxn, Some("degraded")).map_err(|e| {
                    SdkContractError::Storage(format!("create degraded db failed: {e}"))
                })?;
                Ok(CommitOrAbort::<_, ()>::Commit((grants, idempotency, events, degraded)))
            })
            .map_err(|e| SdkContractError::Storage(format!("create dbs failed: {e}")))?
            .unwrap_commit();

        Ok(Self {
            env,
            grants,
            idempotency,
            events,
            degraded,
            circuit_breaker: Arc::new(SlidingWindowCircuitBreaker::new(
                config.circuit_failure_threshold,
                config.circuit_window_ms,
            )),
            rate_limiter: Arc::new(AdaptiveTokenBucketLimiter::new(
                config.rate_limit_capacity,
                config.rate_limit_refill_per_sec,
            )),
            event_seq: Arc::new(AtomicU64::new(0)),
        })
    }

    pub fn create_grant(
        &self,
        tenant_id: &str,
        actor_id: &str,
        input: CreateGrantInput,
        signing_secret: &[u8],
        idempotency_key: Option<&str>,
    ) -> Result<ApiKeyGrantRecord, SdkContractError> {
        validate_key_component("tenant_id", tenant_id)?;
        validate_non_empty("actor_id", actor_id)?;
        if let Some(idem) = idempotency_key {
            validate_key_component("idempotency_key", idem)?;
        }

        let now_ms = now_epoch_ms();
        self.guard_resilience(tenant_id, now_ms)?;

        validate_non_empty("client_name", &input.client_name)?;
        validate_frozen_schema_version(&input.schema_version)?;
        validate_sdk_language(&input.sdk_language)?;
        let normalized_scopes = validate_scopes(&input.scopes)?;
        if input.expires_at_epoch_secs == 0 {
            return Err(SdkContractError::Validation(
                "expires_at_epoch_secs must be greater than 0".to_string(),
            ));
        }

        let mut wtxn = self
            .env
            .write_txn()
            .map_err(|e| SdkContractError::Storage(format!("write_txn failed: {e}")))?;

        if let Some(idem) = idempotency_key {
            let idem_composite = composite_key(tenant_id, idem);
            if let Some(existing_id) = self
                .idempotency
                .get(&wtxn, &idem_composite)
                .map_err(|e| SdkContractError::Storage(format!("get idempotency failed: {e}")))?
            {
                let existing_key = composite_key(tenant_id, existing_id);
                if let Some(existing) = self
                    .grants
                    .get(&wtxn, &existing_key)
                    .map_err(|e| SdkContractError::Storage(format!("get grant failed: {e}")))?
                {
                    return Ok(existing);
                }
            }
        }

        let degraded_mode = self
            .degraded
            .get(&wtxn, tenant_id)
            .map_err(|e| SdkContractError::Storage(format!("get degraded failed: {e}")))?
            .unwrap_or(false);
        let fallback_notice = degraded_mode.then(|| build_fallback_notice(tenant_id));

        let grant_id = format!("grant_{}", Uuid::new_v4().simple());
        let claims = GrantTokenClaims {
            tenant_id: tenant_id.to_string(),
            grant_id: grant_id.clone(),
            schema_version: input.schema_version.clone(),
            sdk_language: input.sdk_language.clone(),
            scopes: normalized_scopes.clone(),
            version: 1,
            contract: CONTRACT_NAME_F16.to_string(),
            expires_at_epoch_secs: input.expires_at_epoch_secs,
        };
        let signed_token = sign_grant_token(&claims, signing_secret)?;
        let token_sha256 = sha256_hex(signed_token.as_bytes());

        let record = ApiKeyGrantRecord {
            id: grant_id.clone(),
            tenant_id: tenant_id.to_string(),
            entity: DOMAIN_ENTITY_F16.to_string(),
            contract: CONTRACT_NAME_F16.to_string(),
            client_name: input.client_name.trim().to_string(),
            schema_version: input.schema_version,
            sdk_language: input.sdk_language,
            scopes: normalized_scopes,
            status: if degraded_mode {
                "degraded_active".to_string()
            } else {
                "active".to_string()
            },
            version: 1,
            expires_at_epoch_secs: input.expires_at_epoch_secs,
            signed_token,
            token_sha256,
            idempotency_key: idempotency_key.map(ToOwned::to_owned),
            degraded_mode,
            fallback_notice,
            created_by: actor_id.trim().to_string(),
            updated_by: actor_id.trim().to_string(),
            created_at_epoch_ms: now_ms,
            updated_at_epoch_ms: now_ms,
        };

        let grant_key = composite_key(tenant_id, &grant_id);
        self.grants
            .put(&mut wtxn, &grant_key, &record)
            .map_err(|e| SdkContractError::Storage(format!("put grant failed: {e}")))?;

        if let Some(idem) = idempotency_key {
            let idem_composite = composite_key(tenant_id, idem);
            self.idempotency
                .put(&mut wtxn, &idem_composite, &grant_id)
                .map_err(|e| SdkContractError::Storage(format!("put idempotency failed: {e}")))?;
        }

        let event = self.build_cloudevent(tenant_id, actor_id, "created", &record, now_ms);
        let event_key = self.next_event_key(tenant_id, now_ms, &event.id);
        self.events
            .put(&mut wtxn, &event_key, &event)
            .map_err(|e| SdkContractError::Storage(format!("put event failed: {e}")))?;

        wtxn.commit()
            .map_err(|e| SdkContractError::Storage(format!("commit create_grant failed: {e}")))?;

        self.circuit_breaker.record_success(tenant_id, now_ms);
        Ok(record)
    }

    pub fn get_grant(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<ApiKeyGrantRecord, SdkContractError> {
        validate_key_component("tenant_id", tenant_id)?;
        validate_key_component("id", id)?;

        let rtxn = self
            .env
            .read_txn()
            .map_err(|e| SdkContractError::Storage(format!("read_txn failed: {e}")))?;
        let key = composite_key(tenant_id, id);
        let record = self
            .grants
            .get(&rtxn, &key)
            .map_err(|e| SdkContractError::Storage(format!("get grant failed: {e}")))?
            .ok_or_else(|| SdkContractError::NotFound(id.to_string()))?;

        if record.tenant_id != tenant_id {
            return Err(SdkContractError::NotFound(id.to_string()));
        }
        Ok(record)
    }

    pub fn list_grants(&self, tenant_id: &str) -> Result<Vec<ApiKeyGrantRecord>, SdkContractError> {
        validate_key_component("tenant_id", tenant_id)?;

        let rtxn = self
            .env
            .read_txn()
            .map_err(|e| SdkContractError::Storage(format!("read_txn failed: {e}")))?;
        let prefix = format!("{tenant_id}\0");
        let iter = self
            .grants
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| SdkContractError::Storage(format!("prefix_iter grants failed: {e}")))?;

        let mut results = Vec::new();
        for item in iter {
            let (_, record) = item
                .map_err(|e| SdkContractError::Storage(format!("iter grants item failed: {e}")))?;
            if record.tenant_id == tenant_id {
                results.push(record);
            }
        }
        Ok(results)
    }

    pub fn update_grant(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        input: UpdateGrantInput,
        signing_secret: &[u8],
    ) -> Result<ApiKeyGrantRecord, SdkContractError> {
        validate_key_component("tenant_id", tenant_id)?;
        validate_non_empty("actor_id", actor_id)?;
        validate_key_component("id", id)?;

        let now_ms = now_epoch_ms();
        self.guard_resilience(tenant_id, now_ms)?;

        let key = composite_key(tenant_id, id);
        let mut wtxn = self
            .env
            .write_txn()
            .map_err(|e| SdkContractError::Storage(format!("write_txn failed: {e}")))?;
        let mut record = self
            .grants
            .get(&wtxn, &key)
            .map_err(|e| SdkContractError::Storage(format!("get grant failed: {e}")))?
            .ok_or_else(|| SdkContractError::NotFound(id.to_string()))?;

        if record.tenant_id != tenant_id {
            return Err(SdkContractError::NotFound(id.to_string()));
        }

        if record.version != input.expected_version {
            return Err(SdkContractError::VersionConflict {
                expected: input.expected_version,
                actual: record.version,
            });
        }

        if let Some(client_name) = input.client_name {
            validate_non_empty("client_name", &client_name)?;
            record.client_name = client_name.trim().to_string();
        }
        if let Some(schema_version) = input.schema_version {
            validate_frozen_schema_version(&schema_version)?;
            record.schema_version = schema_version;
        }
        if let Some(sdk_language) = input.sdk_language {
            validate_sdk_language(&sdk_language)?;
            record.sdk_language = sdk_language;
        }
        if let Some(scopes) = input.scopes {
            record.scopes = validate_scopes(&scopes)?;
        }
        if let Some(status) = input.status {
            validate_status(&status)?;
            record.status = status;
        }
        if let Some(expires_at_epoch_secs) = input.expires_at_epoch_secs {
            if expires_at_epoch_secs == 0 {
                return Err(SdkContractError::Validation(
                    "expires_at_epoch_secs must be greater than 0".to_string(),
                ));
            }
            record.expires_at_epoch_secs = expires_at_epoch_secs;
        }

        let degraded_mode = self
            .degraded
            .get(&wtxn, tenant_id)
            .map_err(|e| SdkContractError::Storage(format!("get degraded failed: {e}")))?
            .unwrap_or(false);
        record.degraded_mode = degraded_mode;
        record.fallback_notice = degraded_mode.then(|| build_fallback_notice(tenant_id));
        record.version += 1;
        record.updated_by = actor_id.trim().to_string();
        record.updated_at_epoch_ms = now_ms;

        let claims = GrantTokenClaims {
            tenant_id: record.tenant_id.clone(),
            grant_id: record.id.clone(),
            schema_version: record.schema_version.clone(),
            sdk_language: record.sdk_language.clone(),
            scopes: record.scopes.clone(),
            version: record.version,
            contract: record.contract.clone(),
            expires_at_epoch_secs: record.expires_at_epoch_secs,
        };
        record.signed_token = sign_grant_token(&claims, signing_secret)?;
        record.token_sha256 = sha256_hex(record.signed_token.as_bytes());

        self.grants
            .put(&mut wtxn, &key, &record)
            .map_err(|e| SdkContractError::Storage(format!("put update grant failed: {e}")))?;

        let event = self.build_cloudevent(tenant_id, actor_id, "updated", &record, now_ms);
        let event_key = self.next_event_key(tenant_id, now_ms, &event.id);
        self.events
            .put(&mut wtxn, &event_key, &event)
            .map_err(|e| SdkContractError::Storage(format!("put event failed: {e}")))?;

        wtxn.commit()
            .map_err(|e| SdkContractError::Storage(format!("commit update_grant failed: {e}")))?;

        self.circuit_breaker.record_success(tenant_id, now_ms);
        Ok(record)
    }

    pub fn delete_grant(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
    ) -> Result<(), SdkContractError> {
        validate_key_component("tenant_id", tenant_id)?;
        validate_non_empty("actor_id", actor_id)?;
        validate_key_component("id", id)?;

        let now_ms = now_epoch_ms();
        self.guard_resilience(tenant_id, now_ms)?;

        let key = composite_key(tenant_id, id);
        let mut wtxn = self
            .env
            .write_txn()
            .map_err(|e| SdkContractError::Storage(format!("write_txn failed: {e}")))?;
        let record = self
            .grants
            .get(&wtxn, &key)
            .map_err(|e| SdkContractError::Storage(format!("get grant failed: {e}")))?
            .ok_or_else(|| SdkContractError::NotFound(id.to_string()))?;

        if record.tenant_id != tenant_id {
            return Err(SdkContractError::NotFound(id.to_string()));
        }

        self.grants
            .delete(&mut wtxn, &key)
            .map_err(|e| SdkContractError::Storage(format!("delete grant failed: {e}")))?;

        if let Some(ref idem_key) = record.idempotency_key {
            let idem_composite = composite_key(tenant_id, idem_key);
            self.idempotency.delete(&mut wtxn, &idem_composite).map_err(|e| {
                SdkContractError::Storage(format!("delete idempotency failed: {e}"))
            })?;
        }

        let event = self.build_cloudevent(tenant_id, actor_id, "deleted", &record, now_ms);
        let event_key = self.next_event_key(tenant_id, now_ms, &event.id);
        self.events
            .put(&mut wtxn, &event_key, &event)
            .map_err(|e| SdkContractError::Storage(format!("put delete event failed: {e}")))?;

        wtxn.commit()
            .map_err(|e| SdkContractError::Storage(format!("commit delete_grant failed: {e}")))?;

        self.circuit_breaker.record_success(tenant_id, now_ms);
        Ok(())
    }

    pub fn verify_grant(
        &self,
        tenant_id: &str,
        input: VerifyGrantInput,
        signing_secret: &[u8],
    ) -> Result<VerifyGrantResult, SdkContractError> {
        self.verify_grant_token(tenant_id, &input.grant_id, &input.token, signing_secret)
    }

    pub fn verify_grant_token(
        &self,
        tenant_id: &str,
        id: &str,
        token: &str,
        signing_secret: &[u8],
    ) -> Result<VerifyGrantResult, SdkContractError> {
        validate_key_component("tenant_id", tenant_id)?;
        validate_key_component("id", id)?;

        let now_ms = now_epoch_ms();
        self.guard_resilience(tenant_id, now_ms)?;

        let record = match self.get_grant(tenant_id, id) {
            Ok(rec) => rec,
            Err(err) => {
                self.circuit_breaker.record_failure(tenant_id, now_ms);
                return Err(err);
            }
        };

        if record.status == "revoked" {
            self.circuit_breaker.record_failure(tenant_id, now_ms);
            return Err(SdkContractError::Unauthorized(format!("grant '{id}' is revoked")));
        }

        let claims = match verify_signed_token_claims(token, signing_secret) {
            Ok(claims) => claims,
            Err(err) => {
                self.circuit_breaker.record_failure(tenant_id, now_ms);
                return Err(err);
            }
        };

        let now_secs = now_ms / 1000;
        let presented_sha256 = sha256_hex(token.as_bytes());
        let claims_match = claims.tenant_id == tenant_id
            && claims.grant_id == record.id
            && claims.version == record.version
            && claims.schema_version == record.schema_version
            && claims.sdk_language == record.sdk_language
            && claims.scopes == record.scopes
            && claims.contract == CONTRACT_NAME_F16
            && presented_sha256 == record.token_sha256;

        if !claims_match {
            self.circuit_breaker.record_failure(tenant_id, now_ms);
            return Err(SdkContractError::Unauthorized(
                "grant token claims do not match persisted grant record".to_string(),
            ));
        }

        if claims.expires_at_epoch_secs <= now_secs {
            self.circuit_breaker.record_failure(tenant_id, now_ms);
            return Err(SdkContractError::Unauthorized("grant token has expired".to_string()));
        }

        let degraded_mode = self.is_degraded(tenant_id)?;
        let fallback_notice = degraded_mode.then(|| build_fallback_notice(tenant_id));
        self.circuit_breaker.record_success(tenant_id, now_ms);

        Ok(VerifyGrantResult {
            valid: true,
            tenant_id: record.tenant_id,
            grant_id: record.id,
            schema_version: record.schema_version,
            sdk_language: record.sdk_language,
            scopes: record.scopes,
            version: record.version,
            contract: record.contract,
            degraded_mode,
            fallback_notice,
            verified_at_epoch_ms: now_ms,
        })
    }

    pub fn set_degraded(&self, tenant_id: &str, degraded: bool) -> Result<(), SdkContractError> {
        validate_key_component("tenant_id", tenant_id)?;
        let mut wtxn = self
            .env
            .write_txn()
            .map_err(|e| SdkContractError::Storage(format!("write_txn failed: {e}")))?;
        self.degraded
            .put(&mut wtxn, tenant_id, &degraded)
            .map_err(|e| SdkContractError::Storage(format!("put degraded failed: {e}")))?;
        wtxn.commit()
            .map_err(|e| SdkContractError::Storage(format!("commit degraded failed: {e}")))?;
        Ok(())
    }

    pub fn is_degraded(&self, tenant_id: &str) -> Result<bool, SdkContractError> {
        validate_key_component("tenant_id", tenant_id)?;
        let rtxn = self
            .env
            .read_txn()
            .map_err(|e| SdkContractError::Storage(format!("read_txn failed: {e}")))?;
        let flag = self
            .degraded
            .get(&rtxn, tenant_id)
            .map_err(|e| SdkContractError::Storage(format!("get degraded failed: {e}")))?
            .unwrap_or(false);
        Ok(flag)
    }

    pub fn fallback_contract_notice(
        &self,
        tenant_id: &str,
    ) -> Result<Option<String>, SdkContractError> {
        if self.is_degraded(tenant_id)? {
            Ok(Some(build_fallback_notice(tenant_id)))
        } else {
            Ok(None)
        }
    }

    pub fn list_events(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<CloudEventEnvelope>, SdkContractError> {
        validate_key_component("tenant_id", tenant_id)?;

        let rtxn = self
            .env
            .read_txn()
            .map_err(|e| SdkContractError::Storage(format!("read_txn failed: {e}")))?;
        let prefix = format!("{tenant_id}\0");
        let iter = self
            .events
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| SdkContractError::Storage(format!("prefix_iter events failed: {e}")))?;

        let mut out = Vec::new();
        for item in iter {
            let (_, event) = item
                .map_err(|e| SdkContractError::Storage(format!("iter events item failed: {e}")))?;
            if event.tenant_id == tenant_id {
                out.push(event);
            }
        }
        Ok(out)
    }

    fn guard_resilience(&self, tenant_id: &str, now_ms: u64) -> Result<(), SdkContractError> {
        self.circuit_breaker.check(tenant_id, now_ms)?;
        let degraded = self.is_degraded(tenant_id)?;
        let recent_failures = self.circuit_breaker.recent_failure_count(tenant_id, now_ms);
        self.rate_limiter.acquire(tenant_id, now_ms, degraded, recent_failures)?;
        Ok(())
    }

    fn build_cloudevent(
        &self,
        tenant_id: &str,
        actor_id: &str,
        action: &str,
        record: &ApiKeyGrantRecord,
        now_ms: u64,
    ) -> CloudEventEnvelope {
        let payload_bytes = serde_json::to_vec(record).unwrap_or_default();
        CloudEventEnvelope {
            specversion: "1.0".to_string(),
            id: Uuid::new_v4().to_string(),
            source: CLOUDEVENT_SOURCE_F16.to_string(),
            event_type: CLOUDEVENT_TYPE_F16.to_string(),
            subject: format!("{tenant_id}/{DOMAIN_ENTITY_F16}/{}", record.id),
            time_epoch_ms: now_ms,
            datacontenttype: "application/json".to_string(),
            tenant_id: tenant_id.to_string(),
            actor_id: actor_id.trim().to_string(),
            action: action.to_string(),
            entity: DOMAIN_ENTITY_F16.to_string(),
            contract: CONTRACT_NAME_F16.to_string(),
            record_id: record.id.clone(),
            record_version: record.version,
            payload_sha256: sha256_hex(&payload_bytes),
        }
    }

    fn next_event_key(&self, tenant_id: &str, now_ms: u64, event_id: &str) -> String {
        let seq = self.event_seq.fetch_add(1, Ordering::Relaxed);
        format!("{tenant_id}\0{now_ms:020}\0{seq:010}\0{event_id}")
    }
}

fn composite_key(tenant_id: &str, id: &str) -> String {
    format!("{tenant_id}\0{id}")
}

fn build_fallback_notice(tenant_id: &str) -> String {
    format!(
        "[SES-2] degraded mode active for tenant '{tenant_id}': serving frozen {CONTRACT_NAME_F16} v1.0 fallback contract with adaptive rate limiting"
    )
}

fn validate_key_component(field: &str, value: &str) -> Result<(), SdkContractError> {
    if value.trim().is_empty() {
        return Err(SdkContractError::Validation(format!("{field} must not be empty")));
    }
    if value.contains('\0') {
        return Err(SdkContractError::Validation(format!("{field} must not contain NUL bytes")));
    }
    Ok(())
}

fn validate_non_empty(field: &str, value: &str) -> Result<(), SdkContractError> {
    if value.trim().is_empty() {
        return Err(SdkContractError::Validation(format!("{field} must not be empty")));
    }
    Ok(())
}

fn validate_frozen_schema_version(schema_version: &str) -> Result<(), SdkContractError> {
    let Some(patch) = schema_version.strip_prefix("1.0.") else {
        return Err(SdkContractError::Validation(format!(
            "schema_version '{schema_version}' violates v1.0 freeze lock (must start with '1.0.')"
        )));
    };
    if patch.is_empty() || !patch.bytes().all(|b| b.is_ascii_digit()) {
        return Err(SdkContractError::Validation(format!(
            "schema_version '{schema_version}' must use a numeric patch suffix after '1.0.'"
        )));
    }
    Ok(())
}

fn validate_sdk_language(sdk_language: &str) -> Result<(), SdkContractError> {
    if !ALLOWED_SDK_LANGUAGES.contains(&sdk_language) {
        return Err(SdkContractError::Validation(format!(
            "sdk_language '{sdk_language}' is not supported; allowed: {:?}",
            ALLOWED_SDK_LANGUAGES
        )));
    }
    Ok(())
}

fn validate_scopes(scopes: &[String]) -> Result<Vec<String>, SdkContractError> {
    if scopes.is_empty() {
        return Err(SdkContractError::Validation("scopes must not be empty".to_string()));
    }
    let mut normalized = Vec::with_capacity(scopes.len());
    for scope in scopes {
        let trimmed = scope.trim();
        if trimmed.is_empty() {
            return Err(SdkContractError::Validation(
                "scopes must not contain empty entries".to_string(),
            ));
        }
        normalized.push(trimmed.to_string());
    }
    Ok(normalized)
}

fn validate_status(status: &str) -> Result<(), SdkContractError> {
    match status {
        "active" | "degraded_active" | "revoked" => Ok(()),
        _ => Err(SdkContractError::Validation(format!("invalid grant status '{status}'"))),
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn now_epoch_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn test_secret() -> &'static [u8] {
        b"test-only-ephemeral-signing-key-r24-f16"
    }

    fn future_expiry_secs() -> u64 {
        (now_epoch_ms() / 1000) + 3600
    }

    fn sample_create_input(sdk_language: &str) -> CreateGrantInput {
        CreateGrantInput {
            client_name: "acme-sdk-client".to_string(),
            schema_version: "1.0.0".to_string(),
            sdk_language: sdk_language.to_string(),
            scopes: vec!["contracts:read".to_string(), "sdk:invoke".to_string()],
            expires_at_epoch_secs: future_expiry_secs(),
        }
    }

    #[test]
    fn test_crud_lifecycle() {
        let dir = TempDir::new().expect("tempdir");
        let store = SdkContractStore::open(dir.path()).expect("open store");

        let created = store
            .create_grant(
                "tenant-alpha",
                "actor-1",
                sample_create_input("rust"),
                test_secret(),
                Some("idem-crud-1"),
            )
            .expect("create grant");
        assert_eq!(created.entity, DOMAIN_ENTITY_F16);
        assert_eq!(created.contract, CONTRACT_NAME_F16);
        assert_eq!(created.version, 1);
        assert_eq!(created.sdk_language, "rust");

        let fetched = store.get_grant("tenant-alpha", &created.id).expect("get grant");
        assert_eq!(fetched, created);

        let listed = store.list_grants("tenant-alpha").expect("list grants");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, created.id);

        let updated = store
            .update_grant(
                "tenant-alpha",
                "actor-2",
                &created.id,
                UpdateGrantInput {
                    expected_version: 1,
                    client_name: Some("acme-sdk-v2".to_string()),
                    schema_version: Some("1.0.4".to_string()),
                    sdk_language: Some("grpc-proto".to_string()),
                    scopes: Some(vec!["contracts:read".to_string(), "grpc:stream".to_string()]),
                    status: None,
                    expires_at_epoch_secs: None,
                },
                test_secret(),
            )
            .expect("update grant");
        assert_eq!(updated.version, 2);
        assert_eq!(updated.client_name, "acme-sdk-v2");
        assert_eq!(updated.schema_version, "1.0.4");
        assert_eq!(updated.sdk_language, "grpc-proto");
        assert_ne!(updated.signed_token, created.signed_token);

        let verified = store
            .verify_grant(
                "tenant-alpha",
                VerifyGrantInput {
                    grant_id: updated.id.clone(),
                    token: updated.signed_token.clone(),
                },
                test_secret(),
            )
            .expect("verify updated token");
        assert!(verified.valid);
        assert_eq!(verified.version, 2);
    }

    #[test]
    fn test_restart_persistence() {
        let dir = TempDir::new().expect("tempdir");
        let grant_id: String;
        let signed_token: String;

        {
            let store = SdkContractStore::open(dir.path()).expect("open store 1");
            store.set_degraded("tenant-persist", true).expect("set degraded");
            let created = store
                .create_grant(
                    "tenant-persist",
                    "actor-persist",
                    sample_create_input("typescript"),
                    test_secret(),
                    Some("idem-persist-1"),
                )
                .expect("create grant");
            grant_id = created.id;
            signed_token = created.signed_token;
        }

        let reopened = SdkContractStore::open(dir.path()).expect("reopen store");
        assert!(reopened.is_degraded("tenant-persist").expect("is degraded"));
        let loaded = reopened.get_grant("tenant-persist", &grant_id).expect("load persisted grant");
        assert_eq!(loaded.signed_token, signed_token);
        assert!(loaded.degraded_mode);

        let events = reopened.list_events("tenant-persist").expect("list persisted events");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_type, CLOUDEVENT_TYPE_F16);
        assert_eq!(events[0].action, "created");
    }

    #[test]
    fn test_hmac_verify_pass_and_fail() {
        let dir = TempDir::new().expect("tempdir");
        let store = SdkContractStore::open(dir.path()).expect("open store");

        let created = store
            .create_grant(
                "tenant-hmac",
                "actor-hmac",
                sample_create_input("python"),
                test_secret(),
                None,
            )
            .expect("create grant");

        let ok = store
            .verify_grant_token("tenant-hmac", &created.id, &created.signed_token, test_secret())
            .expect("valid token must verify");
        assert!(ok.valid);
        assert_eq!(ok.grant_id, created.id);
        assert_eq!(ok.contract, CONTRACT_NAME_F16);

        let wrong_secret_err = store
            .verify_grant_token(
                "tenant-hmac",
                &created.id,
                &created.signed_token,
                b"wrong-signing-secret",
            )
            .expect_err("wrong secret must fail");
        assert!(matches!(wrong_secret_err, SdkContractError::Unauthorized(_)));

        let empty_secret_err = store
            .verify_grant_token("tenant-hmac", &created.id, &created.signed_token, b"")
            .expect_err("empty secret must fail");
        assert!(matches!(empty_secret_err, SdkContractError::Unauthorized(_)));
    }

    #[test]
    fn test_tampered_token_rejection() {
        let dir = TempDir::new().expect("tempdir");
        let store = SdkContractStore::open(dir.path()).expect("open store");

        let created = store
            .create_grant(
                "tenant-tamper",
                "actor-1",
                sample_create_input("go"),
                test_secret(),
                None,
            )
            .expect("create grant");

        let mut tampered = created.signed_token.clone();
        let last_char = tampered.pop().expect("non-empty token");
        tampered.push(if last_char == 'a' { 'b' } else { 'a' });

        let err = store
            .verify_grant_token("tenant-tamper", &created.id, &tampered, test_secret())
            .expect_err("tampered signature must be rejected");
        assert!(matches!(err, SdkContractError::Unauthorized(_)));

        let forged_claims = GrantTokenClaims {
            tenant_id: "tenant-tamper".to_string(),
            grant_id: created.id.clone(),
            schema_version: "1.0.0".to_string(),
            sdk_language: "go".to_string(),
            scopes: vec!["admin:all".to_string()],
            version: created.version,
            contract: CONTRACT_NAME_F16.to_string(),
            expires_at_epoch_secs: future_expiry_secs(),
        };
        let forged_token =
            sign_grant_token(&forged_claims, test_secret()).expect("sign forged claims");
        let mismatch_err = store
            .verify_grant_token("tenant-tamper", &created.id, &forged_token, test_secret())
            .expect_err("scope-escalated token must not match persisted grant");
        assert!(matches!(mismatch_err, SdkContractError::Unauthorized(_)));
    }

    #[test]
    fn test_schema_freeze_rejection() {
        let dir = TempDir::new().expect("tempdir");
        let store = SdkContractStore::open(dir.path()).expect("open store");

        for bad_version in ["2.0.0", "1.1.0", "0.9.9", "1.0.", "1.0.alpha"] {
            let mut input = sample_create_input("rust");
            input.schema_version = bad_version.to_string();
            let err = store
                .create_grant("tenant-freeze", "actor-1", input, test_secret(), None)
                .expect_err("non-1.0.x schema version must be rejected");
            assert!(matches!(err, SdkContractError::Validation(_)));
        }

        let bad_lang = sample_create_input("ruby");
        let lang_err = store
            .create_grant("tenant-freeze", "actor-1", bad_lang, test_secret(), None)
            .expect_err("unsupported sdk language must be rejected");
        assert!(matches!(lang_err, SdkContractError::Validation(_)));

        let mut empty_scopes = sample_create_input("rust");
        empty_scopes.scopes.clear();
        let scope_err = store
            .create_grant("tenant-freeze", "actor-1", empty_scopes, test_secret(), None)
            .expect_err("empty scopes must be rejected");
        assert!(matches!(scope_err, SdkContractError::Validation(_)));
    }

    #[test]
    fn test_idempotency_replay() {
        let dir = TempDir::new().expect("tempdir");
        let store = SdkContractStore::open(dir.path()).expect("open store");

        let first = store
            .create_grant(
                "tenant-idem",
                "actor-1",
                sample_create_input("typescript"),
                test_secret(),
                Some("req-key-001"),
            )
            .expect("first create");

        let replay = store
            .create_grant(
                "tenant-idem",
                "actor-1",
                sample_create_input("typescript"),
                test_secret(),
                Some("req-key-001"),
            )
            .expect("idempotent replay");

        assert_eq!(first, replay);
        let grants = store.list_grants("tenant-idem").expect("list grants");
        assert_eq!(grants.len(), 1);
    }

    #[test]
    fn test_optimistic_lock_version_conflict() {
        let dir = TempDir::new().expect("tempdir");
        let store = SdkContractStore::open(dir.path()).expect("open store");

        let created = store
            .create_grant(
                "tenant-lock",
                "actor-1",
                sample_create_input("rust"),
                test_secret(),
                None,
            )
            .expect("create grant");

        let updated = store
            .update_grant(
                "tenant-lock",
                "actor-1",
                &created.id,
                UpdateGrantInput {
                    expected_version: 1,
                    client_name: Some("updated-once".to_string()),
                    schema_version: None,
                    sdk_language: None,
                    scopes: None,
                    status: None,
                    expires_at_epoch_secs: None,
                },
                test_secret(),
            )
            .expect("first update");
        assert_eq!(updated.version, 2);

        let conflict = store
            .update_grant(
                "tenant-lock",
                "actor-2",
                &created.id,
                UpdateGrantInput {
                    expected_version: 1,
                    client_name: Some("stale-update".to_string()),
                    schema_version: None,
                    sdk_language: None,
                    scopes: None,
                    status: None,
                    expires_at_epoch_secs: None,
                },
                test_secret(),
            )
            .expect_err("stale expected_version must conflict");
        assert!(matches!(conflict, SdkContractError::VersionConflict { expected: 1, actual: 2 }));
    }

    #[test]
    fn test_tenant_idor_isolation() {
        let dir = TempDir::new().expect("tempdir");
        let store = SdkContractStore::open(dir.path()).expect("open store");

        let grant_a = store
            .create_grant(
                "tenant-a",
                "actor-a",
                sample_create_input("rust"),
                test_secret(),
                Some("shared-idem-key"),
            )
            .expect("create tenant-a grant");

        assert!(matches!(
            store.get_grant("tenant-b", &grant_a.id),
            Err(SdkContractError::NotFound(_))
        ));
        assert!(store.list_grants("tenant-b").expect("list b").is_empty());
        assert!(store.list_events("tenant-b").expect("events b").is_empty());
        assert!(matches!(
            store.update_grant(
                "tenant-b",
                "actor-b",
                &grant_a.id,
                UpdateGrantInput {
                    expected_version: 1,
                    client_name: Some("hijack".to_string()),
                    schema_version: None,
                    sdk_language: None,
                    scopes: None,
                    status: None,
                    expires_at_epoch_secs: None,
                },
                test_secret(),
            ),
            Err(SdkContractError::NotFound(_))
        ));
        assert!(matches!(
            store.delete_grant("tenant-b", "actor-b", &grant_a.id),
            Err(SdkContractError::NotFound(_))
        ));
        assert!(matches!(
            store.verify_grant_token("tenant-b", &grant_a.id, &grant_a.signed_token, test_secret()),
            Err(SdkContractError::NotFound(_))
        ));
    }

    #[test]
    fn test_cascading_delete_and_immutable_event_ledger_survival() {
        let dir = TempDir::new().expect("tempdir");
        let grant_id: String;

        {
            let store = SdkContractStore::open(dir.path()).expect("open store");
            let created = store
                .create_grant(
                    "tenant-del",
                    "actor-1",
                    sample_create_input("grpc-proto"),
                    test_secret(),
                    Some("idem-del-1"),
                )
                .expect("create grant");
            grant_id = created.id.clone();

            store
                .update_grant(
                    "tenant-del",
                    "actor-2",
                    &grant_id,
                    UpdateGrantInput {
                        expected_version: 1,
                        client_name: Some("before-delete".to_string()),
                        schema_version: None,
                        sdk_language: None,
                        scopes: None,
                        status: None,
                        expires_at_epoch_secs: None,
                    },
                    test_secret(),
                )
                .expect("update before delete");

            store.delete_grant("tenant-del", "actor-3", &grant_id).expect("delete grant");

            assert!(matches!(
                store.get_grant("tenant-del", &grant_id),
                Err(SdkContractError::NotFound(_))
            ));
            assert!(store.list_grants("tenant-del").expect("list grants").is_empty());
        }

        let reopened = SdkContractStore::open(dir.path()).expect("reopen after delete");
        assert!(matches!(
            reopened.get_grant("tenant-del", &grant_id),
            Err(SdkContractError::NotFound(_))
        ));

        let events = reopened.list_events("tenant-del").expect("events must survive delete");
        assert_eq!(events.len(), 3);
        let actions: Vec<&str> = events.iter().map(|e| e.action.as_str()).collect();
        assert_eq!(actions, vec!["created", "updated", "deleted"]);
        assert!(events
            .iter()
            .all(|e| e.specversion == "1.0" && e.event_type == CLOUDEVENT_TYPE_F16));
    }

    #[test]
    fn test_per_tenant_degraded_mode_ses2() {
        let dir = TempDir::new().expect("tempdir");
        let store = SdkContractStore::open(dir.path()).expect("open store");

        assert!(!store.is_degraded("tenant-a").expect("default false"));
        assert!(store.fallback_contract_notice("tenant-a").expect("notice none").is_none());

        store.set_degraded("tenant-a", true).expect("enable degraded");
        assert!(store.is_degraded("tenant-a").expect("degraded true"));
        assert!(!store.is_degraded("tenant-b").expect("tenant-b unaffected"));

        let notice = store
            .fallback_contract_notice("tenant-a")
            .expect("get notice")
            .expect("notice must exist in degraded mode");
        assert!(notice.contains("[SES-2]"));
        assert!(notice.contains(CONTRACT_NAME_F16));
        assert!(store.fallback_contract_notice("tenant-b").expect("tenant-b notice").is_none());

        let created = store
            .create_grant("tenant-a", "actor-a", sample_create_input("python"), test_secret(), None)
            .expect("create while degraded");
        assert!(created.degraded_mode);
        assert_eq!(created.status, "degraded_active");
        assert!(created.fallback_notice.is_some());

        let verified = store
            .verify_grant_token("tenant-a", &created.id, &created.signed_token, test_secret())
            .expect("verify while degraded");
        assert!(verified.degraded_mode);
        assert!(verified.fallback_notice.is_some());
    }

    #[test]
    fn test_adaptive_token_bucket_rate_limiter() {
        let dir = TempDir::new().expect("tempdir");
        let config = ResilienceConfig {
            rate_limit_capacity: 2.0,
            rate_limit_refill_per_sec: 0.0,
            circuit_failure_threshold: 5,
            circuit_window_ms: 30_000,
        };
        let store = SdkContractStore::open_with_config(dir.path(), config).expect("open store");

        let first = store
            .create_grant("tenant-rl", "actor-1", sample_create_input("rust"), test_secret(), None)
            .expect("first token consumed");
        let _second = store
            .verify_grant_token("tenant-rl", &first.id, &first.signed_token, test_secret())
            .expect("second token consumed");

        let limited = store
            .verify_grant_token("tenant-rl", &first.id, &first.signed_token, test_secret())
            .expect_err("third call must be rate limited");
        assert!(matches!(limited, SdkContractError::RateLimited(_)));

        // Independent tenant bucket remains unaffected.
        let other = store
            .create_grant("tenant-other", "actor-2", sample_create_input("go"), test_secret(), None)
            .expect("other tenant must not be rate limited");
        assert_eq!(other.tenant_id, "tenant-other");
    }

    #[test]
    fn test_sliding_window_circuit_breaker() {
        let dir = TempDir::new().expect("tempdir");
        let config = ResilienceConfig {
            rate_limit_capacity: 100.0,
            rate_limit_refill_per_sec: 100.0,
            circuit_failure_threshold: 5,
            circuit_window_ms: 30_000,
        };
        let store = SdkContractStore::open_with_config(dir.path(), config).expect("open store");

        let grant = store
            .create_grant(
                "tenant-cb",
                "actor-1",
                sample_create_input("typescript"),
                test_secret(),
                None,
            )
            .expect("create grant");

        for _ in 0..5 {
            let err = store
                .verify_grant_token(
                    "tenant-cb",
                    &grant.id,
                    &grant.signed_token,
                    b"bad-secret-triggering-failure",
                )
                .expect_err("invalid secret must fail");
            assert!(matches!(err, SdkContractError::Unauthorized(_)));
        }

        // 6th call must short-circuit with CircuitOpen even with the valid secret.
        let open_err = store
            .verify_grant_token("tenant-cb", &grant.id, &grant.signed_token, test_secret())
            .expect_err("circuit must open after 5 failures in 30s");
        assert!(matches!(open_err, SdkContractError::CircuitOpen(_)));

        // Another tenant's circuit remains closed.
        let healthy = store
            .create_grant(
                "tenant-healthy",
                "actor-2",
                sample_create_input("rust"),
                test_secret(),
                None,
            )
            .expect("healthy tenant unaffected");
        assert_eq!(healthy.tenant_id, "tenant-healthy");
    }
}
