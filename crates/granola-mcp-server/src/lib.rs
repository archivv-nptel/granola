//! Feature R24-F07: Enterprise MCP Knowledge Server v2.
//!
//! Provides an ACID LMDB-backed (`heed`) store for tenant-isolated MCP knowledge server
//! registrations, optimistic concurrency control, tenant-scoped idempotency deduplication,
//! CloudEvents 1.0 envelopes, canonical SHA-256 audit checksums, per-target sliding-window
//! circuit breaking (5 failures / 30,000 ms), deterministic exponential jitter backoff, and
//! `[SES-2]` per-tenant degraded fallback handling.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use heed::types::{SerdeJson, Str};
use heed::{CommitOrAbort, Database, Env, EnvOpenOptions, WithoutTls};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

/// LMDB database name for primary `McpServerState` records.
pub const STATE_DB_NAME: &str = "granola_core_f07_state_f07";
/// LMDB database name for tenant-scoped idempotency index entries.
pub const IDEMPOTENCY_DB_NAME: &str = "granola_core_f07_idem_f07";
/// LMDB database name for per-target sliding-window circuit breaker states.
pub const CIRCUIT_BREAKER_DB_NAME: &str = "granola_core_f07_cb_f07";
/// LMDB database name for `[SES-2]` per-tenant degraded mode flags.
pub const DEGRADED_FLAG_DB_NAME: &str = "granola_core_f07_degraded_f07";

/// CloudEvents 1.0 specification version.
pub const CLOUDEVENT_SPEC_VERSION: &str = "1.0";
/// CloudEvents 1.0 event type for Enterprise MCP Knowledge Server v2.
pub const CLOUDEVENT_EVENT_TYPE: &str = "com.strataiq.r24.enterprise_mcp_knowledge_server_v2.v1";
/// CloudEvents 1.0 content type.
pub const CLOUDEVENT_DATA_CONTENT_TYPE: &str = "application/json";
/// CloudEvents 1.0 source URI.
pub const CLOUDEVENT_SOURCE: &str = "/granola/r24/f07/enterprise-mcp-knowledge-server-v2";

/// Number of failures within `CIRCUIT_BREAKER_WINDOW_MS` that trips the circuit breaker open.
pub const CIRCUIT_BREAKER_FAILURE_THRESHOLD: usize = 5;
/// Sliding window duration in milliseconds (30 seconds).
pub const CIRCUIT_BREAKER_WINDOW_MS: u64 = 30_000;
/// Maximum exponential jitter backoff cap in milliseconds (60 seconds).
pub const MAX_BACKOFF_MS: u64 = 60_000;

/// Errors returned by `McpServerStore`.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum McpServerError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("version conflict: expected {expected}, actual {actual}")]
    VersionConflict { expected: u64, actual: u64 },
    #[error("circuit open for target '{target}': retry after {retry_after_ms} ms")]
    CircuitOpen { target: String, retry_after_ms: u64 },
    #[error("storage error: {0}")]
    Storage(String),
}

impl From<heed::Error> for McpServerError {
    fn from(err: heed::Error) -> Self {
        Self::Storage(err.to_string())
    }
}

/// CloudEvents 1.0 envelope attached to MCP server state mutations and dispatches.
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
            specversion: CLOUDEVENT_SPEC_VERSION.to_string(),
            id: Uuid::new_v4().to_string(),
            source: CLOUDEVENT_SOURCE.to_string(),
            event_type: CLOUDEVENT_EVENT_TYPE.to_string(),
            subject,
            time_epoch_ms,
            datacontenttype: CLOUDEVENT_DATA_CONTENT_TYPE.to_string(),
        }
    }
}

/// Persisted MCP knowledge server state (`granola_core_f07_state_f07`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct McpServerState {
    pub id: String,
    pub tenant_id: String,
    pub idempotency_key: String,
    pub version: u64,
    pub status: String,
    pub server_name: String,
    pub target_endpoint: String,
    pub tool_names: Vec<String>,
    pub max_retries: u32,
    pub base_backoff_ms: u64,
    pub delivery_attempts: u32,
    pub degraded_mode: bool,
    pub payload_json: serde_json::Value,
    pub cloudevent: CloudEventEnvelope,
    pub audit_checksum: String,
    pub created_at_epoch_ms: u64,
    pub updated_at_epoch_ms: u64,
}

/// Request payload to create an MCP knowledge server registration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CreateMcpServerRequest {
    pub server_name: String,
    pub target_endpoint: String,
    pub tool_names: Vec<String>,
    pub max_retries: u32,
    pub base_backoff_ms: u64,
    pub payload_json: serde_json::Value,
    pub simulate_degraded: bool,
}

/// Request payload to update an existing MCP knowledge server with optimistic locking.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UpdateMcpServerRequest {
    pub expected_version: u64,
    pub status: Option<String>,
    pub tool_names: Option<Vec<String>>,
    pub payload_json: Option<serde_json::Value>,
}

/// Request payload to dispatch a tool trigger through an MCP server registration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DispatchTriggerRequest {
    pub target_id: String,
    pub tool_name: String,
    pub arguments: serde_json::Value,
    pub attempt: u32,
    pub simulate_failure: bool,
    pub now_epoch_ms: u64,
}

/// Outcome of a tool dispatch trigger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DispatchTriggerResponse {
    pub status: String,
    pub circuit_state: String,
    pub backoff_delay_ms: u64,
    pub degraded_fallback: bool,
    pub cloudevent: CloudEventEnvelope,
    pub audit_checksum: String,
}

/// Sliding-window circuit breaker state persisted per `(tenant_id, target_id)`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CircuitBreakerState {
    pub failure_timestamps_ms: Vec<u64>,
    pub opened_at_ms: Option<u64>,
}

/// ACID LMDB-backed store for Feature R24-F07 (Enterprise MCP Knowledge Server v2).
#[derive(Clone)]
pub struct McpServerStore {
    env: Env<WithoutTls>,
    states: Database<'static, Str, SerdeJson<McpServerState>>,
    idempotency: Database<'static, Str, Str>,
    circuit_breakers: Database<'static, Str, SerdeJson<CircuitBreakerState>>,
    degraded_flags: Database<'static, Str, SerdeJson<bool>>,
}

impl McpServerStore {
    /// Opens or creates the LMDB environment at `path` and initializes all R24-F07 databases.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, McpServerError> {
        let dir = path.as_ref();
        std::fs::create_dir_all(dir).map_err(|e| McpServerError::Storage(e.to_string()))?;

        let options = EnvOpenOptions::new();
        let mut options = options.read_txn_without_tls();
        options.map_size(64 * 1024 * 1024);
        options.max_dbs(8);

        // SAFETY: `heed::EnvOpenOptions::open` requires caller guarantees that the LMDB
        // environment directory is not concurrently opened with incompatible flags in the same
        // process and resides on a supported filesystem. `McpServerStore` owns this directory
        // exclusively with fixed `WithoutTls` flags and a 64 MiB map size.
        let env = unsafe { options.open(dir).map_err(|e| McpServerError::Storage(e.to_string()))? };

        let wtxn = env.write_txn()?;
        let outcome =
            env.create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, McpServerError> {
                let states = dbo.create_database(wtxn, Some(STATE_DB_NAME))?;
                let idempotency = dbo.create_database(wtxn, Some(IDEMPOTENCY_DB_NAME))?;
                let circuit_breakers = dbo.create_database(wtxn, Some(CIRCUIT_BREAKER_DB_NAME))?;
                let degraded_flags = dbo.create_database(wtxn, Some(DEGRADED_FLAG_DB_NAME))?;
                Ok(CommitOrAbort::<_, ()>::Commit((
                    states,
                    idempotency,
                    circuit_breakers,
                    degraded_flags,
                )))
            })?;

        let (states, idempotency, circuit_breakers, degraded_flags) = match outcome {
            CommitOrAbort::Commit(dbs) => dbs,
            CommitOrAbort::Abort(()) => {
                return Err(McpServerError::Storage(
                    "database initialization transaction aborted".to_string(),
                ));
            }
        };

        Ok(Self { env, states, idempotency, circuit_breakers, degraded_flags })
    }

    /// Creates a new MCP server state with tenant-scoped `Idempotency-Key` deduplication.
    pub fn create(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
        req: CreateMcpServerRequest,
    ) -> Result<McpServerState, McpServerError> {
        validate_tenant_id(tenant_id)?;
        validate_non_empty("idempotency_key", idempotency_key)?;
        validate_create_request(&req)?;

        let idem_key = composite_idem_key(tenant_id, idempotency_key);
        let mut wtxn = self.env.write_txn()?;

        if let Some(existing_id) = self.idempotency.get(&wtxn, &idem_key)? {
            let existing_state_key = composite_state_key(tenant_id, existing_id);
            if let Some(existing) = self.states.get(&wtxn, &existing_state_key)? {
                return Ok(existing);
            }
        }

        let id = Uuid::new_v4().to_string();
        let now_ms = current_epoch_ms();
        let tenant_degraded = self.degraded_flags.get(&wtxn, tenant_id)?.unwrap_or(false);
        let degraded_mode = req.simulate_degraded || tenant_degraded;
        let status = if degraded_mode { "degraded".to_string() } else { "active".to_string() };

        let cloudevent =
            CloudEventEnvelope::new(format!("tenant/{tenant_id}/mcp-server/{id}/created"), now_ms);

        let mut state = McpServerState {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            idempotency_key: idempotency_key.to_string(),
            version: 1,
            status,
            server_name: req.server_name.trim().to_string(),
            target_endpoint: req.target_endpoint.trim().to_string(),
            tool_names: req.tool_names.into_iter().map(|t| t.trim().to_string()).collect(),
            max_retries: req.max_retries,
            base_backoff_ms: req.base_backoff_ms,
            delivery_attempts: 0,
            degraded_mode,
            payload_json: req.payload_json,
            cloudevent,
            audit_checksum: String::new(),
            created_at_epoch_ms: now_ms,
            updated_at_epoch_ms: now_ms,
        };
        state.audit_checksum = compute_state_checksum(&state);

        let state_key = composite_state_key(tenant_id, &id);
        self.states.put(&mut wtxn, &state_key, &state)?;
        self.idempotency.put(&mut wtxn, &idem_key, &id)?;
        wtxn.commit()?;

        Ok(state)
    }

    /// Retrieves a single MCP server state scoped strictly to `tenant_id`.
    pub fn get(&self, tenant_id: &str, id: &str) -> Result<McpServerState, McpServerError> {
        validate_tenant_id(tenant_id)?;
        validate_non_empty("id", id)?;

        let key = composite_state_key(tenant_id, id);
        let rtxn = self.env.read_txn()?;
        self.states
            .get(&rtxn, &key)?
            .ok_or_else(|| McpServerError::NotFound(format!("mcp server '{id}' not found")))
    }

    /// Lists all MCP server states belonging to `tenant_id`.
    pub fn list(&self, tenant_id: &str) -> Result<Vec<McpServerState>, McpServerError> {
        validate_tenant_id(tenant_id)?;

        let prefix = format!("{tenant_id}::");
        let rtxn = self.env.read_txn()?;
        let mut results = Vec::new();

        for item in self.states.prefix_iter(&rtxn, &prefix)? {
            let (_key, state) = item?;
            if state.tenant_id == tenant_id {
                results.push(state);
            }
        }

        results.sort_by(|a, b| {
            a.created_at_epoch_ms.cmp(&b.created_at_epoch_ms).then_with(|| a.id.cmp(&b.id))
        });
        Ok(results)
    }

    /// Updates an MCP server state enforcing optimistic locking via `expected_version`.
    pub fn update(
        &self,
        tenant_id: &str,
        id: &str,
        req: UpdateMcpServerRequest,
    ) -> Result<McpServerState, McpServerError> {
        validate_tenant_id(tenant_id)?;
        validate_non_empty("id", id)?;
        validate_update_request(&req)?;

        let key = composite_state_key(tenant_id, id);
        let mut wtxn = self.env.write_txn()?;
        let mut state = self
            .states
            .get(&wtxn, &key)?
            .ok_or_else(|| McpServerError::NotFound(format!("mcp server '{id}' not found")))?;

        if state.version != req.expected_version {
            return Err(McpServerError::VersionConflict {
                expected: req.expected_version,
                actual: state.version,
            });
        }

        if let Some(status) = req.status {
            state.status = status.trim().to_string();
        }
        if let Some(tool_names) = req.tool_names {
            state.tool_names = tool_names.into_iter().map(|t| t.trim().to_string()).collect();
        }
        if let Some(payload_json) = req.payload_json {
            state.payload_json = payload_json;
        }

        let now_ms = current_epoch_ms();
        state.version = state.version.saturating_add(1);
        state.updated_at_epoch_ms = now_ms;
        state.cloudevent =
            CloudEventEnvelope::new(format!("tenant/{tenant_id}/mcp-server/{id}/updated"), now_ms);
        state.audit_checksum = compute_state_checksum(&state);

        self.states.put(&mut wtxn, &key, &state)?;
        wtxn.commit()?;

        Ok(state)
    }

    /// Deletes an MCP server state and cascades removal of its idempotency index entry so
    /// deleted resources cannot be resurrected by replaying the old `Idempotency-Key`.
    pub fn delete(&self, tenant_id: &str, id: &str) -> Result<(), McpServerError> {
        validate_tenant_id(tenant_id)?;
        validate_non_empty("id", id)?;

        let key = composite_state_key(tenant_id, id);
        let mut wtxn = self.env.write_txn()?;
        let existing = self
            .states
            .get(&wtxn, &key)?
            .ok_or_else(|| McpServerError::NotFound(format!("mcp server '{id}' not found")))?;

        let idem_key = composite_idem_key(tenant_id, &existing.idempotency_key);
        self.states.delete(&mut wtxn, &key)?;
        self.idempotency.delete(&mut wtxn, &idem_key)?;
        wtxn.commit()?;

        Ok(())
    }

    /// Sets or clears the `[SES-2]` per-tenant degraded mode flag.
    pub fn set_tenant_degraded(
        &self,
        tenant_id: &str,
        degraded: bool,
    ) -> Result<(), McpServerError> {
        validate_tenant_id(tenant_id)?;

        let mut wtxn = self.env.write_txn()?;
        self.degraded_flags.put(&mut wtxn, tenant_id, &degraded)?;
        wtxn.commit()?;

        Ok(())
    }

    /// Dispatches a tool trigger with `[SES-2]` per-tenant degraded fallback, per-target
    /// 5-failure/30,000 ms sliding-window circuit breaking, and deterministic exponential jitter
    /// backoff.
    pub fn dispatch_trigger(
        &self,
        tenant_id: &str,
        id: &str,
        req: DispatchTriggerRequest,
    ) -> Result<DispatchTriggerResponse, McpServerError> {
        validate_tenant_id(tenant_id)?;
        validate_non_empty("id", id)?;
        validate_non_empty("target_id", &req.target_id)?;
        validate_non_empty("tool_name", &req.tool_name)?;

        let state_key = composite_state_key(tenant_id, id);
        let cb_key = composite_cb_key(tenant_id, req.target_id.trim());

        let mut wtxn = self.env.write_txn()?;
        let mut state = self
            .states
            .get(&wtxn, &state_key)?
            .ok_or_else(|| McpServerError::NotFound(format!("mcp server '{id}' not found")))?;

        let tool_name = req.tool_name.trim();
        if !state.tool_names.iter().any(|t| t == tool_name) {
            return Err(McpServerError::Validation(format!(
                "tool '{tool_name}' is not registered on mcp server '{id}'"
            )));
        }

        let tenant_degraded = self.degraded_flags.get(&wtxn, tenant_id)?.unwrap_or(false);
        let is_degraded = tenant_degraded || state.degraded_mode;

        if is_degraded {
            state.delivery_attempts = state.delivery_attempts.saturating_add(1);
            state.updated_at_epoch_ms = req.now_epoch_ms;
            let cloudevent = CloudEventEnvelope::new(
                format!(
                    "tenant/{tenant_id}/mcp-server/{id}/dispatch/{}/degraded",
                    req.target_id.trim()
                ),
                req.now_epoch_ms,
            );
            state.cloudevent = cloudevent.clone();
            state.audit_checksum = compute_state_checksum(&state);
            self.states.put(&mut wtxn, &state_key, &state)?;
            wtxn.commit()?;

            let audit_checksum = compute_dispatch_checksum(
                tenant_id,
                id,
                req.target_id.trim(),
                tool_name,
                &req.arguments,
                "degraded_fallback",
                "degraded",
                0,
                true,
                req.now_epoch_ms,
            );

            return Ok(DispatchTriggerResponse {
                status: "degraded_fallback".to_string(),
                circuit_state: "degraded".to_string(),
                backoff_delay_ms: 0,
                degraded_fallback: true,
                cloudevent,
                audit_checksum,
            });
        }

        let mut cb = self.circuit_breakers.get(&wtxn, &cb_key)?.unwrap_or_default();
        cb.failure_timestamps_ms
            .retain(|&ts| req.now_epoch_ms.saturating_sub(ts) < CIRCUIT_BREAKER_WINDOW_MS);

        let mut was_half_open = false;
        if let Some(opened_at) = cb.opened_at_ms {
            let elapsed = req.now_epoch_ms.saturating_sub(opened_at);
            if elapsed < CIRCUIT_BREAKER_WINDOW_MS {
                let retry_after_ms = CIRCUIT_BREAKER_WINDOW_MS.saturating_sub(elapsed);
                return Err(McpServerError::CircuitOpen {
                    target: req.target_id.trim().to_string(),
                    retry_after_ms,
                });
            }
            was_half_open = true;
        }

        state.delivery_attempts = state.delivery_attempts.saturating_add(1);
        state.updated_at_epoch_ms = req.now_epoch_ms;

        let (dispatch_status, circuit_state, backoff_delay_ms) = if req.simulate_failure {
            cb.failure_timestamps_ms.push(req.now_epoch_ms);
            let backoff = compute_exponential_jitter_backoff(
                state.base_backoff_ms,
                req.attempt,
                state.max_retries,
                tenant_id,
                id,
                req.target_id.trim(),
            );
            if was_half_open || cb.failure_timestamps_ms.len() >= CIRCUIT_BREAKER_FAILURE_THRESHOLD
            {
                cb.opened_at_ms = Some(req.now_epoch_ms);
                ("retry_scheduled", "open", backoff)
            } else {
                ("retry_scheduled", "closed", backoff)
            }
        } else {
            if was_half_open {
                cb.opened_at_ms = None;
                cb.failure_timestamps_ms.clear();
            }
            ("dispatched", "closed", 0)
        };

        let cloudevent = CloudEventEnvelope::new(
            format!(
                "tenant/{tenant_id}/mcp-server/{id}/dispatch/{}/{dispatch_status}",
                req.target_id.trim()
            ),
            req.now_epoch_ms,
        );
        state.cloudevent = cloudevent.clone();
        state.audit_checksum = compute_state_checksum(&state);

        self.circuit_breakers.put(&mut wtxn, &cb_key, &cb)?;
        self.states.put(&mut wtxn, &state_key, &state)?;
        wtxn.commit()?;

        let audit_checksum = compute_dispatch_checksum(
            tenant_id,
            id,
            req.target_id.trim(),
            tool_name,
            &req.arguments,
            dispatch_status,
            circuit_state,
            backoff_delay_ms,
            false,
            req.now_epoch_ms,
        );

        Ok(DispatchTriggerResponse {
            status: dispatch_status.to_string(),
            circuit_state: circuit_state.to_string(),
            backoff_delay_ms,
            degraded_fallback: false,
            cloudevent,
            audit_checksum,
        })
    }
}

/// Computes a deterministic canonical JSON string with lexicographically sorted object keys.
pub fn canonical_json_string(value: &serde_json::Value) -> String {
    let mut out = String::new();
    write_canonical_json(value, &mut out);
    out
}

/// Computes a canonical SHA-256 hex checksum for any JSON value.
pub fn compute_audit_checksum(value: &serde_json::Value) -> String {
    let canonical = canonical_json_string(value);
    let digest = Sha256::digest(canonical.as_bytes());
    hex::encode(digest)
}

/// Computes a deterministic exponential backoff with SHA-256-derived jitter (no FNV-1a/MD5).
pub fn compute_exponential_jitter_backoff(
    base_backoff_ms: u64,
    attempt: u32,
    max_retries: u32,
    tenant_id: &str,
    server_id: &str,
    target_id: &str,
) -> u64 {
    let capped_attempt = attempt.min(max_retries).min(16);
    let multiplier = 1u64.checked_shl(capped_attempt).unwrap_or(u64::MAX);
    let exp_delay = base_backoff_ms.saturating_mul(multiplier).min(MAX_BACKOFF_MS);

    let mut hasher = Sha256::new();
    hasher.update(b"granola:r24:f07:jitter:v1:");
    hasher.update(tenant_id.as_bytes());
    hasher.update(b"::");
    hasher.update(server_id.as_bytes());
    hasher.update(b"::");
    hasher.update(target_id.as_bytes());
    hasher.update(b"::");
    hasher.update(attempt.to_be_bytes());
    let digest = hasher.finalize();

    let mut seed_bytes = [0u8; 8];
    seed_bytes.copy_from_slice(&digest[..8]);
    let seed = u64::from_be_bytes(seed_bytes);

    let jitter_span = (exp_delay / 4).max(1);
    let jitter = seed % jitter_span;
    exp_delay.saturating_add(jitter).min(MAX_BACKOFF_MS)
}

fn write_canonical_json(value: &serde_json::Value, out: &mut String) {
    match value {
        serde_json::Value::Null => out.push_str("null"),
        serde_json::Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        serde_json::Value::Number(n) => out.push_str(&n.to_string()),
        serde_json::Value::String(s) => {
            if let Ok(escaped) = serde_json::to_string(s) {
                out.push_str(&escaped);
            } else {
                out.push_str("\"\"");
            }
        }
        serde_json::Value::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_canonical_json(item, out);
            }
            out.push(']');
        }
        serde_json::Value::Object(map) => {
            let sorted: BTreeMap<&String, &serde_json::Value> = map.iter().collect();
            out.push('{');
            for (idx, (k, v)) in sorted.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                if let Ok(escaped_key) = serde_json::to_string(k) {
                    out.push_str(&escaped_key);
                } else {
                    out.push_str("\"\"");
                }
                out.push(':');
                write_canonical_json(v, out);
            }
            out.push('}');
        }
    }
}

fn compute_state_checksum(state: &McpServerState) -> String {
    let material = serde_json::json!({
        "id": state.id,
        "tenant_id": state.tenant_id,
        "idempotency_key": state.idempotency_key,
        "version": state.version,
        "status": state.status,
        "server_name": state.server_name,
        "target_endpoint": state.target_endpoint,
        "tool_names": state.tool_names,
        "max_retries": state.max_retries,
        "base_backoff_ms": state.base_backoff_ms,
        "delivery_attempts": state.delivery_attempts,
        "degraded_mode": state.degraded_mode,
        "payload_json": state.payload_json,
        "cloudevent": state.cloudevent,
        "created_at_epoch_ms": state.created_at_epoch_ms,
        "updated_at_epoch_ms": state.updated_at_epoch_ms,
    });
    compute_audit_checksum(&material)
}

#[allow(clippy::too_many_arguments)]
fn compute_dispatch_checksum(
    tenant_id: &str,
    server_id: &str,
    target_id: &str,
    tool_name: &str,
    arguments: &serde_json::Value,
    status: &str,
    circuit_state: &str,
    backoff_delay_ms: u64,
    degraded_fallback: bool,
    now_epoch_ms: u64,
) -> String {
    let material = serde_json::json!({
        "tenant_id": tenant_id,
        "server_id": server_id,
        "target_id": target_id,
        "tool_name": tool_name,
        "arguments": arguments,
        "status": status,
        "circuit_state": circuit_state,
        "backoff_delay_ms": backoff_delay_ms,
        "degraded_fallback": degraded_fallback,
        "now_epoch_ms": now_epoch_ms,
    });
    compute_audit_checksum(&material)
}

fn composite_state_key(tenant_id: &str, id: &str) -> String {
    format!("{tenant_id}::{id}")
}

fn composite_idem_key(tenant_id: &str, idempotency_key: &str) -> String {
    format!("{tenant_id}::idem::{idempotency_key}")
}

fn composite_cb_key(tenant_id: &str, target_id: &str) -> String {
    format!("{tenant_id}::cb::{target_id}")
}

fn validate_tenant_id(tenant_id: &str) -> Result<(), McpServerError> {
    let trimmed = tenant_id.trim();
    if trimmed.is_empty() {
        return Err(McpServerError::Validation("tenant_id must be non-empty".to_string()));
    }
    if trimmed.contains("::") {
        return Err(McpServerError::Validation(
            "tenant_id must not contain '::' delimiter".to_string(),
        ));
    }
    Ok(())
}

fn validate_non_empty(field: &str, value: &str) -> Result<(), McpServerError> {
    if value.trim().is_empty() {
        return Err(McpServerError::Validation(format!("{field} must be non-empty")));
    }
    Ok(())
}

fn validate_create_request(req: &CreateMcpServerRequest) -> Result<(), McpServerError> {
    validate_non_empty("server_name", &req.server_name)?;
    let endpoint = req.target_endpoint.trim();
    if endpoint.is_empty()
        || !(endpoint.starts_with("https://")
            || endpoint.starts_with("http://")
            || endpoint.starts_with("wss://")
            || endpoint.starts_with("mcp://"))
    {
        return Err(McpServerError::Validation(
            "target_endpoint must start with https://, http://, wss://, or mcp://".to_string(),
        ));
    }
    if req.tool_names.is_empty() || req.tool_names.iter().any(|t| t.trim().is_empty()) {
        return Err(McpServerError::Validation(
            "tool_names must contain at least one non-empty tool name".to_string(),
        ));
    }
    if req.base_backoff_ms == 0 {
        return Err(McpServerError::Validation(
            "base_backoff_ms must be greater than 0".to_string(),
        ));
    }
    Ok(())
}

fn validate_update_request(req: &UpdateMcpServerRequest) -> Result<(), McpServerError> {
    if req.expected_version == 0 {
        return Err(McpServerError::Validation(
            "expected_version must be greater than or equal to 1".to_string(),
        ));
    }
    if let Some(ref status) = req.status {
        validate_non_empty("status", status)?;
    }
    if let Some(ref tools) = req.tool_names {
        if tools.is_empty() || tools.iter().any(|t| t.trim().is_empty()) {
            return Err(McpServerError::Validation(
                "tool_names must contain at least one non-empty tool name".to_string(),
            ));
        }
    }
    Ok(())
}

fn current_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tempfile::TempDir;

    fn sample_create_req() -> CreateMcpServerRequest {
        CreateMcpServerRequest {
            server_name: "Enterprise Knowledge MCP".to_string(),
            target_endpoint: "https://mcp.strataiq.internal/v2".to_string(),
            tool_names: vec!["search_docs".to_string(), "fetch_graph".to_string()],
            max_retries: 5,
            base_backoff_ms: 250,
            payload_json: json!({ "b": 2, "a": 1 }),
            simulate_degraded: false,
        }
    }

    #[test]
    fn test_lmdb_persistence_across_reopen() {
        let dir = TempDir::new().expect("tempdir");
        let created_id = {
            let store = McpServerStore::open(dir.path()).expect("open store");
            let created = store
                .create("tenant-alpha", "idem-persist-1", sample_create_req())
                .expect("create");
            assert_eq!(created.version, 1);
            assert_eq!(created.cloudevent.specversion, CLOUDEVENT_SPEC_VERSION);
            assert_eq!(created.cloudevent.event_type, CLOUDEVENT_EVENT_TYPE);
            assert_eq!(created.cloudevent.datacontenttype, CLOUDEVENT_DATA_CONTENT_TYPE);
            assert_eq!(created.audit_checksum.len(), 64);
            created.id
        };

        let reopened = McpServerStore::open(dir.path()).expect("reopen store");
        let fetched = reopened.get("tenant-alpha", &created_id).expect("get persisted");
        assert_eq!(fetched.id, created_id);
        assert_eq!(fetched.server_name, "Enterprise Knowledge MCP");
        assert_eq!(fetched.version, 1);
    }

    #[test]
    fn test_crud_lifecycle() {
        let dir = TempDir::new().expect("tempdir");
        let store = McpServerStore::open(dir.path()).expect("open");

        let created = store.create("tenant-a", "idem-crud-1", sample_create_req()).expect("create");
        assert_eq!(created.status, "active");

        let listed = store.list("tenant-a").expect("list");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, created.id);

        let updated = store
            .update(
                "tenant-a",
                &created.id,
                UpdateMcpServerRequest {
                    expected_version: 1,
                    status: Some("draining".to_string()),
                    tool_names: Some(vec!["search_docs".to_string()]),
                    payload_json: Some(json!({ "region": "us-east-1" })),
                },
            )
            .expect("update");
        assert_eq!(updated.version, 2);
        assert_eq!(updated.status, "draining");
        assert_eq!(updated.tool_names, vec!["search_docs".to_string()]);
        assert_ne!(updated.audit_checksum, created.audit_checksum);

        store.delete("tenant-a", &created.id).expect("delete");
        let err = store.get("tenant-a", &created.id).expect_err("must be deleted");
        assert!(matches!(err, McpServerError::NotFound(_)));
        assert!(store.list("tenant-a").expect("list empty").is_empty());
    }

    #[test]
    fn test_optimistic_locking_version_conflict() {
        let dir = TempDir::new().expect("tempdir");
        let store = McpServerStore::open(dir.path()).expect("open");

        let created = store.create("tenant-lock", "idem-lock-1", sample_create_req()).expect("c");
        let _updated = store
            .update(
                "tenant-lock",
                &created.id,
                UpdateMcpServerRequest {
                    expected_version: 1,
                    status: Some("maintenance".to_string()),
                    tool_names: None,
                    payload_json: None,
                },
            )
            .expect("first update");

        let conflict = store
            .update(
                "tenant-lock",
                &created.id,
                UpdateMcpServerRequest {
                    expected_version: 1,
                    status: Some("active".to_string()),
                    tool_names: None,
                    payload_json: None,
                },
            )
            .expect_err("stale version must conflict");

        assert_eq!(conflict, McpServerError::VersionConflict { expected: 1, actual: 2 });
    }

    #[test]
    fn test_tenant_scoped_idempotency_deduplication() {
        let dir = TempDir::new().expect("tempdir");
        let store = McpServerStore::open(dir.path()).expect("open");

        let first = store.create("tenant-1", "shared-idem-key", sample_create_req()).expect("c1");
        let replay = store.create("tenant-1", "shared-idem-key", sample_create_req()).expect("c2");
        assert_eq!(first.id, replay.id);
        assert_eq!(first.audit_checksum, replay.audit_checksum);
        assert_eq!(store.list("tenant-1").expect("list").len(), 1);

        let other_tenant =
            store.create("tenant-2", "shared-idem-key", sample_create_req()).expect("c3");
        assert_ne!(first.id, other_tenant.id);
        assert_eq!(store.list("tenant-2").expect("list").len(), 1);
    }

    #[test]
    fn test_cross_tenant_idor_isolation() {
        let dir = TempDir::new().expect("tempdir");
        let store = McpServerStore::open(dir.path()).expect("open");

        let t1_server = store.create("tenant-one", "idem-idor", sample_create_req()).expect("c");

        assert!(matches!(store.get("tenant-two", &t1_server.id), Err(McpServerError::NotFound(_))));
        assert!(matches!(
            store.update(
                "tenant-two",
                &t1_server.id,
                UpdateMcpServerRequest {
                    expected_version: 1,
                    status: Some("hijacked".to_string()),
                    tool_names: None,
                    payload_json: None,
                }
            ),
            Err(McpServerError::NotFound(_))
        ));
        assert!(matches!(
            store.delete("tenant-two", &t1_server.id),
            Err(McpServerError::NotFound(_))
        ));
        assert!(store.list("tenant-two").expect("list t2").is_empty());

        let still_intact = store.get("tenant-one", &t1_server.id).expect("still intact");
        assert_eq!(still_intact.status, "active");
    }

    #[test]
    fn test_cascading_delete_prevents_resurrection() {
        let dir = TempDir::new().expect("tempdir");
        let store = McpServerStore::open(dir.path()).expect("open");

        let first = store.create("tenant-del", "idem-reuse", sample_create_req()).expect("c1");
        store.delete("tenant-del", &first.id).expect("delete");

        assert!(matches!(store.get("tenant-del", &first.id), Err(McpServerError::NotFound(_))));

        let recreated = store.create("tenant-del", "idem-reuse", sample_create_req()).expect("c2");
        assert_ne!(recreated.id, first.id);
        assert_eq!(recreated.version, 1);
    }

    #[test]
    fn test_circuit_breaker_opens_on_five_failures_and_recovers_half_open() {
        let dir = TempDir::new().expect("tempdir");
        let store = McpServerStore::open(dir.path()).expect("open");
        let server = store.create("tenant-cb", "idem-cb-1", sample_create_req()).expect("create");

        let base_time = 1_700_000_000_000u64;
        for attempt in 1..=5u32 {
            let res = store
                .dispatch_trigger(
                    "tenant-cb",
                    &server.id,
                    DispatchTriggerRequest {
                        target_id: "vector-cluster-a".to_string(),
                        tool_name: "search_docs".to_string(),
                        arguments: json!({ "q": "architecture" }),
                        attempt,
                        simulate_failure: true,
                        now_epoch_ms: base_time + u64::from(attempt) * 1_000,
                    },
                )
                .expect("failure recorded");

            assert_eq!(res.status, "retry_scheduled");
            assert!(res.backoff_delay_ms > 0);
            if attempt < 5 {
                assert_eq!(res.circuit_state, "closed");
            } else {
                assert_eq!(res.circuit_state, "open");
            }
        }

        let open_err = store
            .dispatch_trigger(
                "tenant-cb",
                &server.id,
                DispatchTriggerRequest {
                    target_id: "vector-cluster-a".to_string(),
                    tool_name: "search_docs".to_string(),
                    arguments: json!({ "q": "blocked" }),
                    attempt: 6,
                    simulate_failure: false,
                    now_epoch_ms: base_time + 10_000,
                },
            )
            .expect_err("circuit must reject while open");
        assert!(matches!(
            open_err,
            McpServerError::CircuitOpen { ref target, retry_after_ms }
            if target == "vector-cluster-a" && retry_after_ms == 25_000
        ));

        let recovered = store
            .dispatch_trigger(
                "tenant-cb",
                &server.id,
                DispatchTriggerRequest {
                    target_id: "vector-cluster-a".to_string(),
                    tool_name: "search_docs".to_string(),
                    arguments: json!({ "q": "probe" }),
                    attempt: 1,
                    simulate_failure: false,
                    now_epoch_ms: base_time + 5_000 + CIRCUIT_BREAKER_WINDOW_MS,
                },
            )
            .expect("half-open probe should recover");
        assert_eq!(recovered.status, "dispatched");
        assert_eq!(recovered.circuit_state, "closed");
        assert_eq!(recovered.backoff_delay_ms, 0);
    }

    #[test]
    fn test_circuit_breaker_sliding_window_expires_old_failures() {
        let dir = TempDir::new().expect("tempdir");
        let store = McpServerStore::open(dir.path()).expect("open");
        let server = store.create("tenant-win", "idem-win-1", sample_create_req()).expect("create");

        let t0 = 1_800_000_000_000u64;
        for i in 0..4u32 {
            let res = store
                .dispatch_trigger(
                    "tenant-win",
                    &server.id,
                    DispatchTriggerRequest {
                        target_id: "kg-node-1".to_string(),
                        tool_name: "fetch_graph".to_string(),
                        arguments: json!({}),
                        attempt: i + 1,
                        simulate_failure: true,
                        now_epoch_ms: t0 + u64::from(i) * 1_000,
                    },
                )
                .expect("dispatch");
            assert_eq!(res.circuit_state, "closed");
        }

        // Advance past the 30s window for the first failure so window count stays < 5.
        let res = store
            .dispatch_trigger(
                "tenant-win",
                &server.id,
                DispatchTriggerRequest {
                    target_id: "kg-node-1".to_string(),
                    tool_name: "fetch_graph".to_string(),
                    arguments: json!({}),
                    attempt: 5,
                    simulate_failure: true,
                    now_epoch_ms: t0 + CIRCUIT_BREAKER_WINDOW_MS + 500,
                },
            )
            .expect("old failure expired");
        assert_eq!(res.circuit_state, "closed");
    }

    #[test]
    fn test_deterministic_exponential_jitter_backoff() {
        let d1_a = compute_exponential_jitter_backoff(200, 1, 5, "t1", "srv-1", "tgt-1");
        let d1_b = compute_exponential_jitter_backoff(200, 1, 5, "t1", "srv-1", "tgt-1");
        assert_eq!(d1_a, d1_b);
        assert!((400..500).contains(&d1_a));

        let d2 = compute_exponential_jitter_backoff(200, 2, 5, "t1", "srv-1", "tgt-1");
        let d3 = compute_exponential_jitter_backoff(200, 3, 5, "t1", "srv-1", "tgt-1");
        assert!((800..1_000).contains(&d2));
        assert!((1_600..2_000).contains(&d3));
        assert!(d1_a < d2 && d2 < d3);
    }

    #[test]
    fn test_ses2_per_tenant_degraded_fallback() {
        let dir = TempDir::new().expect("tempdir");
        let store = McpServerStore::open(dir.path()).expect("open");

        let t1 = store.create("tenant-deg-1", "idem-d1", sample_create_req()).expect("t1");
        let t2 = store.create("tenant-deg-2", "idem-d2", sample_create_req()).expect("t2");

        store.set_tenant_degraded("tenant-deg-1", true).expect("set degraded");

        let res1 = store
            .dispatch_trigger(
                "tenant-deg-1",
                &t1.id,
                DispatchTriggerRequest {
                    target_id: "node-1".to_string(),
                    tool_name: "search_docs".to_string(),
                    arguments: json!({ "q": "policy" }),
                    attempt: 1,
                    simulate_failure: true,
                    now_epoch_ms: 1_900_000_000_000,
                },
            )
            .expect("degraded fallback");
        assert!(res1.degraded_fallback);
        assert_eq!(res1.status, "degraded_fallback");
        assert_eq!(res1.circuit_state, "degraded");
        assert_eq!(res1.backoff_delay_ms, 0);

        // Tenant 2 remains unaffected.
        let res2 = store
            .dispatch_trigger(
                "tenant-deg-2",
                &t2.id,
                DispatchTriggerRequest {
                    target_id: "node-1".to_string(),
                    tool_name: "search_docs".to_string(),
                    arguments: json!({ "q": "policy" }),
                    attempt: 1,
                    simulate_failure: false,
                    now_epoch_ms: 1_900_000_000_000,
                },
            )
            .expect("normal dispatch");
        assert!(!res2.degraded_fallback);
        assert_eq!(res2.status, "dispatched");
        assert_eq!(res2.circuit_state, "closed");
    }

    #[test]
    fn test_canonical_sha256_checksum_is_key_order_independent() {
        let v1 = json!({ "z": 1, "a": { "d": true, "c": [3, 2, 1] } });
        let v2 = json!({ "a": { "c": [3, 2, 1], "d": true }, "z": 1 });
        assert_eq!(compute_audit_checksum(&v1), compute_audit_checksum(&v2));
        assert_eq!(compute_audit_checksum(&v1).len(), 64);
    }

    #[test]
    fn test_validation_errors() {
        let dir = TempDir::new().expect("tempdir");
        let store = McpServerStore::open(dir.path()).expect("open");

        assert!(matches!(
            store.create("", "idem-1", sample_create_req()),
            Err(McpServerError::Validation(_))
        ));
        assert!(matches!(
            store.create("bad::tenant", "idem-1", sample_create_req()),
            Err(McpServerError::Validation(_))
        ));
        assert!(matches!(
            store.create("tenant-v", "", sample_create_req()),
            Err(McpServerError::Validation(_))
        ));

        let mut bad_endpoint = sample_create_req();
        bad_endpoint.target_endpoint = "ftp://invalid.example".to_string();
        assert!(matches!(
            store.create("tenant-v", "idem-2", bad_endpoint),
            Err(McpServerError::Validation(_))
        ));

        let mut empty_tools = sample_create_req();
        empty_tools.tool_names = vec![];
        assert!(matches!(
            store.create("tenant-v", "idem-3", empty_tools),
            Err(McpServerError::Validation(_))
        ));

        let mut zero_backoff = sample_create_req();
        zero_backoff.base_backoff_ms = 0;
        assert!(matches!(
            store.create("tenant-v", "idem-4", zero_backoff),
            Err(McpServerError::Validation(_))
        ));

        let created = store.create("tenant-v", "idem-valid", sample_create_req()).expect("valid");
        assert!(matches!(
            store.dispatch_trigger(
                "tenant-v",
                &created.id,
                DispatchTriggerRequest {
                    target_id: "tgt-1".to_string(),
                    tool_name: "unregistered_tool".to_string(),
                    arguments: json!({}),
                    attempt: 1,
                    simulate_failure: false,
                    now_epoch_ms: 1_900_000_000_000,
                }
            ),
            Err(McpServerError::Validation(_))
        ));
    }
}
