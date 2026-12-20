//! Feature R24-F10: R38 Unified AI Router & DLP Guardrails.
//!
//! Provides ACID LMDB persistence via `heed`, deterministic Pareto-frontier model
//! routing with `[SES-2]` degraded fallback, deterministic DLP scanning/redaction,
//! CloudEvents 1.0 envelopes, canonical SHA-256 audit checksums, optimistic locking,
//! tenant-scoped idempotency, and an immutable append-only usage ledger.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use heed::types::{SerdeJson, Str};
use heed::{CommitOrAbort, Database, Env, EnvOpenOptions, WithoutTls};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

/// LMDB database name for AI routing trace states.
pub const TRACES_DB_NAME: &str = "granola_ai_routing_traces_f10";
/// LMDB database name for tenant-scoped idempotency keys.
pub const IDEMPOTENCY_DB_NAME: &str = "granola_ai_routing_idempotency_f10";
/// LMDB database name for the immutable append-only usage ledger.
pub const USAGE_LEDGER_DB_NAME: &str = "granola_ai_routing_usage_ledger_f10";
/// LMDB database name for per-tenant degraded mode flags.
pub const DEGRADED_FLAGS_DB_NAME: &str = "granola_ai_routing_degraded_f10";

/// CloudEvents 1.0 specification version.
pub const CLOUDEVENT_SPECVERSION: &str = "1.0";
/// CloudEvents 1.0 event type for Feature R24-F10.
pub const CLOUDEVENT_TYPE: &str = "com.strataiq.r24.r38_unified_ai_router_dlp_guardrails.v1";
/// CloudEvents 1.0 data content type.
pub const CLOUDEVENT_DATACONTENTTYPE: &str = "application/json";
/// CloudEvents 1.0 event source URI.
pub const CLOUDEVENT_SOURCE: &str = "urn:granola:ai-router-dlp:f10";

/// Default LMDB map size (64 MiB).
const DEFAULT_MAP_SIZE_BYTES: usize = 64 * 1024 * 1024;
/// Maximum number of named LMDB databases opened by the store.
const MAX_LMDB_DBS: u32 = 8;

/// Enforcement mode for DLP scanning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DlpMode {
    /// Redact detected secrets and PII in place and allow routing.
    Redact,
    /// Block routing when any DLP finding is detected.
    Block,
}

/// Candidate AI model considered by the Pareto frontier router.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModelCandidate {
    pub model_id: String,
    pub cost_per_1k_micros: u64,
    pub p99_latency_ms: u32,
    pub quality_score: f64,
    pub available: bool,
}

/// CloudEvents 1.0 metadata envelope attached to routing trace states.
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

/// Persisted entity (`granola_ai_routing_traces_f10`) representing a router profile and trace state.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AiRoutingTraceState {
    pub id: String,
    pub tenant_id: String,
    pub idempotency_key: String,
    pub version: u64,
    pub status: String,
    pub route_profile: String,
    pub candidates: Vec<ModelCandidate>,
    pub selected_model: String,
    pub dlp_mode: DlpMode,
    pub redactions_applied: u32,
    pub total_tokens_metered: u64,
    pub total_cost_micros: u64,
    pub degraded_mode: bool,
    pub payload_json: serde_json::Value,
    pub cloudevent: CloudEventEnvelope,
    pub audit_checksum: String,
    pub created_at_epoch_ms: u64,
    pub updated_at_epoch_ms: u64,
}

/// Request payload to create a new router profile.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CreateRouterProfileRequest {
    pub route_profile: String,
    pub candidates: Vec<ModelCandidate>,
    pub dlp_mode: DlpMode,
    pub max_latency_ms: u32,
    pub max_cost_per_1k_micros: u64,
    pub payload_json: serde_json::Value,
    pub simulate_degraded: bool,
}

/// Request payload to update an existing router profile with optimistic locking.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UpdateRouterProfileRequest {
    pub expected_version: u64,
    pub status: Option<String>,
    pub dlp_mode: Option<DlpMode>,
    pub candidates: Option<Vec<ModelCandidate>>,
    pub payload_json: Option<serde_json::Value>,
}

/// Request payload to scan a prompt with DLP and route it to an eligible model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutePromptRequest {
    pub prompt: String,
    pub estimated_tokens: u64,
    pub max_latency_ms: Option<u32>,
    pub max_cost_per_1k_micros: Option<u64>,
}

/// Response returned after DLP enforcement, Pareto routing, and ledger metering.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutePromptResponse {
    pub selected_model: String,
    pub pareto_frontier: Vec<String>,
    pub sanitized_prompt: String,
    pub dlp_findings: Vec<String>,
    pub cost_micros: u64,
    pub degraded_fallback: bool,
    pub ledger_entry_id: String,
    pub audit_checksum: String,
}

/// Immutable append-only usage ledger entry persisted in LMDB.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageLedgerEntry {
    pub entry_id: String,
    pub tenant_id: String,
    pub profile_id: String,
    pub selected_model: String,
    pub tokens: u64,
    pub cost_micros: u64,
    pub dlp_findings_count: u32,
    pub entry_checksum: String,
    pub timestamp_epoch_ms: u64,
}

/// Result of deterministic DLP scanning and redaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DlpScanResult {
    pub sanitized_prompt: String,
    pub findings: Vec<String>,
}

/// Result of deterministic Pareto frontier evaluation.
#[derive(Debug, Clone, PartialEq)]
pub struct ParetoSelection {
    pub selected: ModelCandidate,
    pub pareto_frontier: Vec<String>,
    pub degraded_fallback: bool,
}

/// Domain errors for the Unified AI Router & DLP Guardrails crate.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AiRouterDlpError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("prompt blocked by DLP policy: {0:?}")]
    DlpBlocked(Vec<String>),
    #[error("resource not found: {0}")]
    NotFound(String),
    #[error("version conflict: expected {expected}, actual {actual}")]
    VersionConflict { expected: u64, actual: u64 },
    #[error("no eligible model found: {0}")]
    NoEligibleModel(String),
    #[error("storage error: {0}")]
    Storage(String),
}

impl From<heed::Error> for AiRouterDlpError {
    fn from(err: heed::Error) -> Self {
        Self::Storage(err.to_string())
    }
}

/// ACID LMDB-backed store for AI routing trace states, idempotency keys,
/// immutable usage ledger entries, and per-tenant degraded flags.
#[derive(Clone)]
pub struct AiRouterDlpStore {
    env: Env<WithoutTls>,
    traces: Database<'static, Str, SerdeJson<AiRoutingTraceState>>,
    idempotency_index: Database<'static, Str, Str>,
    usage_ledger: Database<'static, Str, SerdeJson<UsageLedgerEntry>>,
    degraded_flags: Database<'static, Str, SerdeJson<bool>>,
}

impl AiRouterDlpStore {
    /// Opens or initializes an LMDB-backed `AiRouterDlpStore` at `path`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, AiRouterDlpError> {
        let dir = path.as_ref();
        std::fs::create_dir_all(dir).map_err(|err| {
            AiRouterDlpError::Storage(format!("failed to create LMDB dir: {err}"))
        })?;

        let options = EnvOpenOptions::new();
        let mut options = options.read_txn_without_tls();
        options.map_size(DEFAULT_MAP_SIZE_BYTES);
        options.max_dbs(MAX_LMDB_DBS);

        // SAFETY: `EnvOpenOptions::open` requires that the LMDB environment at `dir` is not
        // opened concurrently with incompatible flags. `dir` is owned exclusively by this store.
        let env = unsafe { options.open(dir) }
            .map_err(|err| AiRouterDlpError::Storage(format!("failed to open LMDB env: {err}")))?;

        let wtxn = env.write_txn().map_err(map_heed_error)?;
        let (traces, idempotency_index, usage_ledger, degraded_flags) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, AiRouterDlpError> {
                let traces =
                    dbo.create_database(wtxn, Some(TRACES_DB_NAME)).map_err(map_heed_error)?;
                let idempotency_index =
                    dbo.create_database(wtxn, Some(IDEMPOTENCY_DB_NAME)).map_err(map_heed_error)?;
                let usage_ledger = dbo
                    .create_database(wtxn, Some(USAGE_LEDGER_DB_NAME))
                    .map_err(map_heed_error)?;
                let degraded_flags = dbo
                    .create_database(wtxn, Some(DEGRADED_FLAGS_DB_NAME))
                    .map_err(map_heed_error)?;
                Ok(CommitOrAbort::<_, ()>::Commit((
                    traces,
                    idempotency_index,
                    usage_ledger,
                    degraded_flags,
                )))
            })
            .map_err(|err| AiRouterDlpError::Storage(format!("create dbs failed: {err}")))?
            .unwrap_commit();

        Ok(Self { env, traces, idempotency_index, usage_ledger, degraded_flags })
    }

    /// Creates a new router profile with tenant-scoped idempotency deduplication.
    pub fn create(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
        req: CreateRouterProfileRequest,
    ) -> Result<AiRoutingTraceState, AiRouterDlpError> {
        validate_identifier("tenant_id", tenant_id)?;
        validate_identifier("idempotency_key", idempotency_key)?;
        validate_non_empty("route_profile", &req.route_profile)?;
        validate_candidates(&req.candidates)?;

        let mut wtxn = self.env.write_txn().map_err(map_heed_error)?;
        let idem_db_key = scoped_key(tenant_id, idempotency_key);

        if let Some(existing_id) =
            self.idempotency_index.get(&wtxn, &idem_db_key).map_err(map_heed_error)?
        {
            let trace_key = scoped_key(tenant_id, existing_id);
            if let Some(existing_state) =
                self.traces.get(&wtxn, &trace_key).map_err(map_heed_error)?
            {
                return Ok(existing_state);
            }
        }

        let tenant_degraded =
            self.degraded_flags.get(&wtxn, tenant_id).map_err(map_heed_error)?.unwrap_or(false);
        let effective_degraded = req.simulate_degraded || tenant_degraded;

        let max_latency = (req.max_latency_ms > 0).then_some(req.max_latency_ms);
        let max_cost = (req.max_cost_per_1k_micros > 0).then_some(req.max_cost_per_1k_micros);

        let selection =
            select_pareto_model(&req.candidates, max_latency, max_cost, effective_degraded)?;

        let now_ms = now_epoch_ms();
        let id = Uuid::new_v4().to_string();
        let cloudevent = build_cloudevent(&id, tenant_id, now_ms);

        let mut state = AiRoutingTraceState {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            idempotency_key: idempotency_key.to_string(),
            version: 1,
            status: "active".to_string(),
            route_profile: req.route_profile,
            candidates: req.candidates,
            selected_model: selection.selected.model_id,
            dlp_mode: req.dlp_mode,
            redactions_applied: 0,
            total_tokens_metered: 0,
            total_cost_micros: 0,
            degraded_mode: effective_degraded,
            payload_json: req.payload_json,
            cloudevent,
            audit_checksum: String::new(),
            created_at_epoch_ms: now_ms,
            updated_at_epoch_ms: now_ms,
        };
        state.audit_checksum = compute_trace_checksum(&state);

        let trace_key = scoped_key(tenant_id, &id);
        self.traces.put(&mut wtxn, &trace_key, &state).map_err(map_heed_error)?;
        self.idempotency_index.put(&mut wtxn, &idem_db_key, &id).map_err(map_heed_error)?;
        wtxn.commit().map_err(map_heed_error)?;

        Ok(state)
    }

    /// Retrieves a router profile by tenant and ID (strictly tenant-isolated).
    pub fn get(&self, tenant_id: &str, id: &str) -> Result<AiRoutingTraceState, AiRouterDlpError> {
        validate_identifier("tenant_id", tenant_id)?;
        validate_identifier("id", id)?;

        let rtxn = self.env.read_txn().map_err(map_heed_error)?;
        let trace_key = scoped_key(tenant_id, id);
        self.traces
            .get(&rtxn, &trace_key)
            .map_err(map_heed_error)?
            .ok_or_else(|| AiRouterDlpError::NotFound(format!("profile '{id}' not found")))
    }

    /// Lists all router profiles belonging to `tenant_id`.
    pub fn list(&self, tenant_id: &str) -> Result<Vec<AiRoutingTraceState>, AiRouterDlpError> {
        validate_identifier("tenant_id", tenant_id)?;

        let rtxn = self.env.read_txn().map_err(map_heed_error)?;
        let prefix = tenant_prefix(tenant_id);
        let mut results = Vec::new();
        let iter = self.traces.prefix_iter(&rtxn, &prefix).map_err(map_heed_error)?;
        for item in iter {
            let (_key, state) = item.map_err(map_heed_error)?;
            results.push(state);
        }
        Ok(results)
    }

    /// Updates a router profile while enforcing optimistic locking via `expected_version`.
    pub fn update(
        &self,
        tenant_id: &str,
        id: &str,
        req: UpdateRouterProfileRequest,
    ) -> Result<AiRoutingTraceState, AiRouterDlpError> {
        validate_identifier("tenant_id", tenant_id)?;
        validate_identifier("id", id)?;

        if let Some(ref status) = req.status {
            validate_non_empty("status", status)?;
        }
        if let Some(ref candidates) = req.candidates {
            validate_candidates(candidates)?;
        }

        let mut wtxn = self.env.write_txn().map_err(map_heed_error)?;
        let trace_key = scoped_key(tenant_id, id);
        let mut state = self
            .traces
            .get(&wtxn, &trace_key)
            .map_err(map_heed_error)?
            .ok_or_else(|| AiRouterDlpError::NotFound(format!("profile '{id}' not found")))?;

        if state.version != req.expected_version {
            return Err(AiRouterDlpError::VersionConflict {
                expected: req.expected_version,
                actual: state.version,
            });
        }

        if let Some(status) = req.status {
            state.status = status;
        }
        if let Some(dlp_mode) = req.dlp_mode {
            state.dlp_mode = dlp_mode;
        }
        if let Some(candidates) = req.candidates {
            let tenant_degraded =
                self.degraded_flags.get(&wtxn, tenant_id).map_err(map_heed_error)?.unwrap_or(false);
            let effective_degraded = state.degraded_mode || tenant_degraded;
            let selection = select_pareto_model(&candidates, None, None, effective_degraded)?;
            state.candidates = candidates;
            state.selected_model = selection.selected.model_id;
        }
        if let Some(payload_json) = req.payload_json {
            state.payload_json = payload_json;
        }

        let now_ms = now_epoch_ms();
        state.version = state.version.saturating_add(1);
        state.updated_at_epoch_ms = now_ms;
        state.cloudevent = build_cloudevent(&state.id, tenant_id, now_ms);
        state.audit_checksum = compute_trace_checksum(&state);

        self.traces.put(&mut wtxn, &trace_key, &state).map_err(map_heed_error)?;
        wtxn.commit().map_err(map_heed_error)?;

        Ok(state)
    }

    /// Deletes a router profile, cascading removal of its idempotency key while
    /// preserving all immutable usage ledger entries.
    pub fn delete(&self, tenant_id: &str, id: &str) -> Result<(), AiRouterDlpError> {
        validate_identifier("tenant_id", tenant_id)?;
        validate_identifier("id", id)?;

        let mut wtxn = self.env.write_txn().map_err(map_heed_error)?;
        let trace_key = scoped_key(tenant_id, id);
        let state = self
            .traces
            .get(&wtxn, &trace_key)
            .map_err(map_heed_error)?
            .ok_or_else(|| AiRouterDlpError::NotFound(format!("profile '{id}' not found")))?;

        self.traces.delete(&mut wtxn, &trace_key).map_err(map_heed_error)?;
        let idem_db_key = scoped_key(tenant_id, &state.idempotency_key);
        self.idempotency_index.delete(&mut wtxn, &idem_db_key).map_err(map_heed_error)?;
        wtxn.commit().map_err(map_heed_error)?;

        Ok(())
    }

    /// Executes DLP guardrails, selects an optimal model on the Pareto frontier
    /// (or `[SES-2]` deterministic fallback if degraded), meters usage to the
    /// immutable ledger, and updates the trace state atomically.
    pub fn route_prompt(
        &self,
        tenant_id: &str,
        profile_id: &str,
        req: RoutePromptRequest,
    ) -> Result<RoutePromptResponse, AiRouterDlpError> {
        validate_identifier("tenant_id", tenant_id)?;
        validate_identifier("profile_id", profile_id)?;
        validate_non_empty("prompt", &req.prompt)?;
        if req.estimated_tokens == 0 {
            return Err(AiRouterDlpError::Validation(
                "estimated_tokens must be greater than 0".to_string(),
            ));
        }

        let mut wtxn = self.env.write_txn().map_err(map_heed_error)?;
        let trace_key = scoped_key(tenant_id, profile_id);
        let mut state =
            self.traces.get(&wtxn, &trace_key).map_err(map_heed_error)?.ok_or_else(|| {
                AiRouterDlpError::NotFound(format!("profile '{profile_id}' not found"))
            })?;

        let dlp_result = scan_and_redact_dlp(&req.prompt, state.dlp_mode)?;

        let tenant_degraded =
            self.degraded_flags.get(&wtxn, tenant_id).map_err(map_heed_error)?.unwrap_or(false);
        let effective_degraded = state.degraded_mode || tenant_degraded;

        let selection = select_pareto_model(
            &state.candidates,
            req.max_latency_ms,
            req.max_cost_per_1k_micros,
            effective_degraded,
        )?;

        let cost_micros = selection
            .selected
            .cost_per_1k_micros
            .saturating_mul(req.estimated_tokens)
            .div_ceil(1_000);

        let now_ms = now_epoch_ms();
        let findings_count = u32::try_from(dlp_result.findings.len()).unwrap_or(u32::MAX);
        let entry_id = Uuid::new_v4().to_string();

        let mut ledger_entry = UsageLedgerEntry {
            entry_id: entry_id.clone(),
            tenant_id: tenant_id.to_string(),
            profile_id: profile_id.to_string(),
            selected_model: selection.selected.model_id.clone(),
            tokens: req.estimated_tokens,
            cost_micros,
            dlp_findings_count: findings_count,
            entry_checksum: String::new(),
            timestamp_epoch_ms: now_ms,
        };
        ledger_entry.entry_checksum = compute_ledger_checksum(&ledger_entry);

        state.selected_model = selection.selected.model_id.clone();
        state.redactions_applied = state.redactions_applied.saturating_add(findings_count);
        state.total_tokens_metered =
            state.total_tokens_metered.saturating_add(req.estimated_tokens);
        state.total_cost_micros = state.total_cost_micros.saturating_add(cost_micros);
        state.degraded_mode = effective_degraded;
        state.updated_at_epoch_ms = now_ms;
        state.cloudevent = build_cloudevent(&state.id, tenant_id, now_ms);
        state.audit_checksum = compute_trace_checksum(&state);

        let ledger_key = format!("{tenant_id}\0{now_ms:020}\0{entry_id}");
        self.usage_ledger.put(&mut wtxn, &ledger_key, &ledger_entry).map_err(map_heed_error)?;
        self.traces.put(&mut wtxn, &trace_key, &state).map_err(map_heed_error)?;
        wtxn.commit().map_err(map_heed_error)?;

        Ok(RoutePromptResponse {
            selected_model: selection.selected.model_id,
            pareto_frontier: selection.pareto_frontier,
            sanitized_prompt: dlp_result.sanitized_prompt,
            dlp_findings: dlp_result.findings,
            cost_micros,
            degraded_fallback: selection.degraded_fallback,
            ledger_entry_id: entry_id,
            audit_checksum: state.audit_checksum,
        })
    }

    /// Lists all immutable usage ledger entries for `tenant_id`.
    pub fn list_usage_ledger(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<UsageLedgerEntry>, AiRouterDlpError> {
        validate_identifier("tenant_id", tenant_id)?;

        let rtxn = self.env.read_txn().map_err(map_heed_error)?;
        let prefix = tenant_prefix(tenant_id);
        let mut entries = Vec::new();
        let iter = self.usage_ledger.prefix_iter(&rtxn, &prefix).map_err(map_heed_error)?;
        for item in iter {
            let (_key, entry) = item.map_err(map_heed_error)?;
            entries.push(entry);
        }
        Ok(entries)
    }

    /// Sets or clears the per-tenant `[SES-2]` degraded mode flag.
    pub fn set_tenant_degraded(
        &self,
        tenant_id: &str,
        degraded: bool,
    ) -> Result<(), AiRouterDlpError> {
        validate_identifier("tenant_id", tenant_id)?;

        let mut wtxn = self.env.write_txn().map_err(map_heed_error)?;
        self.degraded_flags.put(&mut wtxn, tenant_id, &degraded).map_err(map_heed_error)?;
        wtxn.commit().map_err(map_heed_error)?;
        Ok(())
    }
}

/// Computes the deterministic Pareto frontier of available model candidates.
///
/// Candidate `a` dominates candidate `b` when `a` has lower-or-equal cost,
/// lower-or-equal p99 latency, higher-or-equal quality score, and is strictly
/// better in at least one dimension.
pub fn compute_pareto_frontier(candidates: &[ModelCandidate]) -> Vec<ModelCandidate> {
    let available: Vec<&ModelCandidate> = candidates.iter().filter(|c| c.available).collect();
    let mut frontier: Vec<ModelCandidate> = available
        .iter()
        .filter(|candidate| !available.iter().any(|other| dominates(other, candidate)))
        .map(|candidate| (*candidate).clone())
        .collect();

    frontier.sort_by(|a, b| {
        b.quality_score
            .total_cmp(&a.quality_score)
            .then_with(|| a.cost_per_1k_micros.cmp(&b.cost_per_1k_micros))
            .then_with(|| a.p99_latency_ms.cmp(&b.p99_latency_ms))
            .then_with(|| a.model_id.cmp(&b.model_id))
    });
    frontier
}

/// Selects a model deterministically from the Pareto frontier within constraints,
/// or uses `[SES-2]` deterministic fallback (lowest cost, then lowest latency)
/// when `degraded` is `true`.
pub fn select_pareto_model(
    candidates: &[ModelCandidate],
    max_latency_ms: Option<u32>,
    max_cost_per_1k_micros: Option<u64>,
    degraded: bool,
) -> Result<ParetoSelection, AiRouterDlpError> {
    let frontier = compute_pareto_frontier(candidates);
    let frontier_ids: Vec<String> = frontier.iter().map(|c| c.model_id.clone()).collect();

    if degraded {
        let mut pool: Vec<ModelCandidate> =
            candidates.iter().filter(|c| c.available).cloned().collect();
        if pool.is_empty() {
            pool = candidates.to_vec();
        }
        pool.sort_by(|a, b| {
            a.cost_per_1k_micros
                .cmp(&b.cost_per_1k_micros)
                .then_with(|| a.p99_latency_ms.cmp(&b.p99_latency_ms))
                .then_with(|| a.model_id.cmp(&b.model_id))
        });

        let selected = pool.into_iter().next().ok_or_else(|| {
            AiRouterDlpError::NoEligibleModel(
                "no candidates available for [SES-2] degraded fallback".to_string(),
            )
        })?;

        return Ok(ParetoSelection {
            selected,
            pareto_frontier: frontier_ids,
            degraded_fallback: true,
        });
    }

    let eligible = frontier.into_iter().find(|candidate| {
        let latency_ok = max_latency_ms.is_none_or(|limit| candidate.p99_latency_ms <= limit);
        let cost_ok =
            max_cost_per_1k_micros.is_none_or(|limit| candidate.cost_per_1k_micros <= limit);
        latency_ok && cost_ok
    });

    match eligible {
        Some(selected) => Ok(ParetoSelection {
            selected,
            pareto_frontier: frontier_ids,
            degraded_fallback: false,
        }),
        None => Err(AiRouterDlpError::NoEligibleModel(
            "no available Pareto-optimal candidate satisfies latency/cost constraints".to_string(),
        )),
    }
}

/// Deterministically scans and redacts secrets (`sk-`, `Bearer `), SSNs (`XXX-XX-XXXX`),
/// 16-digit PANs, and email addresses.
///
/// Returns `AiRouterDlpError::DlpBlocked` when `mode == DlpMode::Block` and one or
/// more findings are detected.
pub fn scan_and_redact_dlp(prompt: &str, mode: DlpMode) -> Result<DlpScanResult, AiRouterDlpError> {
    let bytes = prompt.as_bytes();
    let mut i = 0;
    let mut sanitized = String::with_capacity(prompt.len());
    let mut findings = Vec::new();

    while i < bytes.len() {
        if let Some(len) = match_bearer_token(bytes, i) {
            sanitized.push_str("Bearer [REDACTED_TOKEN]");
            findings.push("secret:bearer_token".to_string());
            i += len;
            continue;
        }

        if let Some(len) = match_sk_secret(bytes, i) {
            sanitized.push_str("[REDACTED_API_KEY]");
            findings.push("secret:api_key".to_string());
            i += len;
            continue;
        }

        if let Some(len) = match_email(bytes, i) {
            sanitized.push_str("[REDACTED_EMAIL]");
            findings.push("pii:email".to_string());
            i += len;
            continue;
        }

        if let Some(len) = match_ssn(bytes, i) {
            sanitized.push_str("[REDACTED_SSN]");
            findings.push("pii:ssn".to_string());
            i += len;
            continue;
        }

        if let Some(len) = match_pan_16(bytes, i) {
            sanitized.push_str("[REDACTED_PAN]");
            findings.push("pii:pan".to_string());
            i += len;
            continue;
        }

        if let Some(ch) = prompt[i..].chars().next() {
            sanitized.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    if mode == DlpMode::Block && !findings.is_empty() {
        return Err(AiRouterDlpError::DlpBlocked(findings));
    }

    Ok(DlpScanResult { sanitized_prompt: sanitized, findings })
}

/// Computes a canonical SHA-256 hex digest for any JSON value by sorting object keys recursively.
pub fn compute_canonical_sha256(value: &serde_json::Value) -> String {
    let canonical = canonicalize_json(value);
    let serialized = serde_json::to_string(&canonical).unwrap_or_default();
    let digest = Sha256::digest(serialized.as_bytes());
    hex::encode(digest)
}

fn canonicalize_json(value: &serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(map) => {
            let sorted: BTreeMap<&String, serde_json::Value> =
                map.iter().map(|(k, v)| (k, canonicalize_json(v))).collect();
            let mut out = serde_json::Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k.clone(), v);
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.iter().map(canonicalize_json).collect())
        }
        other => other.clone(),
    }
}

fn compute_trace_checksum(state: &AiRoutingTraceState) -> String {
    let payload = serde_json::json!({
        "id": state.id,
        "tenant_id": state.tenant_id,
        "idempotency_key": state.idempotency_key,
        "version": state.version,
        "status": state.status,
        "route_profile": state.route_profile,
        "candidates": state.candidates,
        "selected_model": state.selected_model,
        "dlp_mode": state.dlp_mode,
        "redactions_applied": state.redactions_applied,
        "total_tokens_metered": state.total_tokens_metered,
        "total_cost_micros": state.total_cost_micros,
        "degraded_mode": state.degraded_mode,
        "payload_json": state.payload_json,
        "cloudevent": state.cloudevent,
        "created_at_epoch_ms": state.created_at_epoch_ms,
        "updated_at_epoch_ms": state.updated_at_epoch_ms,
    });
    compute_canonical_sha256(&payload)
}

fn compute_ledger_checksum(entry: &UsageLedgerEntry) -> String {
    let payload = serde_json::json!({
        "entry_id": entry.entry_id,
        "tenant_id": entry.tenant_id,
        "profile_id": entry.profile_id,
        "selected_model": entry.selected_model,
        "tokens": entry.tokens,
        "cost_micros": entry.cost_micros,
        "dlp_findings_count": entry.dlp_findings_count,
        "timestamp_epoch_ms": entry.timestamp_epoch_ms,
    });
    compute_canonical_sha256(&payload)
}

fn build_cloudevent(subject_id: &str, tenant_id: &str, time_epoch_ms: u64) -> CloudEventEnvelope {
    CloudEventEnvelope {
        specversion: CLOUDEVENT_SPECVERSION.to_string(),
        id: Uuid::new_v4().to_string(),
        source: CLOUDEVENT_SOURCE.to_string(),
        event_type: CLOUDEVENT_TYPE.to_string(),
        subject: format!("tenant/{tenant_id}/profile/{subject_id}"),
        time_epoch_ms,
        datacontenttype: CLOUDEVENT_DATACONTENTTYPE.to_string(),
    }
}

fn dominates(a: &ModelCandidate, b: &ModelCandidate) -> bool {
    let cost_le = a.cost_per_1k_micros <= b.cost_per_1k_micros;
    let latency_le = a.p99_latency_ms <= b.p99_latency_ms;
    let quality_ge = a.quality_score >= b.quality_score;

    let strictly_better = a.cost_per_1k_micros < b.cost_per_1k_micros
        || a.p99_latency_ms < b.p99_latency_ms
        || a.quality_score > b.quality_score;

    cost_le && latency_le && quality_ge && strictly_better
}

fn match_bearer_token(bytes: &[u8], start: usize) -> Option<usize> {
    const PREFIX: &[u8] = b"Bearer ";
    if start > 0 && bytes[start - 1].is_ascii_alphanumeric() {
        return None;
    }
    if bytes.len().saturating_sub(start) <= PREFIX.len() {
        return None;
    }
    if &bytes[start..start + PREFIX.len()] != PREFIX {
        return None;
    }
    let mut end = start + PREFIX.len();
    while end < bytes.len() && is_secret_token_char(bytes[end]) {
        end += 1;
    }
    if end > start + PREFIX.len() {
        Some(end - start)
    } else {
        None
    }
}

fn match_sk_secret(bytes: &[u8], start: usize) -> Option<usize> {
    const PREFIX: &[u8] = b"sk-";
    if start > 0 && (bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_') {
        return None;
    }
    if bytes.len().saturating_sub(start) < PREFIX.len() + 4 {
        return None;
    }
    if &bytes[start..start + PREFIX.len()] != PREFIX {
        return None;
    }
    let mut end = start + PREFIX.len();
    while end < bytes.len()
        && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_' || bytes[end] == b'-')
    {
        end += 1;
    }
    if end - (start + PREFIX.len()) >= 4 {
        Some(end - start)
    } else {
        None
    }
}

fn match_email(bytes: &[u8], start: usize) -> Option<usize> {
    if start > 0 && is_email_local_char(bytes[start - 1]) {
        return None;
    }
    let mut idx = start;
    while idx < bytes.len() && is_email_local_char(bytes[idx]) {
        idx += 1;
    }
    if idx == start || idx >= bytes.len() || bytes[idx] != b'@' {
        return None;
    }
    let domain_start = idx + 1;
    idx = domain_start;
    let mut last_dot: Option<usize> = None;
    while idx < bytes.len() && is_email_domain_char(bytes[idx]) {
        if bytes[idx] == b'.' {
            last_dot = Some(idx);
        }
        idx += 1;
    }
    let dot_pos = last_dot?;
    if dot_pos == domain_start || dot_pos + 2 >= idx {
        return None;
    }
    // Trim trailing dot if present before validating TLD.
    let mut domain_end = idx;
    while domain_end > dot_pos && bytes[domain_end - 1] == b'.' {
        domain_end -= 1;
    }
    if domain_end.saturating_sub(dot_pos + 1) < 2 {
        return None;
    }
    if !bytes[dot_pos + 1..domain_end].iter().all(u8::is_ascii_alphabetic) {
        return None;
    }
    Some(domain_end - start)
}

fn match_ssn(bytes: &[u8], start: usize) -> Option<usize> {
    if start + 11 > bytes.len() {
        return None;
    }
    if start > 0 && bytes[start - 1].is_ascii_digit() {
        return None;
    }
    if start + 11 < bytes.len() && bytes[start + 11].is_ascii_digit() {
        return None;
    }
    let s = &bytes[start..start + 11];
    let valid = s[0].is_ascii_digit()
        && s[1].is_ascii_digit()
        && s[2].is_ascii_digit()
        && s[3] == b'-'
        && s[4].is_ascii_digit()
        && s[5].is_ascii_digit()
        && s[6] == b'-'
        && s[7].is_ascii_digit()
        && s[8].is_ascii_digit()
        && s[9].is_ascii_digit()
        && s[10].is_ascii_digit();
    valid.then_some(11)
}

fn match_pan_16(bytes: &[u8], start: usize) -> Option<usize> {
    if start > 0 && bytes[start - 1].is_ascii_digit() {
        return None;
    }

    // Grouped 16-digit PAN: XXXX-XXXX-XXXX-XXXX or XXXX XXXX XXXX XXXX
    if start + 19 <= bytes.len() {
        let s = &bytes[start..start + 19];
        let sep = s[4];
        let boundary_ok = start + 19 == bytes.len() || !bytes[start + 19].is_ascii_digit();
        if boundary_ok && (sep == b'-' || sep == b' ') && s[9] == sep && s[14] == sep {
            let digits_ok = s[0..4].iter().all(u8::is_ascii_digit)
                && s[5..9].iter().all(u8::is_ascii_digit)
                && s[10..14].iter().all(u8::is_ascii_digit)
                && s[15..19].iter().all(u8::is_ascii_digit);
            if digits_ok {
                return Some(19);
            }
        }
    }

    // Contiguous 16-digit PAN: XXXXXXXXXXXXXXXX
    if start + 16 <= bytes.len() {
        let boundary_ok = start + 16 == bytes.len() || !bytes[start + 16].is_ascii_digit();
        if boundary_ok && bytes[start..start + 16].iter().all(u8::is_ascii_digit) {
            return Some(16);
        }
    }

    None
}

fn is_secret_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+' | b'/' | b'=' | b':')
}

fn is_email_local_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-')
}

fn is_email_domain_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')
}

fn validate_identifier(field: &str, value: &str) -> Result<(), AiRouterDlpError> {
    if value.trim().is_empty() {
        return Err(AiRouterDlpError::Validation(format!("{field} must not be empty")));
    }
    if value.contains('\0') {
        return Err(AiRouterDlpError::Validation(format!("{field} must not contain null bytes")));
    }
    Ok(())
}

fn validate_non_empty(field: &str, value: &str) -> Result<(), AiRouterDlpError> {
    if value.trim().is_empty() {
        return Err(AiRouterDlpError::Validation(format!("{field} must not be empty")));
    }
    Ok(())
}

fn validate_candidates(candidates: &[ModelCandidate]) -> Result<(), AiRouterDlpError> {
    if candidates.is_empty() {
        return Err(AiRouterDlpError::Validation(
            "candidates must contain at least one model".to_string(),
        ));
    }
    for candidate in candidates {
        if candidate.model_id.trim().is_empty() {
            return Err(AiRouterDlpError::Validation(
                "candidate model_id must not be empty".to_string(),
            ));
        }
        if !candidate.quality_score.is_finite() || candidate.quality_score < 0.0 {
            return Err(AiRouterDlpError::Validation(format!(
                "candidate '{}' has invalid quality_score",
                candidate.model_id
            )));
        }
    }
    Ok(())
}

fn scoped_key(tenant_id: &str, key: &str) -> String {
    format!("{tenant_id}\0{key}")
}

fn tenant_prefix(tenant_id: &str) -> String {
    format!("{tenant_id}\0")
}

fn map_heed_error(err: heed::Error) -> AiRouterDlpError {
    AiRouterDlpError::Storage(err.to_string())
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| u64::try_from(duration.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn sample_candidates() -> Vec<ModelCandidate> {
        vec![
            // Optimal fast/cheap model (on Pareto frontier)
            ModelCandidate {
                model_id: "granola-fast-mini".to_string(),
                cost_per_1k_micros: 150,
                p99_latency_ms: 120,
                quality_score: 0.78,
                available: true,
            },
            // Dominated by granola-fast-mini (higher cost, higher latency, lower quality)
            ModelCandidate {
                model_id: "granola-dominated-legacy".to_string(),
                cost_per_1k_micros: 400,
                p99_latency_ms: 350,
                quality_score: 0.70,
                available: true,
            },
            // Optimal balanced model (on Pareto frontier)
            ModelCandidate {
                model_id: "granola-pro-balanced".to_string(),
                cost_per_1k_micros: 500,
                p99_latency_ms: 250,
                quality_score: 0.91,
                available: true,
            },
            // Optimal highest quality model (on Pareto frontier)
            ModelCandidate {
                model_id: "granola-ultra-max".to_string(),
                cost_per_1k_micros: 1_200,
                p99_latency_ms: 600,
                quality_score: 0.98,
                available: true,
            },
            // Unavailable candidate (must be pruned from normal frontier)
            ModelCandidate {
                model_id: "granola-offline".to_string(),
                cost_per_1k_micros: 50,
                p99_latency_ms: 50,
                quality_score: 0.99,
                available: false,
            },
        ]
    }

    fn base_create_request(dlp_mode: DlpMode) -> CreateRouterProfileRequest {
        CreateRouterProfileRequest {
            route_profile: "prod-default".to_string(),
            candidates: sample_candidates(),
            dlp_mode,
            max_latency_ms: 1_000,
            max_cost_per_1k_micros: 2_000,
            payload_json: serde_json::json!({"tier": "enterprise", "region": "us-east-1"}),
            simulate_degraded: false,
        }
    }

    #[test]
    fn test_lmdb_persistence_across_reopen() -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let created_id: String;
        let created_checksum: String;

        {
            let store = AiRouterDlpStore::open(dir.path())?;
            let state =
                store.create("tenant-alpha", "idem-001", base_create_request(DlpMode::Redact))?;
            assert_eq!(state.version, 1);
            assert_eq!(state.cloudevent.specversion, CLOUDEVENT_SPECVERSION);
            assert_eq!(state.cloudevent.event_type, CLOUDEVENT_TYPE);
            assert_eq!(state.cloudevent.datacontenttype, CLOUDEVENT_DATACONTENTTYPE);
            assert_eq!(state.audit_checksum.len(), 64);
            created_id = state.id;
            created_checksum = state.audit_checksum;
        }

        // Reopen LMDB environment and verify durable state.
        let reopened = AiRouterDlpStore::open(dir.path())?;
        let fetched = reopened.get("tenant-alpha", &created_id)?;
        assert_eq!(fetched.id, created_id);
        assert_eq!(fetched.audit_checksum, created_checksum);
        assert_eq!(fetched.route_profile, "prod-default");
        assert_eq!(reopened.list("tenant-alpha")?.len(), 1);
        Ok(())
    }

    #[test]
    fn test_pareto_frontier_prunes_dominated_and_selects_optimal(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let candidates = sample_candidates();
        let frontier = compute_pareto_frontier(&candidates);
        let frontier_ids: Vec<&str> = frontier.iter().map(|c| c.model_id.as_str()).collect();

        assert_eq!(
            frontier_ids,
            vec!["granola-ultra-max", "granola-pro-balanced", "granola-fast-mini"]
        );
        assert!(!frontier_ids.contains(&"granola-dominated-legacy"));
        assert!(!frontier_ids.contains(&"granola-offline"));

        // With tight latency & cost cap, should choose granola-pro-balanced over ultra-max.
        let selection = select_pareto_model(&candidates, Some(300), Some(600), false)?;
        assert_eq!(selection.selected.model_id, "granola-pro-balanced");
        assert!(!selection.degraded_fallback);
        Ok(())
    }

    #[test]
    fn test_dlp_redact_mode_sanitizes_secrets_and_pii() -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let store = AiRouterDlpStore::open(dir.path())?;
        let profile =
            store.create("tenant-dlp", "idem-dlp-1", base_create_request(DlpMode::Redact))?;

        let raw_prompt = "Use key sk-live_99887766 and Authorization: Bearer eyJhbGci.payload.sig for alice.smith@strataiq.io, SSN 123-45-6789, card 4111-2222-3333-4444.";
        let response = store.route_prompt(
            "tenant-dlp",
            &profile.id,
            RoutePromptRequest {
                prompt: raw_prompt.to_string(),
                estimated_tokens: 2_000,
                max_latency_ms: Some(300),
                max_cost_per_1k_micros: Some(600),
            },
        )?;

        assert_eq!(response.selected_model, "granola-pro-balanced");
        assert_eq!(response.cost_micros, 1_000);
        assert_eq!(response.dlp_findings.len(), 5);
        assert!(!response.sanitized_prompt.contains("sk-live_99887766"));
        assert!(!response.sanitized_prompt.contains("eyJhbGci.payload.sig"));
        assert!(!response.sanitized_prompt.contains("alice.smith@strataiq.io"));
        assert!(!response.sanitized_prompt.contains("123-45-6789"));
        assert!(!response.sanitized_prompt.contains("4111-2222-3333-4444"));
        assert!(response.sanitized_prompt.contains("[REDACTED_API_KEY]"));
        assert!(response.sanitized_prompt.contains("Bearer [REDACTED_TOKEN]"));
        assert!(response.sanitized_prompt.contains("[REDACTED_EMAIL]"));
        assert!(response.sanitized_prompt.contains("[REDACTED_SSN]"));
        assert!(response.sanitized_prompt.contains("[REDACTED_PAN]"));

        let updated = store.get("tenant-dlp", &profile.id)?;
        assert_eq!(updated.redactions_applied, 5);
        assert_eq!(updated.total_tokens_metered, 2_000);
        assert_eq!(updated.total_cost_micros, 1_000);
        Ok(())
    }

    #[test]
    fn test_dlp_block_mode_rejects_sensitive_prompt() -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let store = AiRouterDlpStore::open(dir.path())?;
        let profile =
            store.create("tenant-block", "idem-blk-1", base_create_request(DlpMode::Block))?;

        let err = store
            .route_prompt(
                "tenant-block",
                &profile.id,
                RoutePromptRequest {
                    prompt: "My SSN is 987-65-4321 and key sk-prod_abcdef12".to_string(),
                    estimated_tokens: 500,
                    max_latency_ms: None,
                    max_cost_per_1k_micros: None,
                },
            )
            .expect_err("DlpMode::Block must reject prompts with sensitive findings");

        match err {
            AiRouterDlpError::DlpBlocked(findings) => {
                assert_eq!(findings, vec!["pii:ssn", "secret:api_key"]);
            }
            other => panic!("expected DlpBlocked, got {other:?}"),
        }

        // Verify no ledger entry was written for a blocked request.
        assert!(store.list_usage_ledger("tenant-block")?.is_empty());
        Ok(())
    }

    #[test]
    fn test_usage_ledger_persists_after_profile_delete() -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let store = AiRouterDlpStore::open(dir.path())?;
        let profile =
            store.create("tenant-ledger", "idem-led-1", base_create_request(DlpMode::Redact))?;

        let routed = store.route_prompt(
            "tenant-ledger",
            &profile.id,
            RoutePromptRequest {
                prompt: "Summarize quarterly revenue safely.".to_string(),
                estimated_tokens: 1_500,
                max_latency_ms: Some(1_000),
                max_cost_per_1k_micros: Some(2_000),
            },
        )?;

        store.delete("tenant-ledger", &profile.id)?;
        assert!(matches!(
            store.get("tenant-ledger", &profile.id),
            Err(AiRouterDlpError::NotFound(_))
        ));

        // Immutable usage ledger entry must still exist after profile deletion.
        let ledger = store.list_usage_ledger("tenant-ledger")?;
        assert_eq!(ledger.len(), 1);
        assert_eq!(ledger[0].entry_id, routed.ledger_entry_id);
        assert_eq!(ledger[0].profile_id, profile.id);
        assert_eq!(ledger[0].tokens, 1_500);
        assert_eq!(ledger[0].entry_checksum.len(), 64);
        Ok(())
    }

    #[test]
    fn test_optimistic_locking_version_conflict() -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let store = AiRouterDlpStore::open(dir.path())?;
        let profile =
            store.create("tenant-lock", "idem-lock-1", base_create_request(DlpMode::Redact))?;
        assert_eq!(profile.version, 1);

        let updated = store.update(
            "tenant-lock",
            &profile.id,
            UpdateRouterProfileRequest {
                expected_version: 1,
                status: Some("paused".to_string()),
                dlp_mode: Some(DlpMode::Block),
                candidates: None,
                payload_json: Some(serde_json::json!({"updated": true})),
            },
        )?;
        assert_eq!(updated.version, 2);
        assert_eq!(updated.status, "paused");
        assert_eq!(updated.dlp_mode, DlpMode::Block);

        // Stale version 1 must fail with VersionConflict (409).
        let conflict = store.update(
            "tenant-lock",
            &profile.id,
            UpdateRouterProfileRequest {
                expected_version: 1,
                status: Some("active".to_string()),
                dlp_mode: None,
                candidates: None,
                payload_json: None,
            },
        );
        assert_eq!(conflict, Err(AiRouterDlpError::VersionConflict { expected: 1, actual: 2 }));
        Ok(())
    }

    #[test]
    fn test_tenant_scoped_idempotency_deduplication() -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let store = AiRouterDlpStore::open(dir.path())?;

        let first =
            store.create("tenant-a", "shared-idem-key", base_create_request(DlpMode::Redact))?;
        let duplicate =
            store.create("tenant-a", "shared-idem-key", base_create_request(DlpMode::Block))?;
        assert_eq!(first.id, duplicate.id);
        assert_eq!(first.audit_checksum, duplicate.audit_checksum);
        assert_eq!(store.list("tenant-a")?.len(), 1);

        // Another tenant using the same idempotency key gets an independent record.
        let other_tenant =
            store.create("tenant-b", "shared-idem-key", base_create_request(DlpMode::Redact))?;
        assert_ne!(first.id, other_tenant.id);
        assert_eq!(store.list("tenant-b")?.len(), 1);
        Ok(())
    }

    #[test]
    fn test_cross_tenant_idor_isolation() -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let store = AiRouterDlpStore::open(dir.path())?;
        let alpha_profile =
            store.create("tenant-alpha", "idem-iso", base_create_request(DlpMode::Redact))?;

        assert!(matches!(
            store.get("tenant-beta", &alpha_profile.id),
            Err(AiRouterDlpError::NotFound(_))
        ));
        assert!(matches!(
            store.update(
                "tenant-beta",
                &alpha_profile.id,
                UpdateRouterProfileRequest {
                    expected_version: 1,
                    status: Some("hijacked".to_string()),
                    dlp_mode: None,
                    candidates: None,
                    payload_json: None,
                },
            ),
            Err(AiRouterDlpError::NotFound(_))
        ));
        assert!(matches!(
            store.delete("tenant-beta", &alpha_profile.id),
            Err(AiRouterDlpError::NotFound(_))
        ));
        assert!(matches!(
            store.route_prompt(
                "tenant-beta",
                &alpha_profile.id,
                RoutePromptRequest {
                    prompt: "hello".to_string(),
                    estimated_tokens: 100,
                    max_latency_ms: None,
                    max_cost_per_1k_micros: None,
                },
            ),
            Err(AiRouterDlpError::NotFound(_))
        ));
        assert!(store.list("tenant-beta")?.is_empty());
        Ok(())
    }

    #[test]
    fn test_cascading_delete_without_resurrection() -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let store = AiRouterDlpStore::open(dir.path())?;

        let original =
            store.create("tenant-del", "reusable-idem", base_create_request(DlpMode::Redact))?;
        store.delete("tenant-del", &original.id)?;

        // Must remain absent on get and list.
        assert!(matches!(
            store.get("tenant-del", &original.id),
            Err(AiRouterDlpError::NotFound(_))
        ));
        assert!(store.list("tenant-del")?.is_empty());

        // Re-creating with the same idempotency key creates a brand-new ID rather than resurrecting the deleted record.
        let recreated =
            store.create("tenant-del", "reusable-idem", base_create_request(DlpMode::Redact))?;
        assert_ne!(recreated.id, original.id);
        assert_eq!(recreated.version, 1);
        Ok(())
    }

    #[test]
    fn test_ses2_degraded_fallback_routing() -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let store = AiRouterDlpStore::open(dir.path())?;
        let profile =
            store.create("tenant-deg", "idem-deg", base_create_request(DlpMode::Redact))?;

        store.set_tenant_degraded("tenant-deg", true)?;

        // Even with impossible constraints, [SES-2] degraded fallback deterministically selects lowest-cost/latency model.
        let routed = store.route_prompt(
            "tenant-deg",
            &profile.id,
            RoutePromptRequest {
                prompt: "Emergency status update".to_string(),
                estimated_tokens: 1_000,
                max_latency_ms: Some(10),
                max_cost_per_1k_micros: Some(10),
            },
        )?;

        assert!(routed.degraded_fallback);
        assert_eq!(routed.selected_model, "granola-fast-mini");
        assert_eq!(routed.cost_micros, 150);
        Ok(())
    }

    #[test]
    fn test_validation_errors() -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let store = AiRouterDlpStore::open(dir.path())?;

        // Empty tenant_id
        assert!(matches!(
            store.create("   ", "idem-1", base_create_request(DlpMode::Redact)),
            Err(AiRouterDlpError::Validation(_))
        ));

        // Empty candidates list
        let mut empty_candidates_req = base_create_request(DlpMode::Redact);
        empty_candidates_req.candidates.clear();
        assert!(matches!(
            store.create("tenant-val", "idem-2", empty_candidates_req),
            Err(AiRouterDlpError::Validation(_))
        ));

        // Non-finite quality score
        let mut nan_quality_req = base_create_request(DlpMode::Redact);
        nan_quality_req.candidates[0].quality_score = f64::NAN;
        assert!(matches!(
            store.create("tenant-val", "idem-3", nan_quality_req),
            Err(AiRouterDlpError::Validation(_))
        ));

        // Zero estimated_tokens on route_prompt
        let valid = store.create("tenant-val", "idem-4", base_create_request(DlpMode::Redact))?;
        assert!(matches!(
            store.route_prompt(
                "tenant-val",
                &valid.id,
                RoutePromptRequest {
                    prompt: "hello".to_string(),
                    estimated_tokens: 0,
                    max_latency_ms: None,
                    max_cost_per_1k_micros: None,
                },
            ),
            Err(AiRouterDlpError::Validation(_))
        ));
        Ok(())
    }

    #[test]
    fn test_no_eligible_model_when_constraints_unmet() -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let store = AiRouterDlpStore::open(dir.path())?;
        let profile =
            store.create("tenant-tight", "idem-tight", base_create_request(DlpMode::Redact))?;

        let result = store.route_prompt(
            "tenant-tight",
            &profile.id,
            RoutePromptRequest {
                prompt: "Clean prompt".to_string(),
                estimated_tokens: 500,
                max_latency_ms: Some(10),
                max_cost_per_1k_micros: Some(10),
            },
        );
        assert!(matches!(result, Err(AiRouterDlpError::NoEligibleModel(_))));
        Ok(())
    }
}
