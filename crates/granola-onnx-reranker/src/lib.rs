use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use heed::types::{SerdeJson, Str};
use heed::{Database, Env, EnvOpenOptions, RwTxn, WithoutTls};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub const SCHEMA_VERSION: &str = "20261219_batch9_f43_v1";
pub const EVENT_TYPE: &str = "com.strataiq.r24.native_rust_onnx_cross_encoder_reranker.v1";
pub const EVENT_SOURCE: &str = "granola-onnx-reranker";
pub const MAX_CANDIDATES_LIMIT: usize = 50;
pub const MAX_POOL_THREADS: u32 = 64;
pub const SLA_LATENCY_BUDGET_MS: f64 = 22.0;
pub const CIRCUIT_WINDOW_MS: u64 = 30_000;
pub const CIRCUIT_FAILURE_THRESHOLD: usize = 5;

const DEFAULT_MAP_SIZE: usize = 64 * 1024 * 1024;
const MAX_DBS: u32 = 8;
const DB_MODELS: &str = "models";
const DB_IDEMPOTENCY: &str = "idempotency";
const DB_EVENTS: &str = "events";
const DB_DEGRADED: &str = "degraded";
const DB_META: &str = "meta";
const META_SCHEMA_KEY: &str = "schema_version";

#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum OnnxRerankerError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("circuit open: {0}")]
    CircuitOpen(String),
    #[error("storage error: {0}")]
    Storage(String),
}

impl From<heed::Error> for OnnxRerankerError {
    fn from(err: heed::Error) -> Self {
        Self::Storage(err.to_string())
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct OnnxRerankerModelRecord {
    pub id: String,
    pub tenant_id: String,
    pub model_name: String,
    pub quantization: String,
    pub max_candidates: usize,
    pub pool_threads: u32,
    pub zero_egress_enforced: bool,
    pub r38_fallback_enabled: bool,
    pub latency_budget_ms: f64,
    pub failure_timestamps_ms: Vec<u64>,
    pub circuit_open: bool,
    pub model_sha256: String,
    pub version: u64,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct CreateRerankerModelInput {
    pub id: Option<String>,
    pub model_name: String,
    pub quantization: String,
    pub max_candidates: usize,
    pub pool_threads: u32,
    pub zero_egress_enforced: bool,
    pub r38_fallback_enabled: bool,
    pub latency_budget_ms: f64,
    pub model_artifact_bytes_hex: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct UpdateRerankerModelInput {
    pub expected_version: u64,
    pub model_name: Option<String>,
    pub max_candidates: Option<usize>,
    pub pool_threads: Option<u32>,
    pub r38_fallback_enabled: Option<bool>,
    pub latency_budget_ms: Option<f64>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct RerankCandidate {
    pub doc_id: String,
    pub text: String,
    pub initial_score: f64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct RerankInput {
    pub query: String,
    pub candidates: Vec<RerankCandidate>,
    pub top_n: usize,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct RerankScoredDoc {
    pub doc_id: String,
    pub cross_encoder_score: f64,
    pub initial_score: f64,
    pub rank: usize,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct RerankOutput {
    pub model_id: String,
    pub results: Vec<RerankScoredDoc>,
    pub used_r38_fallback: bool,
    pub circuit_open: bool,
    pub degraded_mode: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct DegradedModeState {
    pub tenant_id: String,
    pub degraded: bool,
    pub reason: Option<String>,
    pub updated_at_ms: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct CloudEventEnvelope {
    pub specversion: String,
    pub id: String,
    pub source: String,
    pub r#type: String,
    pub subject: String,
    pub time_ms: u64,
    pub tenant_id: String,
    pub actor_id: String,
    pub data: serde_json::Value,
}

pub struct OnnxRerankerStore {
    env: Env<WithoutTls>,
    models: Database<'static, Str, SerdeJson<OnnxRerankerModelRecord>>,
    idempotency: Database<'static, Str, Str>,
    events: Database<'static, Str, SerdeJson<CloudEventEnvelope>>,
    degraded: Database<'static, Str, SerdeJson<DegradedModeState>>,
    meta: Database<'static, Str, Str>,
}

impl OnnxRerankerStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, OnnxRerankerError> {
        let dir = path.as_ref();
        fs::create_dir_all(dir)
            .map_err(|e| OnnxRerankerError::Storage(format!("failed to create db dir: {e}")))?;

        // SAFETY: The environment is opened with WithoutTls and owned exclusively
        // by this store instance for its lifetime.
        let mut opts = EnvOpenOptions::new().read_txn_without_tls();
        opts.map_size(DEFAULT_MAP_SIZE).max_dbs(MAX_DBS);
        let env: Env<WithoutTls> = unsafe { opts.open(dir)? };

        let wtxn = env.write_txn()?;
        let heed::CommitOrAbort::Commit((models, idempotency, events, degraded, meta)) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, heed::Error> {
                let models = dbo.create_database(wtxn, Some(DB_MODELS))?;
                let idempotency = dbo.create_database(wtxn, Some(DB_IDEMPOTENCY))?;
                let events = dbo.create_database(wtxn, Some(DB_EVENTS))?;
                let degraded = dbo.create_database(wtxn, Some(DB_DEGRADED))?;
                let meta = dbo.create_database(wtxn, Some(DB_META))?;
                meta.put(wtxn, META_SCHEMA_KEY, SCHEMA_VERSION)?;
                Ok(heed::CommitOrAbort::<_, ()>::Commit((
                    models,
                    idempotency,
                    events,
                    degraded,
                    meta,
                )))
            })
            .map_err(|e| OnnxRerankerError::Storage(format!("lmdb init failed: {e:?}")))?
        else {
            return Err(OnnxRerankerError::Storage("lmdb init aborted".to_string()));
        };

        Ok(Self { env, models, idempotency, events, degraded, meta })
    }

    pub fn schema_version(&self) -> Result<String, OnnxRerankerError> {
        let rtxn = self.env.read_txn()?;
        self.meta
            .get(&rtxn, META_SCHEMA_KEY)?
            .map(ToOwned::to_owned)
            .ok_or_else(|| OnnxRerankerError::Storage("missing schema_version".to_string()))
    }

    pub fn create_model(
        &self,
        tenant_id: &str,
        actor_id: &str,
        idempotency_key: Option<&str>,
        input: CreateRerankerModelInput,
    ) -> Result<(OnnxRerankerModelRecord, bool), OnnxRerankerError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(actor_id, "actor_id")?;
        validate_non_empty(&input.model_name, "model_name")?;
        validate_quantization(&input.quantization)?;
        validate_max_candidates(input.max_candidates)?;
        validate_pool_threads(input.pool_threads)?;
        validate_latency_budget(input.latency_budget_ms)?;

        let artifact_bytes = hex::decode(input.model_artifact_bytes_hex.trim()).map_err(|e| {
            OnnxRerankerError::Validation(format!("invalid model_artifact_bytes_hex: {e}"))
        })?;
        let model_sha256 = sha256_hex(&artifact_bytes);

        let mut wtxn = self.env.write_txn()?;

        if let Some(idem_key) = idempotency_key {
            validate_non_empty(idem_key, "idempotency_key")?;
            let composite_idem = composite_key(tenant_id, idem_key);
            if let Some(existing_id) = self.idempotency.get(&wtxn, &composite_idem)? {
                let model_key = composite_key(tenant_id, existing_id);
                if let Some(existing) = self.models.get(&wtxn, &model_key)? {
                    return Ok((existing, true));
                }
            }
        }

        let id = match input.id {
            Some(ref provided) => {
                validate_non_empty(provided, "id")?;
                provided.clone()
            }
            None => Uuid::new_v4().to_string(),
        };

        let model_key = composite_key(tenant_id, &id);
        if self.models.get(&wtxn, &model_key)?.is_some() {
            return Err(OnnxRerankerError::Conflict(format!(
                "model '{id}' already exists for tenant '{tenant_id}'"
            )));
        }

        let now = now_ms();
        let record = OnnxRerankerModelRecord {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            model_name: input.model_name,
            quantization: input.quantization,
            max_candidates: input.max_candidates,
            pool_threads: input.pool_threads,
            zero_egress_enforced: input.zero_egress_enforced,
            r38_fallback_enabled: input.r38_fallback_enabled,
            latency_budget_ms: input.latency_budget_ms,
            failure_timestamps_ms: Vec::new(),
            circuit_open: false,
            model_sha256,
            version: 1,
            created_at_ms: now,
            updated_at_ms: now,
        };

        self.models.put(&mut wtxn, &model_key, &record)?;
        if let Some(idem_key) = idempotency_key {
            let composite_idem = composite_key(tenant_id, idem_key);
            self.idempotency.put(&mut wtxn, &composite_idem, &id)?;
        }

        self.append_event(
            &mut wtxn,
            tenant_id,
            actor_id,
            &format!("model/{id}"),
            now,
            serde_json::json!({
                "action": "model_created",
                "model_id": record.id,
                "model_name": record.model_name,
                "quantization": record.quantization,
                "model_sha256": record.model_sha256,
                "version": record.version,
            }),
        )?;

        wtxn.commit()?;
        Ok((record, false))
    }

    pub fn get_model(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<OnnxRerankerModelRecord, OnnxRerankerError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(id, "id")?;
        let rtxn = self.env.read_txn()?;
        let key = composite_key(tenant_id, id);
        self.models.get(&rtxn, &key)?.ok_or_else(|| {
            OnnxRerankerError::NotFound(format!("model '{id}' not found for tenant '{tenant_id}'"))
        })
    }

    pub fn list_models(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<OnnxRerankerModelRecord>, OnnxRerankerError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        let rtxn = self.env.read_txn()?;
        let prefix = tenant_prefix(tenant_id);
        let mut results = Vec::new();
        for entry in self.models.prefix_iter(&rtxn, &prefix)? {
            let (_k, v) = entry?;
            results.push(v);
        }
        Ok(results)
    }

    pub fn update_model(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        input: UpdateRerankerModelInput,
    ) -> Result<OnnxRerankerModelRecord, OnnxRerankerError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(actor_id, "actor_id")?;
        validate_non_empty(id, "id")?;

        let mut wtxn = self.env.write_txn()?;
        let key = composite_key(tenant_id, id);
        let mut record = self.models.get(&wtxn, &key)?.ok_or_else(|| {
            OnnxRerankerError::NotFound(format!("model '{id}' not found for tenant '{tenant_id}'"))
        })?;

        if record.version != input.expected_version {
            return Err(OnnxRerankerError::Conflict(format!(
                "version mismatch for model '{id}': expected {}, actual {}",
                input.expected_version, record.version
            )));
        }

        if let Some(name) = input.model_name {
            validate_non_empty(&name, "model_name")?;
            record.model_name = name;
        }
        if let Some(max_candidates) = input.max_candidates {
            validate_max_candidates(max_candidates)?;
            record.max_candidates = max_candidates;
        }
        if let Some(pool_threads) = input.pool_threads {
            validate_pool_threads(pool_threads)?;
            record.pool_threads = pool_threads;
        }
        if let Some(fallback) = input.r38_fallback_enabled {
            record.r38_fallback_enabled = fallback;
        }
        if let Some(latency_budget_ms) = input.latency_budget_ms {
            validate_latency_budget(latency_budget_ms)?;
            record.latency_budget_ms = latency_budget_ms;
        }

        let now = now_ms();
        record.version += 1;
        record.updated_at_ms = now;
        self.models.put(&mut wtxn, &key, &record)?;

        self.append_event(
            &mut wtxn,
            tenant_id,
            actor_id,
            &format!("model/{id}"),
            now,
            serde_json::json!({
                "action": "model_updated",
                "model_id": record.id,
                "version": record.version,
            }),
        )?;

        wtxn.commit()?;
        Ok(record)
    }

    pub fn delete_model(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
    ) -> Result<(), OnnxRerankerError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(actor_id, "actor_id")?;
        validate_non_empty(id, "id")?;

        let mut wtxn = self.env.write_txn()?;
        let key = composite_key(tenant_id, id);
        let existed = self.models.delete(&mut wtxn, &key)?;
        if !existed {
            return Err(OnnxRerankerError::NotFound(format!(
                "model '{id}' not found for tenant '{tenant_id}'"
            )));
        }

        let prefix = tenant_prefix(tenant_id);
        let mut idem_keys_to_delete = Vec::new();
        for entry in self.idempotency.prefix_iter(&wtxn, &prefix)? {
            let (k, v) = entry?;
            if v == id {
                idem_keys_to_delete.push(k.to_string());
            }
        }
        for idem_key in idem_keys_to_delete {
            self.idempotency.delete(&mut wtxn, &idem_key)?;
        }

        let now = now_ms();
        self.append_event(
            &mut wtxn,
            tenant_id,
            actor_id,
            &format!("model/{id}"),
            now,
            serde_json::json!({
                "action": "model_deleted",
                "model_id": id,
            }),
        )?;

        wtxn.commit()?;
        Ok(())
    }

    pub fn rerank(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        input: RerankInput,
    ) -> Result<RerankOutput, OnnxRerankerError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(actor_id, "actor_id")?;
        validate_non_empty(id, "id")?;

        let mut wtxn = self.env.write_txn()?;
        let key = composite_key(tenant_id, id);
        let model = self.models.get(&wtxn, &key)?.ok_or_else(|| {
            OnnxRerankerError::NotFound(format!("model '{id}' not found for tenant '{tenant_id}'"))
        })?;

        if input.candidates.len() > model.max_candidates {
            return Err(OnnxRerankerError::Validation(format!(
                "candidate count {} exceeds model max_candidates {}",
                input.candidates.len(),
                model.max_candidates
            )));
        }

        let degraded_mode =
            self.degraded.get(&wtxn, tenant_id)?.map(|state| state.degraded).unwrap_or(false);

        let now = now_ms();
        let output = if model.circuit_open {
            if !model.r38_fallback_enabled {
                return Err(OnnxRerankerError::CircuitOpen(format!(
                    "circuit breaker is open for model '{id}' and r38 fallback is disabled"
                )));
            }
            let mut results: Vec<RerankScoredDoc> = input
                .candidates
                .iter()
                .map(|c| RerankScoredDoc {
                    doc_id: c.doc_id.clone(),
                    cross_encoder_score: c.initial_score,
                    initial_score: c.initial_score,
                    rank: 0,
                })
                .collect();
            results.sort_by(|a, b| {
                b.initial_score.total_cmp(&a.initial_score).then_with(|| a.doc_id.cmp(&b.doc_id))
            });
            results.truncate(input.top_n);
            for (idx, doc) in results.iter_mut().enumerate() {
                doc.rank = idx + 1;
            }
            RerankOutput {
                model_id: model.id.clone(),
                results,
                used_r38_fallback: true,
                circuit_open: true,
                degraded_mode,
            }
        } else {
            let results = score_candidates(&input, &model.quantization);
            RerankOutput {
                model_id: model.id.clone(),
                results,
                used_r38_fallback: false,
                circuit_open: false,
                degraded_mode,
            }
        };

        self.append_event(
            &mut wtxn,
            tenant_id,
            actor_id,
            &format!("model/{id}"),
            now,
            serde_json::json!({
                "action": "rerank_executed",
                "model_id": model.id,
                "candidate_count": input.candidates.len(),
                "returned_count": output.results.len(),
                "used_r38_fallback": output.used_r38_fallback,
                "circuit_open": output.circuit_open,
                "degraded_mode": output.degraded_mode,
            }),
        )?;

        wtxn.commit()?;
        Ok(output)
    }

    pub fn record_failure(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        now_ms: u64,
    ) -> Result<OnnxRerankerModelRecord, OnnxRerankerError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(actor_id, "actor_id")?;
        validate_non_empty(id, "id")?;

        let mut wtxn = self.env.write_txn()?;
        let key = composite_key(tenant_id, id);
        let mut record = self.models.get(&wtxn, &key)?.ok_or_else(|| {
            OnnxRerankerError::NotFound(format!("model '{id}' not found for tenant '{tenant_id}'"))
        })?;

        let window_start = now_ms.saturating_sub(CIRCUIT_WINDOW_MS);
        record.failure_timestamps_ms.retain(|&ts| ts >= window_start && ts <= now_ms);
        record.failure_timestamps_ms.push(now_ms);

        let tripped_now =
            !record.circuit_open && record.failure_timestamps_ms.len() >= CIRCUIT_FAILURE_THRESHOLD;
        if record.failure_timestamps_ms.len() >= CIRCUIT_FAILURE_THRESHOLD {
            record.circuit_open = true;
        }

        record.version += 1;
        record.updated_at_ms = now_ms;
        self.models.put(&mut wtxn, &key, &record)?;

        self.append_event(
            &mut wtxn,
            tenant_id,
            actor_id,
            &format!("model/{id}"),
            now_ms,
            serde_json::json!({
                "action": if tripped_now { "circuit_opened" } else { "failure_recorded" },
                "model_id": record.id,
                "window_failures": record.failure_timestamps_ms.len(),
                "circuit_open": record.circuit_open,
                "version": record.version,
            }),
        )?;

        wtxn.commit()?;
        Ok(record)
    }

    pub fn set_degraded_mode(
        &self,
        tenant_id: &str,
        actor_id: &str,
        degraded: bool,
        reason: Option<String>,
    ) -> Result<DegradedModeState, OnnxRerankerError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(actor_id, "actor_id")?;

        let now = now_ms();
        let state = DegradedModeState {
            tenant_id: tenant_id.to_string(),
            degraded,
            reason,
            updated_at_ms: now,
        };

        let mut wtxn = self.env.write_txn()?;
        self.degraded.put(&mut wtxn, tenant_id, &state)?;
        self.append_event(
            &mut wtxn,
            tenant_id,
            actor_id,
            &format!("tenant/{tenant_id}/degraded"),
            now,
            serde_json::json!({
                "action": "degraded_mode_updated",
                "degraded": state.degraded,
                "reason": state.reason,
            }),
        )?;
        wtxn.commit()?;
        Ok(state)
    }

    pub fn is_degraded(&self, tenant_id: &str) -> Result<bool, OnnxRerankerError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        let rtxn = self.env.read_txn()?;
        Ok(self.degraded.get(&rtxn, tenant_id)?.map(|state| state.degraded).unwrap_or(false))
    }

    pub fn list_events(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<CloudEventEnvelope>, OnnxRerankerError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        let rtxn = self.env.read_txn()?;
        let prefix = tenant_prefix(tenant_id);
        let mut results = Vec::new();
        for entry in self.events.prefix_iter(&rtxn, &prefix)? {
            let (_k, v) = entry?;
            results.push(v);
        }
        Ok(results)
    }

    fn append_event(
        &self,
        wtxn: &mut RwTxn<'_>,
        tenant_id: &str,
        actor_id: &str,
        subject: &str,
        time_ms: u64,
        data: serde_json::Value,
    ) -> Result<CloudEventEnvelope, OnnxRerankerError> {
        let prefix = tenant_prefix(tenant_id);
        let mut next_seq: u64 = 1;
        if let Some(last) = self.events.prefix_iter(wtxn, &prefix)?.last() {
            let (last_key, _) = last?;
            if let Some(seq_str) = last_key.strip_prefix(&prefix) {
                if let Ok(parsed) = seq_str.parse::<u64>() {
                    next_seq = parsed.saturating_add(1);
                }
            }
        }

        let envelope = CloudEventEnvelope {
            specversion: "1.0".to_string(),
            id: Uuid::new_v4().to_string(),
            source: EVENT_SOURCE.to_string(),
            r#type: EVENT_TYPE.to_string(),
            subject: subject.to_string(),
            time_ms,
            tenant_id: tenant_id.to_string(),
            actor_id: actor_id.to_string(),
            data,
        };

        let event_key = format!("{tenant_id}\0{next_seq:020}");
        self.events.put(wtxn, &event_key, &envelope)?;
        Ok(envelope)
    }
}

fn composite_key(tenant_id: &str, id: &str) -> String {
    format!("{tenant_id}\0{id}")
}

fn tenant_prefix(tenant_id: &str) -> String {
    format!("{tenant_id}\0")
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn validate_non_empty(value: &str, field: &str) -> Result<(), OnnxRerankerError> {
    if value.trim().is_empty() {
        return Err(OnnxRerankerError::Validation(format!("{field} must not be empty")));
    }
    Ok(())
}

fn validate_quantization(quantization: &str) -> Result<(), OnnxRerankerError> {
    match quantization {
        "INT8" | "FP16" | "FP32" => Ok(()),
        other => Err(OnnxRerankerError::Validation(format!(
            "unsupported quantization '{other}', expected INT8, FP16, or FP32"
        ))),
    }
}

fn validate_max_candidates(max_candidates: usize) -> Result<(), OnnxRerankerError> {
    if max_candidates == 0 || max_candidates > MAX_CANDIDATES_LIMIT {
        return Err(OnnxRerankerError::Validation(format!(
            "max_candidates must be in 1..={MAX_CANDIDATES_LIMIT}, got {max_candidates}"
        )));
    }
    Ok(())
}

fn validate_pool_threads(pool_threads: u32) -> Result<(), OnnxRerankerError> {
    if pool_threads == 0 || pool_threads > MAX_POOL_THREADS {
        return Err(OnnxRerankerError::Validation(format!(
            "pool_threads must be in 1..={MAX_POOL_THREADS}, got {pool_threads}"
        )));
    }
    Ok(())
}

fn validate_latency_budget(latency_budget_ms: f64) -> Result<(), OnnxRerankerError> {
    if !latency_budget_ms.is_finite()
        || latency_budget_ms <= 0.0
        || latency_budget_ms >= SLA_LATENCY_BUDGET_MS
    {
        return Err(OnnxRerankerError::Validation(format!(
            "latency_budget_ms must be > 0.0 and < {SLA_LATENCY_BUDGET_MS}, got {latency_budget_ms}"
        )));
    }
    Ok(())
}

fn tokenize(text: &str) -> Vec<String> {
    text.to_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .filter(|tok| !tok.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

fn bigrams(tokens: &[String]) -> HashSet<(String, String)> {
    tokens.windows(2).map(|w| (w[0].clone(), w[1].clone())).collect()
}

fn quantize_score(raw: f64, quantization: &str) -> f64 {
    let clamped = raw.clamp(0.0, 1.0);
    match quantization {
        "INT8" => (clamped * 127.0).round() / 127.0,
        "FP16" => (clamped * 2048.0).round() / 2048.0,
        _ => clamped,
    }
}

fn score_candidates(input: &RerankInput, quantization: &str) -> Vec<RerankScoredDoc> {
    let query_tokens = tokenize(&input.query);
    let query_set: HashSet<&str> = query_tokens.iter().map(String::as_str).collect();
    let query_bigrams = bigrams(&query_tokens);

    let max_initial = input.candidates.iter().map(|c| c.initial_score).fold(0.0_f64, f64::max);
    let min_initial =
        input.candidates.iter().map(|c| c.initial_score).fold(f64::INFINITY, f64::min);
    let range = (max_initial - min_initial).max(0.0);

    let mut scored: Vec<RerankScoredDoc> = input
        .candidates
        .iter()
        .map(|candidate| {
            let doc_tokens = tokenize(&candidate.text);
            let doc_set: HashSet<&str> = doc_tokens.iter().map(String::as_str).collect();
            let doc_bigrams = bigrams(&doc_tokens);

            let unigram_overlap = if query_set.is_empty() {
                0.0
            } else {
                let matches = query_set.intersection(&doc_set).count();
                matches as f64 / query_set.len() as f64
            };

            let bigram_overlap = if query_bigrams.is_empty() {
                0.0
            } else {
                let matches = query_bigrams.intersection(&doc_bigrams).count();
                matches as f64 / query_bigrams.len() as f64
            };

            let proximity_score = if query_tokens.len() >= 2 && !doc_tokens.is_empty() {
                let mut best_span: Option<usize> = None;
                for (i, tok) in doc_tokens.iter().enumerate() {
                    if !query_set.contains(tok.as_str()) {
                        continue;
                    }
                    let mut seen: HashSet<&str> = HashSet::new();
                    seen.insert(tok.as_str());
                    for (j, next_tok) in doc_tokens.iter().enumerate().skip(i + 1) {
                        if query_set.contains(next_tok.as_str()) {
                            seen.insert(next_tok.as_str());
                            if seen.len() == query_set.len() {
                                let span = j - i + 1;
                                best_span = Some(best_span.map_or(span, |b| b.min(span)));
                                break;
                            }
                        }
                    }
                }
                match best_span {
                    Some(span) => (query_set.len() as f64 / span as f64).clamp(0.0, 1.0),
                    None => 0.0,
                }
            } else {
                unigram_overlap
            };

            let norm_initial = if range > f64::EPSILON {
                ((candidate.initial_score - min_initial) / range).clamp(0.0, 1.0)
            } else {
                candidate.initial_score.clamp(0.0, 1.0)
            };

            let raw_score = 0.45 * unigram_overlap
                + 0.25 * bigram_overlap
                + 0.15 * proximity_score
                + 0.15 * norm_initial;
            let cross_encoder_score = quantize_score(raw_score, quantization);

            RerankScoredDoc {
                doc_id: candidate.doc_id.clone(),
                cross_encoder_score,
                initial_score: candidate.initial_score,
                rank: 0,
            }
        })
        .collect();

    scored.sort_by(|a, b| {
        b.cross_encoder_score
            .total_cmp(&a.cross_encoder_score)
            .then_with(|| b.initial_score.total_cmp(&a.initial_score))
            .then_with(|| a.doc_id.cmp(&b.doc_id))
    });
    scored.truncate(input.top_n);
    for (idx, doc) in scored.iter_mut().enumerate() {
        doc.rank = idx + 1;
    }
    scored
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn sample_input(id: Option<&str>, max_candidates: usize) -> CreateRerankerModelInput {
        CreateRerankerModelInput {
            id: id.map(ToOwned::to_owned),
            model_name: "bge-reranker-v2-m3".to_string(),
            quantization: "INT8".to_string(),
            max_candidates,
            pool_threads: 4,
            zero_egress_enforced: true,
            r38_fallback_enabled: true,
            latency_budget_ms: 18.5,
            model_artifact_bytes_hex: hex::encode(b"onnx-model-weights-v1"),
        }
    }

    fn open_temp_store() -> (TempDir, OnnxRerankerStore) {
        let dir = TempDir::new().expect("tempdir");
        let store = OnnxRerankerStore::open(dir.path()).expect("open store");
        (dir, store)
    }

    #[test]
    fn crud_and_reopen_persistence() {
        let dir = TempDir::new().expect("tempdir");
        let model_id;
        let expected_sha = sha256_hex(b"onnx-model-weights-v1");

        {
            let store = OnnxRerankerStore::open(dir.path()).expect("open");
            assert_eq!(store.schema_version().expect("schema"), SCHEMA_VERSION);

            let (created, replayed) = store
                .create_model("tenant-a", "actor-1", None, sample_input(None, 25))
                .expect("create");
            assert!(!replayed);
            assert_eq!(created.version, 1);
            assert_eq!(created.model_sha256, expected_sha);
            model_id = created.id.clone();

            let listed = store.list_models("tenant-a").expect("list");
            assert_eq!(listed.len(), 1);

            let updated = store
                .update_model(
                    "tenant-a",
                    "actor-1",
                    &model_id,
                    UpdateRerankerModelInput {
                        expected_version: 1,
                        model_name: Some("bge-reranker-v2-int8".to_string()),
                        max_candidates: Some(50),
                        pool_threads: Some(8),
                        r38_fallback_enabled: Some(false),
                        latency_budget_ms: Some(15.0),
                    },
                )
                .expect("update");
            assert_eq!(updated.version, 2);
            assert_eq!(updated.max_candidates, 50);
            assert_eq!(updated.pool_threads, 8);
            assert!(!updated.r38_fallback_enabled);
        }

        let reopened = OnnxRerankerStore::open(dir.path()).expect("reopen");
        let fetched = reopened.get_model("tenant-a", &model_id).expect("get");
        assert_eq!(fetched.model_name, "bge-reranker-v2-int8");
        assert_eq!(fetched.version, 2);
        assert_eq!(fetched.model_sha256, expected_sha);
        assert_eq!(reopened.list_events("tenant-a").expect("events").len(), 2);
    }

    #[test]
    fn validation_rejects_invalid_model_parameters() {
        let (_dir, store) = open_temp_store();

        let mut bad_quant = sample_input(None, 10);
        bad_quant.quantization = "INT4".to_string();
        assert!(matches!(
            store.create_model("t1", "a1", None, bad_quant),
            Err(OnnxRerankerError::Validation(_))
        ));

        let bad_cap = sample_input(None, 51);
        assert!(matches!(
            store.create_model("t1", "a1", None, bad_cap),
            Err(OnnxRerankerError::Validation(_))
        ));

        let mut bad_threads = sample_input(None, 10);
        bad_threads.pool_threads = 65;
        assert!(matches!(
            store.create_model("t1", "a1", None, bad_threads),
            Err(OnnxRerankerError::Validation(_))
        ));

        let mut bad_latency = sample_input(None, 10);
        bad_latency.latency_budget_ms = 22.0;
        assert!(matches!(
            store.create_model("t1", "a1", None, bad_latency),
            Err(OnnxRerankerError::Validation(_))
        ));

        let mut bad_hex = sample_input(None, 10);
        bad_hex.model_artifact_bytes_hex = "not-valid-hex!".to_string();
        assert!(matches!(
            store.create_model("t1", "a1", None, bad_hex),
            Err(OnnxRerankerError::Validation(_))
        ));
    }

    #[test]
    fn top_50_cap_validation_on_rerank() {
        let (_dir, store) = open_temp_store();
        let (model, _) = store
            .create_model("tenant-a", "actor-1", None, sample_input(Some("m50"), 50))
            .expect("create");

        let candidates: Vec<RerankCandidate> = (0..51)
            .map(|i| RerankCandidate {
                doc_id: format!("doc-{i}"),
                text: "rust onnx reranker inference".to_string(),
                initial_score: 0.5,
            })
            .collect();

        let err = store
            .rerank(
                "tenant-a",
                "actor-1",
                &model.id,
                RerankInput { query: "rust onnx".to_string(), candidates, top_n: 10 },
            )
            .expect_err("should reject 51 candidates");

        assert!(matches!(err, OnnxRerankerError::Validation(_)));
    }

    #[test]
    fn cross_encoder_reranking_promotes_exact_bigram_and_proximity() {
        let (_dir, store) = open_temp_store();
        let (model, _) = store
            .create_model("tenant-a", "actor-1", None, sample_input(Some("ce-1"), 20))
            .expect("create");

        let out = store
            .rerank(
                "tenant-a",
                "actor-1",
                &model.id,
                RerankInput {
                    query: "zero egress onnx".to_string(),
                    candidates: vec![
                        RerankCandidate {
                            doc_id: "d-initial-high".to_string(),
                            text: "unrelated document about weather forecasts".to_string(),
                            initial_score: 0.99,
                        },
                        RerankCandidate {
                            doc_id: "d-partial".to_string(),
                            text: "onnx runtime with several unrelated words and egress"
                                .to_string(),
                            initial_score: 0.60,
                        },
                        RerankCandidate {
                            doc_id: "d-best".to_string(),
                            text: "native zero egress onnx cross encoder reranker".to_string(),
                            initial_score: 0.30,
                        },
                    ],
                    top_n: 3,
                },
            )
            .expect("rerank");

        assert!(!out.used_r38_fallback);
        assert!(!out.circuit_open);
        assert_eq!(out.results.len(), 3);
        assert_eq!(out.results[0].doc_id, "d-best");
        assert_eq!(out.results[0].rank, 1);
        assert_eq!(out.results[1].doc_id, "d-partial");
        assert_eq!(out.results[1].rank, 2);
        assert_eq!(out.results[2].doc_id, "d-initial-high");
        assert_eq!(out.results[2].rank, 3);
        assert!(out.results[0].cross_encoder_score > out.results[1].cross_encoder_score);
        assert!(out.results[1].cross_encoder_score > out.results[2].cross_encoder_score);
    }

    #[test]
    fn circuit_breaker_trips_at_5_failures_in_30s_and_uses_r38_fallback() {
        let (_dir, store) = open_temp_store();
        let (model, _) = store
            .create_model("tenant-a", "actor-1", None, sample_input(Some("cb-fb"), 10))
            .expect("create");

        for i in 0..4 {
            let rec = store
                .record_failure("tenant-a", "actor-1", &model.id, 100_000 + i * 1_000)
                .expect("record failure");
            assert!(!rec.circuit_open);
        }

        let tripped =
            store.record_failure("tenant-a", "actor-1", &model.id, 129_000).expect("trip circuit");
        assert!(tripped.circuit_open);
        assert_eq!(tripped.failure_timestamps_ms.len(), 5);

        let out = store
            .rerank(
                "tenant-a",
                "actor-1",
                &model.id,
                RerankInput {
                    query: "zero egress".to_string(),
                    candidates: vec![
                        RerankCandidate {
                            doc_id: "doc-low".to_string(),
                            text: "zero egress".to_string(),
                            initial_score: 0.2,
                        },
                        RerankCandidate {
                            doc_id: "doc-high".to_string(),
                            text: "fallback winner".to_string(),
                            initial_score: 0.9,
                        },
                    ],
                    top_n: 2,
                },
            )
            .expect("fallback succeeds");
        assert!(out.used_r38_fallback);
        assert!(out.circuit_open);
        assert_eq!(out.results[0].doc_id, "doc-high");
    }

    #[test]
    fn circuit_breaker_returns_error_when_fallback_disabled() {
        let (_dir, store) = open_temp_store();
        let mut input = sample_input(Some("cb-err"), 10);
        input.r38_fallback_enabled = false;
        let (model, _) = store.create_model("tenant-a", "actor-1", None, input).expect("create");

        for i in 0..5 {
            store
                .record_failure("tenant-a", "actor-1", &model.id, 50_000 + i * 500)
                .expect("record failure");
        }

        let err = store
            .rerank(
                "tenant-a",
                "actor-1",
                &model.id,
                RerankInput {
                    query: "test".to_string(),
                    candidates: vec![RerankCandidate {
                        doc_id: "d1".to_string(),
                        text: "test".to_string(),
                        initial_score: 0.5,
                    }],
                    top_n: 1,
                },
            )
            .expect_err("should return CircuitOpen");

        assert!(matches!(err, OnnxRerankerError::CircuitOpen(_)));
    }

    #[test]
    fn circuit_breaker_sliding_window_prunes_stale_failures() {
        let (_dir, store) = open_temp_store();
        let (model, _) = store
            .create_model("tenant-a", "actor-1", None, sample_input(Some("cb-win"), 10))
            .expect("create");

        for i in 0..4 {
            store
                .record_failure("tenant-a", "actor-1", &model.id, 10_000 + i * 1_000)
                .expect("failure");
        }

        // Advance well beyond 30_000 ms so earlier failures expire.
        let rec = store
            .record_failure("tenant-a", "actor-1", &model.id, 50_000)
            .expect("failure after window");
        assert!(!rec.circuit_open);
        assert_eq!(rec.failure_timestamps_ms, vec![50_000]);
    }

    #[test]
    fn idempotency_replay_returns_existing_record() {
        let (_dir, store) = open_temp_store();
        let (first, replayed_first) = store
            .create_model("tenant-a", "actor-1", Some("idem-create-1"), sample_input(None, 20))
            .expect("first create");
        assert!(!replayed_first);

        let (second, replayed_second) = store
            .create_model("tenant-a", "actor-1", Some("idem-create-1"), sample_input(None, 40))
            .expect("replay create");
        assert!(replayed_second);
        assert_eq!(first.id, second.id);
        assert_eq!(second.max_candidates, 20);
        assert_eq!(store.list_models("tenant-a").expect("list").len(), 1);
    }

    #[test]
    fn optimistic_locking_returns_conflict_on_stale_version() {
        let (_dir, store) = open_temp_store();
        let (model, _) = store
            .create_model("tenant-a", "actor-1", None, sample_input(Some("lock"), 20))
            .expect("create");

        let updated = store
            .update_model(
                "tenant-a",
                "actor-1",
                &model.id,
                UpdateRerankerModelInput {
                    expected_version: 1,
                    model_name: Some("updated-name".to_string()),
                    max_candidates: None,
                    pool_threads: None,
                    r38_fallback_enabled: None,
                    latency_budget_ms: None,
                },
            )
            .expect("update v1 -> v2");
        assert_eq!(updated.version, 2);

        let err = store
            .update_model(
                "tenant-a",
                "actor-1",
                &model.id,
                UpdateRerankerModelInput {
                    expected_version: 1,
                    model_name: Some("stale-write".to_string()),
                    max_candidates: None,
                    pool_threads: None,
                    r38_fallback_enabled: None,
                    latency_budget_ms: None,
                },
            )
            .expect_err("stale version should conflict");

        assert!(matches!(err, OnnxRerankerError::Conflict(_)));
    }

    #[test]
    fn cross_tenant_isolation_holds_for_models_and_events() {
        let (_dir, store) = open_temp_store();
        let (m_a, _) = store
            .create_model(
                "tenant-a",
                "actor-a",
                Some("same-key"),
                sample_input(Some("shared-id"), 20),
            )
            .expect("create tenant-a");
        let (m_b, replayed_b) = store
            .create_model(
                "tenant-b",
                "actor-b",
                Some("same-key"),
                sample_input(Some("shared-id"), 30),
            )
            .expect("create tenant-b");

        assert!(!replayed_b);
        assert_eq!(m_a.max_candidates, 20);
        assert_eq!(m_b.max_candidates, 30);

        assert_eq!(store.list_models("tenant-a").expect("list a").len(), 1);
        assert_eq!(store.list_models("tenant-b").expect("list b").len(), 1);
        assert_eq!(store.get_model("tenant-b", &m_b.id).expect("get b").max_candidates, 30);
        assert!(matches!(
            store.get_model("tenant-c", "shared-id"),
            Err(OnnxRerankerError::NotFound(_))
        ));
        assert_eq!(store.list_events("tenant-a").expect("events a").len(), 1);
        assert_eq!(store.list_events("tenant-b").expect("events b").len(), 1);
    }

    #[test]
    fn delete_cascades_idempotency_prevents_resurrection_and_preserves_events() {
        let (_dir, store) = open_temp_store();
        let (created, _) = store
            .create_model(
                "tenant-a",
                "actor-1",
                Some("idem-del-1"),
                sample_input(Some("to-delete"), 20),
            )
            .expect("create");

        store.delete_model("tenant-a", "actor-1", &created.id).expect("delete");

        assert!(matches!(
            store.get_model("tenant-a", &created.id),
            Err(OnnxRerankerError::NotFound(_))
        ));
        assert!(matches!(
            store.delete_model("tenant-a", "actor-1", &created.id),
            Err(OnnxRerankerError::NotFound(_))
        ));

        let events = store.list_events("tenant-a").expect("events survive delete");
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].r#type, EVENT_TYPE);
        assert_eq!(events[0].data["action"], "model_created");
        assert_eq!(events[1].data["action"], "model_deleted");

        // Idempotency key was cascaded, so reusing it creates a fresh record.
        let (recreated, replayed) = store
            .create_model("tenant-a", "actor-1", Some("idem-del-1"), sample_input(None, 25))
            .expect("create after delete");
        assert!(!replayed);
        assert_ne!(recreated.id, created.id);
    }

    #[test]
    fn degraded_mode_persists_and_surfaces_in_rerank_output() {
        let (_dir, store) = open_temp_store();
        assert!(!store.is_degraded("tenant-a").expect("default false"));

        let (model, _) = store
            .create_model("tenant-a", "actor-1", None, sample_input(Some("deg-m"), 10))
            .expect("create");

        let state = store
            .set_degraded_mode("tenant-a", "actor-1", true, Some("gpu thermal".to_string()))
            .expect("set degraded");
        assert!(state.degraded);
        assert_eq!(state.reason.as_deref(), Some("gpu thermal"));
        assert!(store.is_degraded("tenant-a").expect("is degraded"));
        assert!(!store.is_degraded("tenant-b").expect("other tenant isolated"));

        let out = store
            .rerank(
                "tenant-a",
                "actor-1",
                &model.id,
                RerankInput {
                    query: "onnx".to_string(),
                    candidates: vec![RerankCandidate {
                        doc_id: "d1".to_string(),
                        text: "onnx reranker".to_string(),
                        initial_score: 0.7,
                    }],
                    top_n: 1,
                },
            )
            .expect("rerank in degraded mode");
        assert!(out.degraded_mode);

        let cleared =
            store.set_degraded_mode("tenant-a", "actor-1", false, None).expect("clear degraded");
        assert!(!cleared.degraded);
        assert!(!store.is_degraded("tenant-a").expect("cleared"));
    }
}
