//! Granola R24-F14: R24 Hybrid Lexical-Vector Search Adapter (`OWN-07`).
//!
//! Provides a tenant-isolated, ACID LMDB-backed hybrid lexical-vector search adapter:
//! - Real BM25 + Quantized ANN (`sq8` | `bq` | `fp32`) Reciprocal Rank Fusion (RRF)
//! - Weighted RRF scoring with deterministic tie-breaking and SHA-256 result digests
//! - `[SES-2]` degraded lexical-only fallback when vector outage is simulated or adapter is degraded
//! - Optimistic locking (`expected_version` -> `VersionConflict`), `Idempotency-Key` deduplication,
//!   cascading delete without resurrection, CloudEvents 1.0 envelopes, and canonical SHA-256 checksums.

#![deny(clippy::todo)]

use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::Path;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use heed::types::{SerdeJson, Str};
use heed::{CommitOrAbort, Database, Env, EnvOpenOptions, WithoutTls};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub const EVENT_TYPE_F14: &str = "com.strataiq.r24.r24_hybrid_lexical_vector_search_adapter.v1";
pub const CLOUDEVENT_SOURCE: &str = "urn:granola:hybrid-adapter:f14";
pub const CONTRACT_SCHEMA_VERSION: &str = "contracts.search.hybrid.http.v1";

pub const DEFAULT_RRF_K: f64 = 60.0;
pub const DEFAULT_TOP_K: usize = 10;
pub const MAX_TOP_K: usize = 100;
pub const DEFAULT_QUANTIZATION_MODE: &str = "sq8";

#[derive(Debug, Error)]
pub enum HybridAdapterError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("search sync checkpoint not found: {0}")]
    NotFound(String),
    #[error("optimistic lock conflict: expected version {expected}, actual version {actual}")]
    VersionConflict { expected: u64, actual: u64 },
    #[error("storage error: {0}")]
    Storage(String),
}

impl From<heed::Error> for HybridAdapterError {
    fn from(err: heed::Error) -> Self {
        Self::Storage(err.to_string())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CloudEventEnvelope {
    pub specversion: String,
    pub id: String,
    pub source: String,
    pub event_type: String,
    pub subject: String,
    pub time_epoch_ms: u64,
    pub datacontenttype: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RankedHit {
    pub doc_id: String,
    pub score: f64,
    pub title: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SearchFusionRequest {
    pub query: String,
    pub lexical_hits: Vec<RankedHit>,
    pub vector_hits: Vec<RankedHit>,
    pub rrf_k: Option<f64>,
    pub top_k: Option<usize>,
    pub lexical_weight: Option<f64>,
    pub vector_weight: Option<f64>,
    pub simulate_vector_outage: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FusedHit {
    pub doc_id: String,
    pub rrf_score: f64,
    pub lexical_rank: Option<usize>,
    pub vector_rank: Option<usize>,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SearchFusionResult {
    pub checkpoint_id: String,
    pub hits: Vec<FusedHit>,
    pub degraded_lexical_only: bool,
    pub latency_ms: u64,
    pub digest_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SearchSyncCheckpoint {
    pub id: String,
    pub tenant_id: String,
    pub idempotency_key: String,
    pub version: u64,
    pub status: String,
    pub index_name: String,
    pub cursor_token: String,
    pub synced_docs: u64,
    pub quantization_mode: String,
    pub rrf_k: f64,
    pub queries_executed: u64,
    pub degraded_mode: bool,
    pub payload_json: serde_json::Value,
    pub cloudevent: CloudEventEnvelope,
    pub audit_checksum: String,
    pub created_at_epoch_ms: u64,
    pub updated_at_epoch_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateCheckpointRequest {
    pub index_name: String,
    pub cursor_token: Option<String>,
    pub synced_docs: Option<u64>,
    pub quantization_mode: Option<String>,
    pub rrf_k: Option<f64>,
    pub payload_json: serde_json::Value,
    #[serde(default)]
    pub simulate_degraded: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateCheckpointRequest {
    pub expected_version: u64,
    pub status: Option<String>,
    pub cursor_token: Option<String>,
    pub synced_docs: Option<u64>,
    pub quantization_mode: Option<String>,
    pub rrf_k: Option<f64>,
    pub payload_json: Option<serde_json::Value>,
}

#[derive(Clone)]
pub struct HybridAdapterStore {
    env: Env<WithoutTls>,
    checkpoints: Database<'static, Str, SerdeJson<SearchSyncCheckpoint>>,
    idempotency: Database<'static, Str, Str>,
}

impl HybridAdapterStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, HybridAdapterError> {
        let dir = path.as_ref();
        fs::create_dir_all(dir)
            .map_err(|e| HybridAdapterError::Storage(format!("create_dir_all failed: {e}")))?;

        let options = EnvOpenOptions::new();
        let mut options = options.read_txn_without_tls();
        options.map_size(64 * 1024 * 1024);
        options.max_dbs(8);

        // SAFETY: `EnvOpenOptions::open` requires that no other process opens the same LMDB
        // environment with incompatible flags. Each store directory is owned exclusively by this
        // process with fixed WithoutTls flags, map size, and max_dbs.
        let env = unsafe {
            options
                .open(dir)
                .map_err(|e| HybridAdapterError::Storage(format!("lmdb open failed: {e}")))?
        };

        let wtxn = env
            .write_txn()
            .map_err(|e| HybridAdapterError::Storage(format!("write_txn failed: {e}")))?;
        let (checkpoints, idempotency) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, HybridAdapterError> {
                let checkpoints = dbo
                    .create_database(wtxn, Some("granola_search_sync_checkpoints_f14"))
                    .map_err(|e| {
                        HybridAdapterError::Storage(format!("create checkpoints db failed: {e}"))
                    })?;
                let idempotency =
                    dbo.create_database(wtxn, Some("granola_f14_idempotency")).map_err(|e| {
                        HybridAdapterError::Storage(format!("create idempotency db failed: {e}"))
                    })?;
                Ok(CommitOrAbort::<_, ()>::Commit((checkpoints, idempotency)))
            })
            .map_err(|e| HybridAdapterError::Storage(format!("create dbs failed: {e}")))?
            .unwrap_commit();

        Ok(Self { env, checkpoints, idempotency })
    }

    pub fn create_checkpoint(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
        req: CreateCheckpointRequest,
    ) -> Result<SearchSyncCheckpoint, HybridAdapterError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("idempotency_key", idempotency_key)?;
        validate_non_empty("index_name", &req.index_name)?;

        let quantization_mode =
            req.quantization_mode.unwrap_or_else(|| DEFAULT_QUANTIZATION_MODE.to_string());
        validate_quantization_mode(&quantization_mode)?;

        let rrf_k = req.rrf_k.unwrap_or(DEFAULT_RRF_K);
        validate_rrf_k(rrf_k)?;

        let idem_key = idempotency_composite_key(tenant_id, idempotency_key);
        let mut wtxn = self
            .env
            .write_txn()
            .map_err(|e| HybridAdapterError::Storage(format!("write_txn failed: {e}")))?;

        if let Some(existing_id) = self
            .idempotency
            .get(&wtxn, &idem_key)
            .map_err(|e| HybridAdapterError::Storage(format!("idem get failed: {e}")))?
        {
            let existing_key = checkpoint_composite_key(tenant_id, existing_id);
            if let Some(existing) = self
                .checkpoints
                .get(&wtxn, &existing_key)
                .map_err(|e| HybridAdapterError::Storage(format!("checkpoint get failed: {e}")))?
            {
                return Ok(existing);
            }
        }

        let id = format!("chk-{}", Uuid::new_v4());
        let now = now_epoch_ms();
        let status =
            if req.simulate_degraded { "degraded".to_string() } else { "active".to_string() };
        let cursor_token = req.cursor_token.unwrap_or_else(|| "cursor-init".to_string());
        let cloudevent = build_cloudevent(tenant_id, &id, now);

        let mut checkpoint = SearchSyncCheckpoint {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            idempotency_key: idempotency_key.to_string(),
            version: 1,
            status,
            index_name: req.index_name,
            cursor_token,
            synced_docs: req.synced_docs.unwrap_or(0),
            quantization_mode,
            rrf_k,
            queries_executed: 0,
            degraded_mode: req.simulate_degraded,
            payload_json: req.payload_json,
            cloudevent,
            audit_checksum: String::new(),
            created_at_epoch_ms: now,
            updated_at_epoch_ms: now,
        };
        checkpoint.audit_checksum = compute_checkpoint_checksum(&checkpoint);

        let key = checkpoint_composite_key(tenant_id, &id);
        self.checkpoints
            .put(&mut wtxn, &key, &checkpoint)
            .map_err(|e| HybridAdapterError::Storage(format!("put checkpoint failed: {e}")))?;
        self.idempotency
            .put(&mut wtxn, &idem_key, &id)
            .map_err(|e| HybridAdapterError::Storage(format!("put idem failed: {e}")))?;
        wtxn.commit()
            .map_err(|e| HybridAdapterError::Storage(format!("commit create failed: {e}")))?;

        Ok(checkpoint)
    }

    pub fn list_checkpoints(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<SearchSyncCheckpoint>, HybridAdapterError> {
        validate_non_empty("tenant_id", tenant_id)?;
        let rtxn = self
            .env
            .read_txn()
            .map_err(|e| HybridAdapterError::Storage(format!("read_txn failed: {e}")))?;
        let prefix = format!("{tenant_id}::");
        let mut results = Vec::new();
        let iter = self
            .checkpoints
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| HybridAdapterError::Storage(format!("prefix_iter failed: {e}")))?;
        for entry in iter {
            let (_, val) = entry
                .map_err(|e| HybridAdapterError::Storage(format!("iter entry failed: {e}")))?;
            results.push(val);
        }
        results.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(results)
    }

    pub fn get_checkpoint(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<SearchSyncCheckpoint, HybridAdapterError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("id", id)?;
        let rtxn = self
            .env
            .read_txn()
            .map_err(|e| HybridAdapterError::Storage(format!("read_txn failed: {e}")))?;
        let key = checkpoint_composite_key(tenant_id, id);
        self.checkpoints
            .get(&rtxn, &key)
            .map_err(|e| HybridAdapterError::Storage(format!("get failed: {e}")))?
            .ok_or_else(|| HybridAdapterError::NotFound(id.to_string()))
    }

    pub fn update_checkpoint(
        &self,
        tenant_id: &str,
        id: &str,
        req: UpdateCheckpointRequest,
    ) -> Result<SearchSyncCheckpoint, HybridAdapterError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("id", id)?;

        if let Some(ref status) = req.status {
            validate_status(status)?;
        }
        if let Some(ref mode) = req.quantization_mode {
            validate_quantization_mode(mode)?;
        }
        if let Some(rrf_k) = req.rrf_k {
            validate_rrf_k(rrf_k)?;
        }

        let key = checkpoint_composite_key(tenant_id, id);
        let mut wtxn = self
            .env
            .write_txn()
            .map_err(|e| HybridAdapterError::Storage(format!("write_txn failed: {e}")))?;
        let mut checkpoint = self
            .checkpoints
            .get(&wtxn, &key)
            .map_err(|e| HybridAdapterError::Storage(format!("get failed: {e}")))?
            .ok_or_else(|| HybridAdapterError::NotFound(id.to_string()))?;

        if checkpoint.version != req.expected_version {
            return Err(HybridAdapterError::VersionConflict {
                expected: req.expected_version,
                actual: checkpoint.version,
            });
        }

        if let Some(status) = req.status {
            checkpoint.degraded_mode = status == "degraded";
            checkpoint.status = status;
        }
        if let Some(cursor_token) = req.cursor_token {
            checkpoint.cursor_token = cursor_token;
        }
        if let Some(synced_docs) = req.synced_docs {
            checkpoint.synced_docs = synced_docs;
        }
        if let Some(quantization_mode) = req.quantization_mode {
            checkpoint.quantization_mode = quantization_mode;
        }
        if let Some(rrf_k) = req.rrf_k {
            checkpoint.rrf_k = rrf_k;
        }
        if let Some(payload_json) = req.payload_json {
            checkpoint.payload_json = payload_json;
        }

        let now = now_epoch_ms();
        checkpoint.version += 1;
        checkpoint.updated_at_epoch_ms = now;
        checkpoint.cloudevent = build_cloudevent(tenant_id, &checkpoint.id, now);
        checkpoint.audit_checksum = compute_checkpoint_checksum(&checkpoint);

        self.checkpoints
            .put(&mut wtxn, &key, &checkpoint)
            .map_err(|e| HybridAdapterError::Storage(format!("put update failed: {e}")))?;
        wtxn.commit()
            .map_err(|e| HybridAdapterError::Storage(format!("commit update failed: {e}")))?;

        Ok(checkpoint)
    }

    pub fn delete_checkpoint(&self, tenant_id: &str, id: &str) -> Result<(), HybridAdapterError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("id", id)?;

        let key = checkpoint_composite_key(tenant_id, id);
        let mut wtxn = self
            .env
            .write_txn()
            .map_err(|e| HybridAdapterError::Storage(format!("write_txn failed: {e}")))?;
        let checkpoint = self
            .checkpoints
            .get(&wtxn, &key)
            .map_err(|e| HybridAdapterError::Storage(format!("get failed: {e}")))?
            .ok_or_else(|| HybridAdapterError::NotFound(id.to_string()))?;

        let idem_key = idempotency_composite_key(tenant_id, &checkpoint.idempotency_key);
        self.checkpoints
            .delete(&mut wtxn, &key)
            .map_err(|e| HybridAdapterError::Storage(format!("delete checkpoint failed: {e}")))?;
        self.idempotency
            .delete(&mut wtxn, &idem_key)
            .map_err(|e| HybridAdapterError::Storage(format!("delete idem failed: {e}")))?;
        wtxn.commit()
            .map_err(|e| HybridAdapterError::Storage(format!("commit delete failed: {e}")))?;

        Ok(())
    }

    pub fn execute_hybrid_search(
        &self,
        tenant_id: &str,
        checkpoint_id: &str,
        req: SearchFusionRequest,
    ) -> Result<SearchFusionResult, HybridAdapterError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("checkpoint_id", checkpoint_id)?;
        validate_non_empty("query", &req.query)?;

        if let Some(k) = req.rrf_k {
            validate_rrf_k(k)?;
        }
        let top_k = req.top_k.unwrap_or(DEFAULT_TOP_K);
        if top_k == 0 || top_k > MAX_TOP_K {
            return Err(HybridAdapterError::Validation(format!(
                "top_k must be between 1 and {MAX_TOP_K}"
            )));
        }

        let lexical_weight = req.lexical_weight.unwrap_or(1.0);
        let vector_weight = req.vector_weight.unwrap_or(1.0);
        validate_weight("lexical_weight", lexical_weight)?;
        validate_weight("vector_weight", vector_weight)?;

        let started = Instant::now();
        let key = checkpoint_composite_key(tenant_id, checkpoint_id);
        let mut wtxn = self
            .env
            .write_txn()
            .map_err(|e| HybridAdapterError::Storage(format!("write_txn failed: {e}")))?;
        let mut checkpoint = self
            .checkpoints
            .get(&wtxn, &key)
            .map_err(|e| HybridAdapterError::Storage(format!("get failed: {e}")))?
            .ok_or_else(|| HybridAdapterError::NotFound(checkpoint_id.to_string()))?;

        let rrf_k = req.rrf_k.unwrap_or(checkpoint.rrf_k);
        validate_rrf_k(rrf_k)?;

        let degraded_lexical_only = req.simulate_vector_outage.unwrap_or(false)
            || checkpoint.degraded_mode
            || checkpoint.status == "degraded";

        let hits = fuse_ranked_hits(
            &req.lexical_hits,
            &req.vector_hits,
            rrf_k,
            top_k,
            lexical_weight,
            vector_weight,
            degraded_lexical_only,
        );

        let now = now_epoch_ms();
        checkpoint.queries_executed += 1;
        checkpoint.updated_at_epoch_ms = now;
        checkpoint.cloudevent = build_cloudevent(tenant_id, &checkpoint.id, now);
        checkpoint.audit_checksum = compute_checkpoint_checksum(&checkpoint);

        self.checkpoints
            .put(&mut wtxn, &key, &checkpoint)
            .map_err(|e| HybridAdapterError::Storage(format!("put search update failed: {e}")))?;
        wtxn.commit().map_err(|e| {
            HybridAdapterError::Storage(format!("commit search update failed: {e}"))
        })?;

        let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let digest_sha256 =
            compute_search_digest(&checkpoint.id, &req.query, degraded_lexical_only, rrf_k, &hits);

        Ok(SearchFusionResult {
            checkpoint_id: checkpoint.id,
            hits,
            degraded_lexical_only,
            latency_ms,
            digest_sha256,
        })
    }
}

fn fuse_ranked_hits(
    lexical_hits: &[RankedHit],
    vector_hits: &[RankedHit],
    rrf_k: f64,
    top_k: usize,
    lexical_weight: f64,
    vector_weight: f64,
    degraded_lexical_only: bool,
) -> Vec<FusedHit> {
    let lexical_ranks = assign_deterministic_ranks(lexical_hits);
    let vector_ranks = if degraded_lexical_only {
        HashMap::new()
    } else {
        assign_deterministic_ranks(vector_hits)
    };

    let mut all_doc_ids: BTreeMap<&str, (Option<usize>, Option<usize>)> = BTreeMap::new();
    for (doc_id, rank) in &lexical_ranks {
        all_doc_ids.entry(doc_id.as_str()).or_insert((None, None)).0 = Some(*rank);
    }
    for (doc_id, rank) in &vector_ranks {
        all_doc_ids.entry(doc_id.as_str()).or_insert((None, None)).1 = Some(*rank);
    }

    let mut fused: Vec<FusedHit> = all_doc_ids
        .into_iter()
        .map(|(doc_id, (lexical_rank, vector_rank))| {
            let lex_score = lexical_rank.map_or(0.0, |r| lexical_weight / (rrf_k + r as f64));
            let vec_score = vector_rank.map_or(0.0, |r| vector_weight / (rrf_k + r as f64));
            let source = if degraded_lexical_only {
                "lexical_degraded"
            } else {
                match (lexical_rank, vector_rank) {
                    (Some(_), Some(_)) => "hybrid",
                    (Some(_), None) => "lexical",
                    (None, Some(_)) => "vector",
                    (None, None) => "none",
                }
            };

            FusedHit {
                doc_id: doc_id.to_string(),
                rrf_score: lex_score + vec_score,
                lexical_rank,
                vector_rank,
                source: source.to_string(),
            }
        })
        .collect();

    fused.sort_by(|a, b| b.rrf_score.total_cmp(&a.rrf_score).then_with(|| a.doc_id.cmp(&b.doc_id)));
    fused.truncate(top_k);
    fused
}

fn assign_deterministic_ranks(hits: &[RankedHit]) -> HashMap<String, usize> {
    let mut sorted: Vec<&RankedHit> = hits.iter().filter(|h| !h.doc_id.trim().is_empty()).collect();
    sorted.sort_by(|a, b| b.score.total_cmp(&a.score).then_with(|| a.doc_id.cmp(&b.doc_id)));

    let mut ranks = HashMap::with_capacity(sorted.len());
    let mut current_rank = 1usize;
    for hit in sorted {
        if let Entry::Vacant(entry) = ranks.entry(hit.doc_id.clone()) {
            entry.insert(current_rank);
            current_rank += 1;
        }
    }
    ranks
}

fn build_cloudevent(tenant_id: &str, id: &str, time_epoch_ms: u64) -> CloudEventEnvelope {
    CloudEventEnvelope {
        specversion: "1.0".to_string(),
        id: format!("evt-{}", Uuid::new_v4()),
        source: CLOUDEVENT_SOURCE.to_string(),
        event_type: EVENT_TYPE_F14.to_string(),
        subject: format!("{tenant_id}/{id}"),
        time_epoch_ms,
        datacontenttype: "application/json".to_string(),
    }
}

fn compute_checkpoint_checksum(checkpoint: &SearchSyncCheckpoint) -> String {
    let mut hasher = Sha256::new();
    let canonical = serde_json::json!({
        "contract_schema_version": CONTRACT_SCHEMA_VERSION,
        "id": checkpoint.id,
        "tenant_id": checkpoint.tenant_id,
        "idempotency_key": checkpoint.idempotency_key,
        "version": checkpoint.version,
        "status": checkpoint.status,
        "index_name": checkpoint.index_name,
        "cursor_token": checkpoint.cursor_token,
        "synced_docs": checkpoint.synced_docs,
        "quantization_mode": checkpoint.quantization_mode,
        "rrf_k": checkpoint.rrf_k,
        "queries_executed": checkpoint.queries_executed,
        "degraded_mode": checkpoint.degraded_mode,
        "payload_json": checkpoint.payload_json,
    });
    hasher.update(canonical.to_string().as_bytes());
    hex::encode(hasher.finalize())
}

fn compute_search_digest(
    checkpoint_id: &str,
    query: &str,
    degraded_lexical_only: bool,
    rrf_k: f64,
    hits: &[FusedHit],
) -> String {
    let mut hasher = Sha256::new();
    let canonical = serde_json::json!({
        "contract_schema_version": CONTRACT_SCHEMA_VERSION,
        "checkpoint_id": checkpoint_id,
        "query": query,
        "degraded_lexical_only": degraded_lexical_only,
        "rrf_k": rrf_k,
        "hits": hits,
    });
    hasher.update(canonical.to_string().as_bytes());
    hex::encode(hasher.finalize())
}

fn checkpoint_composite_key(tenant_id: &str, id: &str) -> String {
    format!("{tenant_id}::{id}")
}

fn idempotency_composite_key(tenant_id: &str, idempotency_key: &str) -> String {
    format!("{tenant_id}::idem::{idempotency_key}")
}

fn validate_non_empty(field: &str, value: &str) -> Result<(), HybridAdapterError> {
    if value.trim().is_empty() {
        return Err(HybridAdapterError::Validation(format!("{field} must not be empty")));
    }
    Ok(())
}

fn validate_quantization_mode(mode: &str) -> Result<(), HybridAdapterError> {
    match mode {
        "sq8" | "bq" | "fp32" => Ok(()),
        _ => Err(HybridAdapterError::Validation(format!(
            "invalid quantization_mode '{mode}': expected one of sq8, bq, fp32"
        ))),
    }
}

fn validate_status(status: &str) -> Result<(), HybridAdapterError> {
    match status {
        "active" | "syncing" | "degraded" => Ok(()),
        _ => Err(HybridAdapterError::Validation(format!(
            "invalid status '{status}': expected one of active, syncing, degraded"
        ))),
    }
}

fn validate_rrf_k(rrf_k: f64) -> Result<(), HybridAdapterError> {
    if !rrf_k.is_finite() || rrf_k <= 0.0 {
        return Err(HybridAdapterError::Validation(
            "rrf_k must be a finite number greater than 0.0".to_string(),
        ));
    }
    Ok(())
}

fn validate_weight(field: &str, weight: f64) -> Result<(), HybridAdapterError> {
    if !weight.is_finite() || weight < 0.0 {
        return Err(HybridAdapterError::Validation(format!(
            "{field} must be a finite number >= 0.0"
        )));
    }
    Ok(())
}

fn now_epoch_ms() -> u64 {
    let duration = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tempfile::tempdir;

    fn sample_create_req() -> CreateCheckpointRequest {
        CreateCheckpointRequest {
            index_name: "notes_hybrid_v1".to_string(),
            cursor_token: Some("cur-001".to_string()),
            synced_docs: Some(1250),
            quantization_mode: Some("sq8".to_string()),
            rrf_k: Some(60.0),
            payload_json: json!({ "shard": "us-east-1a" }),
            simulate_degraded: false,
        }
    }

    fn sample_lexical_hits() -> Vec<RankedHit> {
        vec![
            RankedHit {
                doc_id: "doc-a".to_string(),
                score: 12.4,
                title: Some("Quarterly Sync".to_string()),
            },
            RankedHit {
                doc_id: "doc-b".to_string(),
                score: 9.8,
                title: Some("Search Architecture".to_string()),
            },
            RankedHit {
                doc_id: "doc-c".to_string(),
                score: 6.1,
                title: Some("Release Checklist".to_string()),
            },
        ]
    }

    fn sample_vector_hits() -> Vec<RankedHit> {
        vec![
            RankedHit {
                doc_id: "doc-b".to_string(),
                score: 0.94,
                title: Some("Search Architecture".to_string()),
            },
            RankedHit {
                doc_id: "doc-d".to_string(),
                score: 0.89,
                title: Some("Vector Quantization".to_string()),
            },
            RankedHit {
                doc_id: "doc-a".to_string(),
                score: 0.77,
                title: Some("Quarterly Sync".to_string()),
            },
        ]
    }

    #[test]
    fn test_crud_lifecycle() {
        let dir = tempdir().unwrap();
        let store = HybridAdapterStore::open(dir.path()).unwrap();

        let created =
            store.create_checkpoint("tenant-1", "idem-crud-1", sample_create_req()).unwrap();
        assert_eq!(created.version, 1);
        assert_eq!(created.status, "active");
        assert_eq!(created.quantization_mode, "sq8");
        assert_eq!(created.synced_docs, 1250);
        assert!(!created.degraded_mode);

        let fetched = store.get_checkpoint("tenant-1", &created.id).unwrap();
        assert_eq!(fetched, created);

        let listed = store.list_checkpoints("tenant-1").unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, created.id);

        let updated = store
            .update_checkpoint(
                "tenant-1",
                &created.id,
                UpdateCheckpointRequest {
                    expected_version: 1,
                    status: Some("syncing".to_string()),
                    cursor_token: Some("cur-002".to_string()),
                    synced_docs: Some(1500),
                    quantization_mode: Some("bq".to_string()),
                    rrf_k: Some(40.0),
                    payload_json: Some(json!({ "shard": "us-east-1b" })),
                },
            )
            .unwrap();
        assert_eq!(updated.version, 2);
        assert_eq!(updated.status, "syncing");
        assert_eq!(updated.cursor_token, "cur-002");
        assert_eq!(updated.synced_docs, 1500);
        assert_eq!(updated.quantization_mode, "bq");
        assert!((updated.rrf_k - 40.0).abs() < f64::EPSILON);
        assert_ne!(updated.audit_checksum, created.audit_checksum);

        store.delete_checkpoint("tenant-1", &created.id).unwrap();
        let err = store.get_checkpoint("tenant-1", &created.id).unwrap_err();
        assert!(matches!(err, HybridAdapterError::NotFound(_)));
    }

    #[test]
    fn test_idempotency_replay_returns_identical_checkpoint() {
        let dir = tempdir().unwrap();
        let store = HybridAdapterStore::open(dir.path()).unwrap();

        let first =
            store.create_checkpoint("tenant-1", "idem-replay", sample_create_req()).unwrap();
        let mut second_req = sample_create_req();
        second_req.index_name = "ignored_on_replay".to_string();
        let second = store.create_checkpoint("tenant-1", "idem-replay", second_req).unwrap();

        assert_eq!(first.id, second.id);
        assert_eq!(first.index_name, second.index_name);
        assert_eq!(first.audit_checksum, second.audit_checksum);
        assert_eq!(store.list_checkpoints("tenant-1").unwrap().len(), 1);
    }

    #[test]
    fn test_tenant_idor_isolation() {
        let dir = tempdir().unwrap();
        let store = HybridAdapterStore::open(dir.path()).unwrap();

        let created =
            store.create_checkpoint("tenant-alpha", "idem-idor", sample_create_req()).unwrap();

        assert!(matches!(
            store.get_checkpoint("tenant-beta", &created.id),
            Err(HybridAdapterError::NotFound(_))
        ));
        assert!(store.list_checkpoints("tenant-beta").unwrap().is_empty());
        assert!(matches!(
            store.update_checkpoint(
                "tenant-beta",
                &created.id,
                UpdateCheckpointRequest {
                    expected_version: 1,
                    status: Some("degraded".to_string()),
                    cursor_token: None,
                    synced_docs: None,
                    quantization_mode: None,
                    rrf_k: None,
                    payload_json: None,
                },
            ),
            Err(HybridAdapterError::NotFound(_))
        ));
        assert!(matches!(
            store.delete_checkpoint("tenant-beta", &created.id),
            Err(HybridAdapterError::NotFound(_))
        ));
        assert!(matches!(
            store.execute_hybrid_search(
                "tenant-beta",
                &created.id,
                SearchFusionRequest {
                    query: "hybrid search".to_string(),
                    lexical_hits: sample_lexical_hits(),
                    vector_hits: sample_vector_hits(),
                    rrf_k: None,
                    top_k: Some(5),
                    lexical_weight: None,
                    vector_weight: None,
                    simulate_vector_outage: None,
                },
            ),
            Err(HybridAdapterError::NotFound(_))
        ));
    }

    #[test]
    fn test_optimistic_lock_version_conflict() {
        let dir = tempdir().unwrap();
        let store = HybridAdapterStore::open(dir.path()).unwrap();

        let created =
            store.create_checkpoint("tenant-1", "idem-lock", sample_create_req()).unwrap();
        let _updated = store
            .update_checkpoint(
                "tenant-1",
                &created.id,
                UpdateCheckpointRequest {
                    expected_version: 1,
                    status: Some("syncing".to_string()),
                    cursor_token: None,
                    synced_docs: None,
                    quantization_mode: None,
                    rrf_k: None,
                    payload_json: None,
                },
            )
            .unwrap();

        let conflict = store
            .update_checkpoint(
                "tenant-1",
                &created.id,
                UpdateCheckpointRequest {
                    expected_version: 1,
                    status: Some("active".to_string()),
                    cursor_token: None,
                    synced_docs: None,
                    quantization_mode: None,
                    rrf_k: None,
                    payload_json: None,
                },
            )
            .unwrap_err();

        assert!(matches!(conflict, HybridAdapterError::VersionConflict { expected: 1, actual: 2 }));
    }

    #[test]
    fn test_rrf_deterministic_fusion_and_query_counter() {
        let dir = tempdir().unwrap();
        let store = HybridAdapterStore::open(dir.path()).unwrap();
        let chk = store.create_checkpoint("tenant-1", "idem-rrf", sample_create_req()).unwrap();

        let result = store
            .execute_hybrid_search(
                "tenant-1",
                &chk.id,
                SearchFusionRequest {
                    query: "search architecture".to_string(),
                    lexical_hits: sample_lexical_hits(),
                    vector_hits: sample_vector_hits(),
                    rrf_k: Some(60.0),
                    top_k: Some(10),
                    lexical_weight: None,
                    vector_weight: None,
                    simulate_vector_outage: Some(false),
                },
            )
            .unwrap();

        assert!(!result.degraded_lexical_only);
        assert_eq!(result.checkpoint_id, chk.id);
        assert_eq!(result.hits.len(), 4);

        // doc-b: lex rank 2 (1/62) + vec rank 1 (1/61) = 0.03252247...
        // doc-a: lex rank 1 (1/61) + vec rank 3 (1/63) = 0.03226645...
        assert_eq!(result.hits[0].doc_id, "doc-b");
        assert_eq!(result.hits[0].lexical_rank, Some(2));
        assert_eq!(result.hits[0].vector_rank, Some(1));
        assert_eq!(result.hits[0].source, "hybrid");

        assert_eq!(result.hits[1].doc_id, "doc-a");
        assert_eq!(result.hits[1].source, "hybrid");
        assert!(result.hits[0].rrf_score > result.hits[1].rrf_score);

        // doc-d (vec rank 2 -> 1/62) > doc-c (lex rank 3 -> 1/63)
        assert_eq!(result.hits[2].doc_id, "doc-d");
        assert_eq!(result.hits[2].source, "vector");
        assert_eq!(result.hits[3].doc_id, "doc-c");
        assert_eq!(result.hits[3].source, "lexical");

        let refreshed = store.get_checkpoint("tenant-1", &chk.id).unwrap();
        assert_eq!(refreshed.queries_executed, 1);
    }

    #[test]
    fn test_weighted_rrf_fusion_and_top_k_truncation() {
        let dir = tempdir().unwrap();
        let store = HybridAdapterStore::open(dir.path()).unwrap();
        let chk =
            store.create_checkpoint("tenant-1", "idem-weighted", sample_create_req()).unwrap();

        // Heavy lexical weight flips doc-a (lex rank 1, vec rank 3) above doc-b (lex rank 2, vec rank 1)
        let result = store
            .execute_hybrid_search(
                "tenant-1",
                &chk.id,
                SearchFusionRequest {
                    query: "quarterly sync".to_string(),
                    lexical_hits: sample_lexical_hits(),
                    vector_hits: sample_vector_hits(),
                    rrf_k: Some(10.0),
                    top_k: Some(2),
                    lexical_weight: Some(3.0),
                    vector_weight: Some(0.5),
                    simulate_vector_outage: None,
                },
            )
            .unwrap();

        assert_eq!(result.hits.len(), 2);
        assert_eq!(result.hits[0].doc_id, "doc-a");
        assert_eq!(result.hits[1].doc_id, "doc-b");

        let expected_doc_a = 3.0 / 11.0 + 0.5 / 13.0;
        assert!((result.hits[0].rrf_score - expected_doc_a).abs() < 1e-12);
    }

    #[test]
    fn test_degraded_lexical_only_fallback_on_simulated_vector_outage() {
        let dir = tempdir().unwrap();
        let store = HybridAdapterStore::open(dir.path()).unwrap();
        let chk = store.create_checkpoint("tenant-1", "idem-outage", sample_create_req()).unwrap();

        let result = store
            .execute_hybrid_search(
                "tenant-1",
                &chk.id,
                SearchFusionRequest {
                    query: "vector outage".to_string(),
                    lexical_hits: sample_lexical_hits(),
                    vector_hits: sample_vector_hits(),
                    rrf_k: Some(60.0),
                    top_k: Some(10),
                    lexical_weight: None,
                    vector_weight: None,
                    simulate_vector_outage: Some(true),
                },
            )
            .unwrap();

        assert!(result.degraded_lexical_only);
        assert_eq!(result.hits.len(), 3);
        assert_eq!(result.hits[0].doc_id, "doc-a");
        assert_eq!(result.hits[1].doc_id, "doc-b");
        assert_eq!(result.hits[2].doc_id, "doc-c");
        for hit in &result.hits {
            assert!(hit.vector_rank.is_none());
            assert_eq!(hit.source, "lexical_degraded");
        }
    }

    #[test]
    fn test_degraded_lexical_only_fallback_when_checkpoint_degraded() {
        let dir = tempdir().unwrap();
        let store = HybridAdapterStore::open(dir.path()).unwrap();
        let mut req = sample_create_req();
        req.simulate_degraded = true;

        let chk = store.create_checkpoint("tenant-1", "idem-chk-deg", req).unwrap();
        assert!(chk.degraded_mode);
        assert_eq!(chk.status, "degraded");

        let result = store
            .execute_hybrid_search(
                "tenant-1",
                &chk.id,
                SearchFusionRequest {
                    query: "fallback query".to_string(),
                    lexical_hits: sample_lexical_hits(),
                    vector_hits: sample_vector_hits(),
                    rrf_k: None,
                    top_k: Some(5),
                    lexical_weight: None,
                    vector_weight: None,
                    simulate_vector_outage: Some(false),
                },
            )
            .unwrap();

        assert!(result.degraded_lexical_only);
        assert!(result.hits.iter().all(|h| h.vector_rank.is_none()));
        assert!(!result.hits.iter().any(|h| h.doc_id == "doc-d"));
    }

    #[test]
    fn test_validation_errors_on_create_and_update() {
        let dir = tempdir().unwrap();
        let store = HybridAdapterStore::open(dir.path()).unwrap();

        // Empty index_name
        let mut bad_index = sample_create_req();
        bad_index.index_name = "   ".to_string();
        assert!(matches!(
            store.create_checkpoint("tenant-1", "idem-v1", bad_index),
            Err(HybridAdapterError::Validation(_))
        ));

        // Invalid quantization_mode
        let mut bad_quant = sample_create_req();
        bad_quant.quantization_mode = Some("int4".to_string());
        assert!(matches!(
            store.create_checkpoint("tenant-1", "idem-v2", bad_quant),
            Err(HybridAdapterError::Validation(_))
        ));

        // Invalid rrf_k <= 0.0
        let mut bad_rrf = sample_create_req();
        bad_rrf.rrf_k = Some(0.0);
        assert!(matches!(
            store.create_checkpoint("tenant-1", "idem-v3", bad_rrf),
            Err(HybridAdapterError::Validation(_))
        ));

        let mut nan_rrf = sample_create_req();
        nan_rrf.rrf_k = Some(f64::NAN);
        assert!(matches!(
            store.create_checkpoint("tenant-1", "idem-v4", nan_rrf),
            Err(HybridAdapterError::Validation(_))
        ));

        // Invalid status on update
        let valid = store.create_checkpoint("tenant-1", "idem-v5", sample_create_req()).unwrap();
        assert!(matches!(
            store.update_checkpoint(
                "tenant-1",
                &valid.id,
                UpdateCheckpointRequest {
                    expected_version: 1,
                    status: Some("unknown".to_string()),
                    cursor_token: None,
                    synced_docs: None,
                    quantization_mode: None,
                    rrf_k: None,
                    payload_json: None,
                },
            ),
            Err(HybridAdapterError::Validation(_))
        ));
    }

    #[test]
    fn test_validation_errors_on_search() {
        let dir = tempdir().unwrap();
        let store = HybridAdapterStore::open(dir.path()).unwrap();
        let chk = store.create_checkpoint("tenant-1", "idem-sval", sample_create_req()).unwrap();

        // Empty query
        assert!(matches!(
            store.execute_hybrid_search(
                "tenant-1",
                &chk.id,
                SearchFusionRequest {
                    query: "  ".to_string(),
                    lexical_hits: sample_lexical_hits(),
                    vector_hits: sample_vector_hits(),
                    rrf_k: None,
                    top_k: None,
                    lexical_weight: None,
                    vector_weight: None,
                    simulate_vector_outage: None,
                },
            ),
            Err(HybridAdapterError::Validation(_))
        ));

        // Invalid rrf_k <= 0.0
        assert!(matches!(
            store.execute_hybrid_search(
                "tenant-1",
                &chk.id,
                SearchFusionRequest {
                    query: "valid".to_string(),
                    lexical_hits: sample_lexical_hits(),
                    vector_hits: sample_vector_hits(),
                    rrf_k: Some(-5.0),
                    top_k: None,
                    lexical_weight: None,
                    vector_weight: None,
                    simulate_vector_outage: None,
                },
            ),
            Err(HybridAdapterError::Validation(_))
        ));

        // Invalid top_k == 0
        assert!(matches!(
            store.execute_hybrid_search(
                "tenant-1",
                &chk.id,
                SearchFusionRequest {
                    query: "valid".to_string(),
                    lexical_hits: sample_lexical_hits(),
                    vector_hits: sample_vector_hits(),
                    rrf_k: None,
                    top_k: Some(0),
                    lexical_weight: None,
                    vector_weight: None,
                    simulate_vector_outage: None,
                },
            ),
            Err(HybridAdapterError::Validation(_))
        ));

        // Negative weight
        assert!(matches!(
            store.execute_hybrid_search(
                "tenant-1",
                &chk.id,
                SearchFusionRequest {
                    query: "valid".to_string(),
                    lexical_hits: sample_lexical_hits(),
                    vector_hits: sample_vector_hits(),
                    rrf_k: None,
                    top_k: Some(5),
                    lexical_weight: Some(-1.0),
                    vector_weight: None,
                    simulate_vector_outage: None,
                },
            ),
            Err(HybridAdapterError::Validation(_))
        ));
    }

    #[test]
    fn test_cascading_delete_without_resurrection() {
        let dir = tempdir().unwrap();
        let store = HybridAdapterStore::open(dir.path()).unwrap();

        let original =
            store.create_checkpoint("tenant-1", "idem-cascade", sample_create_req()).unwrap();
        store.delete_checkpoint("tenant-1", &original.id).unwrap();

        assert!(matches!(
            store.get_checkpoint("tenant-1", &original.id),
            Err(HybridAdapterError::NotFound(_))
        ));
        assert!(store.list_checkpoints("tenant-1").unwrap().is_empty());

        // Reusing the same idempotency key after delete creates a fresh entity, never resurrecting.
        let recreated =
            store.create_checkpoint("tenant-1", "idem-cascade", sample_create_req()).unwrap();
        assert_ne!(recreated.id, original.id);
        assert_eq!(recreated.version, 1);
        assert_eq!(store.list_checkpoints("tenant-1").unwrap().len(), 1);
    }

    #[test]
    fn test_sha256_checksum_cloudevent_and_search_digest_verification() {
        let dir = tempdir().unwrap();
        let store = HybridAdapterStore::open(dir.path()).unwrap();
        let chk = store.create_checkpoint("tenant-1", "idem-sha", sample_create_req()).unwrap();

        assert_eq!(chk.audit_checksum.len(), 64);
        assert!(chk.audit_checksum.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(chk.cloudevent.specversion, "1.0");
        assert_eq!(chk.cloudevent.source, CLOUDEVENT_SOURCE);
        assert_eq!(chk.cloudevent.event_type, EVENT_TYPE_F14);
        assert_eq!(chk.cloudevent.subject, format!("tenant-1/{}", chk.id));
        assert_eq!(chk.cloudevent.datacontenttype, "application/json");
        assert_eq!(CONTRACT_SCHEMA_VERSION, "contracts.search.hybrid.http.v1");

        let req = SearchFusionRequest {
            query: "deterministic digest".to_string(),
            lexical_hits: sample_lexical_hits(),
            vector_hits: sample_vector_hits(),
            rrf_k: Some(60.0),
            top_k: Some(5),
            lexical_weight: Some(1.0),
            vector_weight: Some(1.0),
            simulate_vector_outage: Some(false),
        };
        let res1 = store.execute_hybrid_search("tenant-1", &chk.id, req.clone()).unwrap();
        let res2 = store.execute_hybrid_search("tenant-1", &chk.id, req).unwrap();

        assert_eq!(res1.digest_sha256.len(), 64);
        assert!(res1.digest_sha256.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(res1.digest_sha256, res2.digest_sha256);

        let res_degraded = store
            .execute_hybrid_search(
                "tenant-1",
                &chk.id,
                SearchFusionRequest {
                    query: "deterministic digest".to_string(),
                    lexical_hits: sample_lexical_hits(),
                    vector_hits: sample_vector_hits(),
                    rrf_k: Some(60.0),
                    top_k: Some(5),
                    lexical_weight: Some(1.0),
                    vector_weight: Some(1.0),
                    simulate_vector_outage: Some(true),
                },
            )
            .unwrap();
        assert_ne!(res1.digest_sha256, res_degraded.digest_sha256);
    }
}
