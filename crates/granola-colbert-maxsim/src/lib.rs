//! R24-F59: Native Late-Interaction ColBERT / MaxSim Scoring.
//!
//! ACID LMDB-backed multi-vector late-interaction collection store with
//! deterministic 2-bit residual quantization (4 dimensions packed per byte),
//! exact MaxSim scoring, per-tenant degraded-mode query token capping,
//! optimistic concurrency control, idempotent creation, and immutable
//! CloudEvents 1.0 audit logging.

use std::cmp::Ordering;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use heed::types::{SerdeJson, Str};
use heed::{CommitOrAbort, Database, Env, EnvOpenOptions, WithoutTls};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub const FEATURE_ID: &str = "R24-F59";
pub const SCHEMA_VERSION: &str = "1";
pub const CLOUD_EVENT_SOURCE: &str = "urn:granola:colbert-maxsim:r24-f59";

const DB_COLLECTIONS: &str = "colbert_f59_collections";
const DB_IDEMP: &str = "colbert_f59_idemp";
const DB_EVENTS: &str = "colbert_f59_events";
const DB_META: &str = "colbert_f59_meta";
const DB_DEGRADED: &str = "colbert_f59_degraded";

const MAP_SIZE_BYTES: usize = 64 * 1024 * 1024;
const MAX_DBS: u32 = 8;
const MIN_TOKEN_DIMS: usize = 2;
const MAX_TOKEN_DIMS: usize = 1024;
const SUPPORTED_RESIDUAL_BITS: u8 = 2;
const DEGRADED_MAX_QUERY_TOKENS: usize = 4;
const MIN_TOP_K: usize = 1;
const MAX_TOP_K: usize = 100;

#[derive(Debug, Error)]
pub enum ColbertError {
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("resource not found: {0}")]
    NotFound(String),
    #[error("version conflict: expected {expected}, actual {actual}")]
    VersionConflict { expected: u64, actual: u64 },
    #[error("dimension mismatch: expected {expected}, actual {actual}")]
    DimensionMismatch { expected: usize, actual: usize },
    #[error("storage error: {0}")]
    Storage(String),
    #[error("serialization error: {0}")]
    Serialization(String),
}

impl From<heed::Error> for ColbertError {
    fn from(err: heed::Error) -> Self {
        Self::Storage(err.to_string())
    }
}

impl From<serde_json::Error> for ColbertError {
    fn from(err: serde_json::Error) -> Self {
        Self::Serialization(err.to_string())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct QuantizedTokenVector {
    pub min_val: f32,
    pub max_val: f32,
    pub packed_2bit: Vec<u8>,
    pub dims: usize,
}

/// Deterministically quantizes a floating-point token vector using 2-bit
/// uniform min-max residual quantization, packing 4 dimensions per byte.
pub fn quantize_2bit(vec: &[f32]) -> QuantizedTokenVector {
    if vec.is_empty() {
        return QuantizedTokenVector {
            min_val: 0.0,
            max_val: 0.0,
            packed_2bit: Vec::new(),
            dims: 0,
        };
    }

    let mut min_val = f32::INFINITY;
    let mut max_val = f32::NEG_INFINITY;
    for &raw in vec {
        let v = if raw.is_finite() { raw } else { 0.0 };
        if v < min_val {
            min_val = v;
        }
        if v > max_val {
            max_val = v;
        }
    }

    let dims = vec.len();
    let num_bytes = dims.div_ceil(4);
    let mut packed_2bit = vec![0u8; num_bytes];
    let range = max_val - min_val;

    if range > f32::EPSILON {
        for (i, &raw) in vec.iter().enumerate() {
            let v = if raw.is_finite() { raw } else { 0.0 };
            let normalized = ((v - min_val) / range).clamp(0.0, 1.0);
            let code = (normalized * 3.0).round() as u8;
            let shift = (i % 4) * 2;
            packed_2bit[i / 4] |= (code & 0b11) << shift;
        }
    }

    QuantizedTokenVector { min_val, max_val, packed_2bit, dims }
}

/// Deterministically dequantizes a 2-bit packed token vector back into `f32`.
pub fn dequantize_2bit(q: &QuantizedTokenVector) -> Vec<f32> {
    if q.dims == 0 {
        return Vec::new();
    }

    let range = q.max_val - q.min_val;
    let mut out = Vec::with_capacity(q.dims);
    for i in 0..q.dims {
        let byte = q.packed_2bit.get(i / 4).copied().unwrap_or(0);
        let shift = (i % 4) * 2;
        let code = (byte >> shift) & 0b11;
        let value =
            if range > f32::EPSILON { q.min_val + (code as f32 / 3.0) * range } else { q.min_val };
        out.push(value);
    }
    out
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DocumentTokensInput {
    pub doc_id: String,
    pub token_vectors: Vec<Vec<f32>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct StoredDocumentTokens {
    pub doc_id: String,
    pub quantized_tokens: Vec<QuantizedTokenVector>,
    pub compression_ratio: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ColbertCollectionRecord {
    pub id: String,
    pub tenant_id: String,
    pub name: String,
    pub token_dims: usize,
    pub residual_bits: u8,
    pub documents: Vec<StoredDocumentTokens>,
    pub version: u64,
    pub created_at: u64,
    pub updated_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CreateColbertCollectionRequest {
    pub name: String,
    pub token_dims: usize,
    pub residual_bits: u8,
    pub documents: Vec<DocumentTokensInput>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct UpdateColbertCollectionRequest {
    pub expected_version: u64,
    pub name: Option<String>,
    pub documents: Option<Vec<DocumentTokensInput>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MaxSimScoreRequest {
    pub query_token_vectors: Vec<Vec<f32>>,
    pub top_k: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MaxSimDocScore {
    pub doc_id: String,
    pub maxsim_score: f32,
    pub matched_tokens: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MaxSimScoreResponse {
    pub collection_id: String,
    pub degraded: bool,
    pub zero_egress_local: bool,
    pub results: Vec<MaxSimDocScore>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CloudEventRecord {
    pub specversion: String,
    pub id: String,
    pub source: String,
    pub r#type: String,
    pub subject: String,
    pub time: u64,
    pub tenant_id: String,
    pub actor_id: String,
    pub data: serde_json::Value,
}

pub struct ColbertMaxSimStore {
    env: Env<WithoutTls>,
    collections: Database<'static, Str, SerdeJson<ColbertCollectionRecord>>,
    idemp: Database<'static, Str, Str>,
    events: Database<'static, Str, SerdeJson<CloudEventRecord>>,
    meta: Database<'static, Str, Str>,
    degraded: Database<'static, Str, SerdeJson<bool>>,
}

impl ColbertMaxSimStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, ColbertError> {
        let dir = path.as_ref();
        fs::create_dir_all(dir).map_err(|e| ColbertError::Storage(e.to_string()))?;

        let env = unsafe {
            EnvOpenOptions::new()
                .read_txn_without_tls()
                .map_size(MAP_SIZE_BYTES)
                .max_dbs(MAX_DBS)
                .open(dir)?
        };

        let wtxn = env.write_txn()?;
        let CommitOrAbort::Commit((collections, idemp, events, meta, degraded)) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, heed::Error> {
                let collections = dbo.create_database(wtxn, Some(DB_COLLECTIONS))?;
                let idemp = dbo.create_database(wtxn, Some(DB_IDEMP))?;
                let events = dbo.create_database(wtxn, Some(DB_EVENTS))?;
                let meta = dbo.create_database(wtxn, Some(DB_META))?;
                let degraded = dbo.create_database(wtxn, Some(DB_DEGRADED))?;
                meta.put(wtxn, "schema_version", SCHEMA_VERSION)?;
                Ok(CommitOrAbort::<_, ()>::Commit((collections, idemp, events, meta, degraded)))
            })
            .map_err(|e| ColbertError::Storage(format!("lmdb init failed: {e:?}")))?
        else {
            return Err(ColbertError::Storage("lmdb init aborted".to_string()));
        };

        Ok(Self { env, collections, idemp, events, meta, degraded })
    }

    pub fn create(
        &self,
        tenant_id: &str,
        actor_id: &str,
        idempotency_key: Option<&str>,
        req: CreateColbertCollectionRequest,
    ) -> Result<ColbertCollectionRecord, ColbertError> {
        validate_tenant_actor(tenant_id, actor_id)?;
        let name = validate_name(&req.name)?;
        validate_collection_params(req.token_dims, req.residual_bits)?;
        let documents = quantize_documents(&req.documents, req.token_dims)?;

        let mut wtxn = self.env.write_txn()?;

        if let Some(key) = idempotency_key.filter(|k| !k.trim().is_empty()) {
            let ikey = idemp_key(tenant_id, key.trim());
            if let Some(existing_id) = self.idemp.get(&wtxn, &ikey)? {
                let ckey = collection_key(tenant_id, existing_id);
                if let Some(existing) = self.collections.get(&wtxn, &ckey)? {
                    return Ok(existing);
                }
            }
        }

        let now = now_unix_secs();
        let id = Uuid::new_v4().to_string();
        let digest = compute_documents_digest(&documents);

        let record = ColbertCollectionRecord {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            name,
            token_dims: req.token_dims,
            residual_bits: req.residual_bits,
            documents,
            version: 1,
            created_at: now,
            updated_at: now,
        };

        let ckey = collection_key(tenant_id, &id);
        self.collections.put(&mut wtxn, &ckey, &record)?;

        if let Some(key) = idempotency_key.filter(|k| !k.trim().is_empty()) {
            let ikey = idemp_key(tenant_id, key.trim());
            self.idemp.put(&mut wtxn, &ikey, &id)?;
        }

        let event = build_event(
            "com.granola.colbert.collection.created.v1",
            &id,
            now,
            tenant_id,
            actor_id,
            serde_json::json!({
                "collection_id": id,
                "name": record.name,
                "token_dims": record.token_dims,
                "residual_bits": record.residual_bits,
                "document_count": record.documents.len(),
                "version": record.version,
                "documents_sha256": digest,
            }),
        );
        self.put_event(&mut wtxn, &event)?;
        wtxn.commit()?;

        Ok(record)
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<ColbertCollectionRecord, ColbertError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(id, "id")?;

        let rtxn = self.env.read_txn()?;
        let ckey = collection_key(tenant_id, id);
        self.collections.get(&rtxn, &ckey)?.ok_or_else(|| ColbertError::NotFound(id.to_string()))
    }

    pub fn list(&self, tenant_id: &str) -> Result<Vec<ColbertCollectionRecord>, ColbertError> {
        validate_non_empty(tenant_id, "tenant_id")?;

        let rtxn = self.env.read_txn()?;
        let prefix = format!("{tenant_id}::");
        let mut records = Vec::new();
        for item in self.collections.prefix_iter(&rtxn, &prefix)? {
            let (_, record) = item?;
            if record.tenant_id == tenant_id {
                records.push(record);
            }
        }
        records.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(records)
    }

    pub fn update(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        req: UpdateColbertCollectionRequest,
    ) -> Result<ColbertCollectionRecord, ColbertError> {
        validate_tenant_actor(tenant_id, actor_id)?;
        validate_non_empty(id, "id")?;

        let mut wtxn = self.env.write_txn()?;
        let ckey = collection_key(tenant_id, id);
        let mut record = self
            .collections
            .get(&wtxn, &ckey)?
            .ok_or_else(|| ColbertError::NotFound(id.to_string()))?;

        if record.version != req.expected_version {
            return Err(ColbertError::VersionConflict {
                expected: req.expected_version,
                actual: record.version,
            });
        }

        if let Some(new_name) = req.name {
            record.name = validate_name(&new_name)?;
        }

        if let Some(new_docs) = req.documents {
            record.documents = quantize_documents(&new_docs, record.token_dims)?;
        }

        let now = now_unix_secs();
        record.version = record.version.saturating_add(1);
        record.updated_at = now;

        let digest = compute_documents_digest(&record.documents);
        self.collections.put(&mut wtxn, &ckey, &record)?;

        let event = build_event(
            "com.granola.colbert.collection.updated.v1",
            id,
            now,
            tenant_id,
            actor_id,
            serde_json::json!({
                "collection_id": id,
                "name": record.name,
                "document_count": record.documents.len(),
                "version": record.version,
                "documents_sha256": digest,
            }),
        );
        self.put_event(&mut wtxn, &event)?;
        wtxn.commit()?;

        Ok(record)
    }

    pub fn delete(&self, tenant_id: &str, actor_id: &str, id: &str) -> Result<(), ColbertError> {
        validate_tenant_actor(tenant_id, actor_id)?;
        validate_non_empty(id, "id")?;

        let mut wtxn = self.env.write_txn()?;
        let ckey = collection_key(tenant_id, id);
        let existing = self
            .collections
            .get(&wtxn, &ckey)?
            .ok_or_else(|| ColbertError::NotFound(id.to_string()))?;

        self.collections.delete(&mut wtxn, &ckey)?;

        let now = now_unix_secs();
        let event = build_event(
            "com.granola.colbert.collection.deleted.v1",
            id,
            now,
            tenant_id,
            actor_id,
            serde_json::json!({
                "collection_id": id,
                "deleted_version": existing.version,
                "deleted_document_count": existing.documents.len(),
            }),
        );
        self.put_event(&mut wtxn, &event)?;
        wtxn.commit()?;

        Ok(())
    }

    pub fn set_degraded_mode(
        &self,
        tenant_id: &str,
        actor_id: &str,
        degraded: bool,
    ) -> Result<bool, ColbertError> {
        validate_tenant_actor(tenant_id, actor_id)?;

        let mut wtxn = self.env.write_txn()?;
        self.degraded.put(&mut wtxn, tenant_id, &degraded)?;

        let now = now_unix_secs();
        let event = build_event(
            "com.granola.colbert.degraded_mode.updated.v1",
            tenant_id,
            now,
            tenant_id,
            actor_id,
            serde_json::json!({
                "degraded": degraded,
                "max_query_tokens": if degraded { Some(DEGRADED_MAX_QUERY_TOKENS) } else { None },
            }),
        );
        self.put_event(&mut wtxn, &event)?;
        wtxn.commit()?;

        Ok(degraded)
    }

    pub fn is_degraded(&self, tenant_id: &str) -> Result<bool, ColbertError> {
        validate_non_empty(tenant_id, "tenant_id")?;

        let rtxn = self.env.read_txn()?;
        Ok(self.degraded.get(&rtxn, tenant_id)?.unwrap_or(false))
    }

    pub fn list_events(&self, tenant_id: &str) -> Result<Vec<CloudEventRecord>, ColbertError> {
        validate_non_empty(tenant_id, "tenant_id")?;

        let rtxn = self.env.read_txn()?;
        let prefix = format!("{tenant_id}::");
        let mut events = Vec::new();
        for item in self.events.prefix_iter(&rtxn, &prefix)? {
            let (_, event) = item?;
            if event.tenant_id == tenant_id {
                events.push(event);
            }
        }
        events.sort_by(|a, b| a.time.cmp(&b.time).then_with(|| a.id.cmp(&b.id)));
        Ok(events)
    }

    pub fn score_maxsim(
        &self,
        tenant_id: &str,
        id: &str,
        req: MaxSimScoreRequest,
    ) -> Result<MaxSimScoreResponse, ColbertError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(id, "id")?;
        if req.query_token_vectors.is_empty() {
            return Err(ColbertError::InvalidInput(
                "query_token_vectors must not be empty".to_string(),
            ));
        }

        let rtxn = self.env.read_txn()?;
        let ckey = collection_key(tenant_id, id);
        let record = self
            .collections
            .get(&rtxn, &ckey)?
            .ok_or_else(|| ColbertError::NotFound(id.to_string()))?;

        let degraded = self.degraded.get(&rtxn, tenant_id)?.unwrap_or(false);

        for qvec in &req.query_token_vectors {
            if qvec.len() != record.token_dims {
                return Err(ColbertError::DimensionMismatch {
                    expected: record.token_dims,
                    actual: qvec.len(),
                });
            }
        }

        let active_queries =
            if degraded && req.query_token_vectors.len() > DEGRADED_MAX_QUERY_TOKENS {
                &req.query_token_vectors[..DEGRADED_MAX_QUERY_TOKENS]
            } else {
                &req.query_token_vectors[..]
            };

        let mut results = Vec::with_capacity(record.documents.len());
        for doc in &record.documents {
            let dequantized: Vec<Vec<f32>> =
                doc.quantized_tokens.iter().map(dequantize_2bit).collect();

            let mut total_score = 0.0_f32;
            let mut matched_tokens = 0_usize;

            if !dequantized.is_empty() {
                for qvec in active_queries {
                    let mut best = f32::NEG_INFINITY;
                    for dvec in &dequantized {
                        let dot = dot_product(qvec, dvec);
                        if dot > best {
                            best = dot;
                        }
                    }
                    if best.is_finite() {
                        total_score += best;
                        matched_tokens += 1;
                    }
                }
            }

            results.push(MaxSimDocScore {
                doc_id: doc.doc_id.clone(),
                maxsim_score: total_score,
                matched_tokens,
            });
        }

        results.sort_by(|a, b| {
            b.maxsim_score
                .partial_cmp(&a.maxsim_score)
                .unwrap_or(Ordering::Equal)
                .then_with(|| a.doc_id.cmp(&b.doc_id))
        });

        let limit = req.top_k.clamp(MIN_TOP_K, MAX_TOP_K);
        results.truncate(limit);

        Ok(MaxSimScoreResponse {
            collection_id: record.id,
            degraded,
            zero_egress_local: true,
            results,
        })
    }

    /// Reads the persisted schema version metadata key.
    pub fn schema_version(&self) -> Result<Option<String>, ColbertError> {
        let rtxn = self.env.read_txn()?;
        Ok(self.meta.get(&rtxn, "schema_version")?.map(str::to_string))
    }

    fn put_event(
        &self,
        wtxn: &mut heed::RwTxn<'_>,
        event: &CloudEventRecord,
    ) -> Result<(), ColbertError> {
        let ekey = format!("{}::{:020}::{}", event.tenant_id, event.time, event.id);
        self.events.put(wtxn, &ekey, event)?;
        Ok(())
    }
}

fn collection_key(tenant_id: &str, id: &str) -> String {
    format!("{tenant_id}::{id}")
}

fn idemp_key(tenant_id: &str, key: &str) -> String {
    format!("{tenant_id}::{key}")
}

fn validate_non_empty(value: &str, field: &str) -> Result<(), ColbertError> {
    if value.trim().is_empty() {
        return Err(ColbertError::InvalidInput(format!("{field} must not be empty")));
    }
    Ok(())
}

fn validate_tenant_actor(tenant_id: &str, actor_id: &str) -> Result<(), ColbertError> {
    validate_non_empty(tenant_id, "tenant_id")?;
    validate_non_empty(actor_id, "actor_id")?;
    Ok(())
}

fn validate_name(name: &str) -> Result<String, ColbertError> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(ColbertError::InvalidInput("collection name must not be empty".to_string()));
    }
    Ok(trimmed.to_string())
}

fn validate_collection_params(token_dims: usize, residual_bits: u8) -> Result<(), ColbertError> {
    if !(MIN_TOKEN_DIMS..=MAX_TOKEN_DIMS).contains(&token_dims) {
        return Err(ColbertError::InvalidInput(format!(
            "token_dims must be between {MIN_TOKEN_DIMS} and {MAX_TOKEN_DIMS}, got {token_dims}"
        )));
    }
    if residual_bits != SUPPORTED_RESIDUAL_BITS {
        return Err(ColbertError::InvalidInput(format!(
            "residual_bits must be {SUPPORTED_RESIDUAL_BITS}, got {residual_bits}"
        )));
    }
    Ok(())
}

fn quantize_documents(
    docs: &[DocumentTokensInput],
    token_dims: usize,
) -> Result<Vec<StoredDocumentTokens>, ColbertError> {
    let mut stored = Vec::with_capacity(docs.len());
    for doc in docs {
        let doc_id = doc.doc_id.trim();
        if doc_id.is_empty() {
            return Err(ColbertError::InvalidInput(
                "document doc_id must not be empty".to_string(),
            ));
        }

        let mut quantized_tokens = Vec::with_capacity(doc.token_vectors.len());
        let mut raw_bytes: usize = 0;
        let mut quantized_bytes: usize = 0;

        for vec in &doc.token_vectors {
            if vec.len() != token_dims {
                return Err(ColbertError::DimensionMismatch {
                    expected: token_dims,
                    actual: vec.len(),
                });
            }
            let q = quantize_2bit(vec);
            raw_bytes = raw_bytes.saturating_add(vec.len() * std::mem::size_of::<f32>());
            quantized_bytes = quantized_bytes
                .saturating_add(q.packed_2bit.len() + 2 * std::mem::size_of::<f32>());
            quantized_tokens.push(q);
        }

        let compression_ratio =
            if quantized_bytes == 0 { 1.0 } else { raw_bytes as f32 / quantized_bytes as f32 };

        stored.push(StoredDocumentTokens {
            doc_id: doc_id.to_string(),
            quantized_tokens,
            compression_ratio,
        });
    }
    Ok(stored)
}

fn dot_product(a: &[f32], b: &[f32]) -> f32 {
    a.iter()
        .zip(b.iter())
        .map(|(&x, &y)| {
            let xv = if x.is_finite() { x } else { 0.0 };
            let yv = if y.is_finite() { y } else { 0.0 };
            xv * yv
        })
        .sum()
}

fn compute_documents_digest(docs: &[StoredDocumentTokens]) -> String {
    let mut hasher = Sha256::new();
    for doc in docs {
        hasher.update(doc.doc_id.as_bytes());
        hasher.update(b":");
        for token in &doc.quantized_tokens {
            hasher.update(token.min_val.to_le_bytes());
            hasher.update(token.max_val.to_le_bytes());
            hasher.update(&token.packed_2bit);
        }
        hasher.update(b";");
    }
    hex::encode(hasher.finalize())
}

fn build_event(
    event_type: &str,
    subject: &str,
    time: u64,
    tenant_id: &str,
    actor_id: &str,
    data: serde_json::Value,
) -> CloudEventRecord {
    CloudEventRecord {
        specversion: "1.0".to_string(),
        id: Uuid::new_v4().to_string(),
        source: CLOUD_EVENT_SOURCE.to_string(),
        r#type: event_type.to_string(),
        subject: subject.to_string(),
        time,
        tenant_id: tenant_id.to_string(),
        actor_id: actor_id.to_string(),
        data,
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn sample_req(
        name: &str,
        dims: usize,
        docs: Vec<DocumentTokensInput>,
    ) -> CreateColbertCollectionRequest {
        CreateColbertCollectionRequest {
            name: name.to_string(),
            token_dims: dims,
            residual_bits: 2,
            documents: docs,
        }
    }

    #[test]
    fn test_quantize_dequantize_2bit_roundtrip_and_compression() {
        let dims = 64;
        let vec: Vec<f32> = (0..dims).map(|i| (i as f32 / (dims - 1) as f32) * 2.0 - 1.0).collect();

        let q = quantize_2bit(&vec);
        assert_eq!(q.dims, dims);
        assert_eq!(q.packed_2bit.len(), dims / 4);
        assert!((q.min_val - (-1.0)).abs() < 1e-6);
        assert!((q.max_val - 1.0).abs() < 1e-6);

        let dq = dequantize_2bit(&q);
        assert_eq!(dq.len(), dims);

        // Max quantization error for 2-bit uniform (4 levels across range 2.0) is range / 6.0.
        let max_err = (q.max_val - q.min_val) / 6.0 + 1e-5;
        for (orig, rec) in vec.iter().zip(dq.iter()) {
            assert!((orig - rec).abs() <= max_err, "orig={orig}, rec={rec}, max_err={max_err}");
        }

        // Deterministic output.
        let q2 = quantize_2bit(&vec);
        assert_eq!(q, q2);

        // Raw bytes = 256, packed = 16, packed + min/max = 24 -> > 10x compression.
        let raw_bytes = dims * std::mem::size_of::<f32>();
        let quantized_bytes = q.packed_2bit.len() + 2 * std::mem::size_of::<f32>();
        assert!(raw_bytes as f32 / quantized_bytes as f32 > 4.0);
    }

    #[test]
    fn test_quantize_constant_and_empty_vectors() {
        let empty = quantize_2bit(&[]);
        assert_eq!(empty.dims, 0);
        assert!(empty.packed_2bit.is_empty());
        assert!(dequantize_2bit(&empty).is_empty());

        let constant = vec![0.42_f32; 8];
        let q = quantize_2bit(&constant);
        let dq = dequantize_2bit(&q);
        assert_eq!(dq.len(), 8);
        for v in dq {
            assert!((v - 0.42).abs() < 1e-6);
        }
    }

    #[test]
    fn test_maxsim_ranking_determinism_and_tiebreak() {
        let dir = tempdir().expect("tempdir");
        let store = ColbertMaxSimStore::open(dir.path()).expect("open");

        let docs = vec![
            DocumentTokensInput {
                doc_id: "doc-c".to_string(),
                token_vectors: vec![vec![1.0, 0.0, 0.0, 0.0], vec![0.0, 1.0, 0.0, 0.0]],
            },
            DocumentTokensInput {
                doc_id: "doc-a".to_string(),
                token_vectors: vec![vec![1.0, 0.0, 0.0, 0.0], vec![0.0, 1.0, 0.0, 0.0]],
            },
            DocumentTokensInput {
                doc_id: "doc-b".to_string(),
                token_vectors: vec![vec![0.0, 0.0, 1.0, 0.0], vec![0.0, 0.0, 0.0, 1.0]],
            },
        ];

        let rec =
            store.create("t1", "actor1", None, sample_req("maxsim-test", 4, docs)).expect("create");

        let resp = store
            .score_maxsim(
                "t1",
                &rec.id,
                MaxSimScoreRequest {
                    query_token_vectors: vec![vec![1.0, 0.0, 0.0, 0.0], vec![0.0, 1.0, 0.0, 0.0]],
                    top_k: 10,
                },
            )
            .expect("score");

        assert_eq!(resp.collection_id, rec.id);
        assert!(!resp.degraded);
        assert!(resp.zero_egress_local);
        assert_eq!(resp.results.len(), 3);
        // Tie between doc-a and doc-c breaks by doc_id ascending.
        assert_eq!(resp.results[0].doc_id, "doc-a");
        assert_eq!(resp.results[1].doc_id, "doc-c");
        assert_eq!(resp.results[2].doc_id, "doc-b");
        assert_eq!(resp.results[0].maxsim_score, resp.results[1].maxsim_score);
        assert!(resp.results[0].maxsim_score > resp.results[2].maxsim_score);
        assert_eq!(resp.results[0].matched_tokens, 2);
    }

    #[test]
    fn test_crud_lifecycle() {
        let dir = tempdir().expect("tempdir");
        let store = ColbertMaxSimStore::open(dir.path()).expect("open");
        assert_eq!(store.schema_version().expect("schema"), Some("1".to_string()));

        let docs = vec![DocumentTokensInput {
            doc_id: "d1".to_string(),
            token_vectors: vec![vec![0.1; 16], vec![0.9; 16]],
        }];

        let created = store
            .create("tenant-a", "user-1", None, sample_req("Initial", 16, docs))
            .expect("create");
        assert_eq!(created.version, 1);
        assert_eq!(created.name, "Initial");
        assert_eq!(created.documents.len(), 1);
        assert!(created.documents[0].compression_ratio > 4.0);

        let fetched = store.get("tenant-a", &created.id).expect("get");
        assert_eq!(fetched, created);

        let listed = store.list("tenant-a").expect("list");
        assert_eq!(listed.len(), 1);

        let updated = store
            .update(
                "tenant-a",
                "user-2",
                &created.id,
                UpdateColbertCollectionRequest {
                    expected_version: 1,
                    name: Some("Renamed".to_string()),
                    documents: Some(vec![
                        DocumentTokensInput {
                            doc_id: "d1".to_string(),
                            token_vectors: vec![vec![0.2; 16]],
                        },
                        DocumentTokensInput {
                            doc_id: "d2".to_string(),
                            token_vectors: vec![vec![0.8; 16]],
                        },
                    ]),
                },
            )
            .expect("update");
        assert_eq!(updated.version, 2);
        assert_eq!(updated.name, "Renamed");
        assert_eq!(updated.documents.len(), 2);

        store.delete("tenant-a", "user-2", &created.id).expect("delete");
        assert!(matches!(store.get("tenant-a", &created.id), Err(ColbertError::NotFound(_))));
        assert!(store.list("tenant-a").expect("list").is_empty());
    }

    #[test]
    fn test_lmdb_reopen_persistence() {
        let dir = tempdir().expect("tempdir");
        let id = {
            let store = ColbertMaxSimStore::open(dir.path()).expect("open 1");
            let rec = store
                .create(
                    "t-persist",
                    "actor-1",
                    Some("idem-p1"),
                    sample_req(
                        "PersistMe",
                        16,
                        vec![DocumentTokensInput {
                            doc_id: "doc-1".to_string(),
                            token_vectors: vec![vec![0.5; 16]],
                        }],
                    ),
                )
                .expect("create");
            store.set_degraded_mode("t-persist", "actor-1", true).expect("degrade");
            rec.id
        };

        let store2 = ColbertMaxSimStore::open(dir.path()).expect("open 2");
        let fetched = store2.get("t-persist", &id).expect("get after reopen");
        assert_eq!(fetched.name, "PersistMe");
        assert!(store2.is_degraded("t-persist").expect("is_degraded"));
        let events = store2.list_events("t-persist").expect("events");
        assert_eq!(events.len(), 2);
    }

    #[test]
    fn test_cross_tenant_idor_isolation() {
        let dir = tempdir().expect("tempdir");
        let store = ColbertMaxSimStore::open(dir.path()).expect("open");

        let rec = store
            .create(
                "tenant-a",
                "actor-a",
                None,
                sample_req(
                    "PrivateA",
                    4,
                    vec![DocumentTokensInput {
                        doc_id: "doc-a".to_string(),
                        token_vectors: vec![vec![1.0, 0.0, 0.0, 0.0]],
                    }],
                ),
            )
            .expect("create");

        assert!(matches!(store.get("tenant-b", &rec.id), Err(ColbertError::NotFound(_))));
        assert!(store.list("tenant-b").expect("list b").is_empty());
        assert!(matches!(
            store.update(
                "tenant-b",
                "actor-b",
                &rec.id,
                UpdateColbertCollectionRequest {
                    expected_version: 1,
                    name: Some("Hacked".to_string()),
                    documents: None,
                }
            ),
            Err(ColbertError::NotFound(_))
        ));
        assert!(matches!(
            store.delete("tenant-b", "actor-b", &rec.id),
            Err(ColbertError::NotFound(_))
        ));
        assert!(matches!(
            store.score_maxsim(
                "tenant-b",
                &rec.id,
                MaxSimScoreRequest {
                    query_token_vectors: vec![vec![1.0, 0.0, 0.0, 0.0]],
                    top_k: 5,
                }
            ),
            Err(ColbertError::NotFound(_))
        ));
        assert!(store.list_events("tenant-b").expect("events b").is_empty());
        assert!(!store.is_degraded("tenant-b").expect("degraded b"));
    }

    #[test]
    fn test_idempotency_key_returns_existing_without_duplicate_event() {
        let dir = tempdir().expect("tempdir");
        let store = ColbertMaxSimStore::open(dir.path()).expect("open");

        let r1 = store
            .create("t1", "a1", Some("req-123"), sample_req("First", 4, vec![]))
            .expect("create 1");
        let r2 = store
            .create("t1", "a1", Some("req-123"), sample_req("Second", 4, vec![]))
            .expect("create 2");

        assert_eq!(r1.id, r2.id);
        assert_eq!(r2.name, "First");
        assert_eq!(store.list("t1").expect("list").len(), 1);
        assert_eq!(store.list_events("t1").expect("events").len(), 1);
    }

    #[test]
    fn test_optimistic_lock_version_conflict() {
        let dir = tempdir().expect("tempdir");
        let store = ColbertMaxSimStore::open(dir.path()).expect("open");

        let rec =
            store.create("t1", "a1", None, sample_req("LockTest", 4, vec![])).expect("create");

        let err = store
            .update(
                "t1",
                "a1",
                &rec.id,
                UpdateColbertCollectionRequest {
                    expected_version: 99,
                    name: Some("Stale".to_string()),
                    documents: None,
                },
            )
            .expect_err("expected conflict");

        match err {
            ColbertError::VersionConflict { expected, actual } => {
                assert_eq!(expected, 99);
                assert_eq!(actual, 1);
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn test_dimension_mismatch_rejected() {
        let dir = tempdir().expect("tempdir");
        let store = ColbertMaxSimStore::open(dir.path()).expect("open");

        // Create mismatch.
        let err = store
            .create(
                "t1",
                "a1",
                None,
                sample_req(
                    "BadDocs",
                    4,
                    vec![DocumentTokensInput {
                        doc_id: "d1".to_string(),
                        token_vectors: vec![vec![1.0, 2.0]],
                    }],
                ),
            )
            .expect_err("expected dim mismatch");
        assert!(matches!(err, ColbertError::DimensionMismatch { expected: 4, actual: 2 }));

        // Valid create, then mismatch on update and score_maxsim.
        let rec =
            store.create("t1", "a1", None, sample_req("GoodDims", 4, vec![])).expect("create");

        let upd_err = store
            .update(
                "t1",
                "a1",
                &rec.id,
                UpdateColbertCollectionRequest {
                    expected_version: 1,
                    name: None,
                    documents: Some(vec![DocumentTokensInput {
                        doc_id: "d1".to_string(),
                        token_vectors: vec![vec![1.0; 6]],
                    }]),
                },
            )
            .expect_err("expected update dim mismatch");
        assert!(matches!(upd_err, ColbertError::DimensionMismatch { expected: 4, actual: 6 }));

        let score_err = store
            .score_maxsim(
                "t1",
                &rec.id,
                MaxSimScoreRequest { query_token_vectors: vec![vec![1.0; 3]], top_k: 5 },
            )
            .expect_err("expected query dim mismatch");
        assert!(matches!(score_err, ColbertError::DimensionMismatch { expected: 4, actual: 3 }));
    }

    #[test]
    fn test_degraded_mode_caps_query_tokens_to_four() {
        let dir = tempdir().expect("tempdir");
        let store = ColbertMaxSimStore::open(dir.path()).expect("open");

        let rec = store
            .create(
                "t-deg",
                "a1",
                None,
                sample_req(
                    "CapTest",
                    4,
                    vec![DocumentTokensInput {
                        doc_id: "doc-1".to_string(),
                        token_vectors: vec![vec![1.0, 0.0, 0.0, 0.0]],
                    }],
                ),
            )
            .expect("create");

        let query_tokens = vec![vec![1.0, 0.0, 0.0, 0.0]; 6];

        let normal = store
            .score_maxsim(
                "t-deg",
                &rec.id,
                MaxSimScoreRequest { query_token_vectors: query_tokens.clone(), top_k: 5 },
            )
            .expect("normal score");
        assert!(!normal.degraded);
        assert_eq!(normal.results[0].matched_tokens, 6);

        store.set_degraded_mode("t-deg", "a1", true).expect("set degraded");
        assert!(store.is_degraded("t-deg").expect("is degraded"));

        let degraded = store
            .score_maxsim(
                "t-deg",
                &rec.id,
                MaxSimScoreRequest { query_token_vectors: query_tokens, top_k: 5 },
            )
            .expect("degraded score");
        assert!(degraded.degraded);
        assert_eq!(degraded.results[0].matched_tokens, 4);
        assert!(degraded.results[0].maxsim_score < normal.results[0].maxsim_score);
    }

    #[test]
    fn test_cascading_delete_and_event_survival() {
        let dir = tempdir().expect("tempdir");
        let store = ColbertMaxSimStore::open(dir.path()).expect("open");

        let rec = store
            .create(
                "t-ev",
                "actor-x",
                None,
                sample_req(
                    "AuditMe",
                    4,
                    vec![DocumentTokensInput {
                        doc_id: "d1".to_string(),
                        token_vectors: vec![vec![0.1, 0.2, 0.3, 0.4]],
                    }],
                ),
            )
            .expect("create");

        store
            .update(
                "t-ev",
                "actor-x",
                &rec.id,
                UpdateColbertCollectionRequest {
                    expected_version: 1,
                    name: Some("AuditMeV2".to_string()),
                    documents: None,
                },
            )
            .expect("update");

        store.delete("t-ev", "actor-x", &rec.id).expect("delete");
        assert!(matches!(store.get("t-ev", &rec.id), Err(ColbertError::NotFound(_))));

        let events = store.list_events("t-ev").expect("list events");
        assert_eq!(events.len(), 3);
        let types: Vec<&str> = events.iter().map(|e| e.r#type.as_str()).collect();
        assert!(types.contains(&"com.granola.colbert.collection.created.v1"));
        assert!(types.contains(&"com.granola.colbert.collection.updated.v1"));
        assert!(types.contains(&"com.granola.colbert.collection.deleted.v1"));
        for ev in &events {
            assert_eq!(ev.specversion, "1.0");
            assert_eq!(ev.tenant_id, "t-ev");
            assert_eq!(ev.actor_id, "actor-x");
            assert_eq!(ev.subject, rec.id);
        }
    }

    #[test]
    fn test_validation_and_top_k_clamping() {
        let dir = tempdir().expect("tempdir");
        let store = ColbertMaxSimStore::open(dir.path()).expect("open");

        assert!(matches!(
            store.create("t1", "a1", None, sample_req("   ", 4, vec![])),
            Err(ColbertError::InvalidInput(_))
        ));
        assert!(matches!(
            store.create("t1", "a1", None, sample_req("Tiny", 1, vec![])),
            Err(ColbertError::InvalidInput(_))
        ));
        assert!(matches!(
            store.create("t1", "a1", None, sample_req("Huge", 1025, vec![])),
            Err(ColbertError::InvalidInput(_))
        ));
        assert!(matches!(
            store.create(
                "t1",
                "a1",
                None,
                CreateColbertCollectionRequest {
                    name: "BadBits".to_string(),
                    token_dims: 4,
                    residual_bits: 4,
                    documents: vec![],
                }
            ),
            Err(ColbertError::InvalidInput(_))
        ));

        let docs = vec![
            DocumentTokensInput {
                doc_id: "d1".to_string(),
                token_vectors: vec![vec![1.0, 0.0, 0.0, 0.0]],
            },
            DocumentTokensInput {
                doc_id: "d2".to_string(),
                token_vectors: vec![vec![0.0, 1.0, 0.0, 0.0]],
            },
        ];
        let rec = store.create("t1", "a1", None, sample_req("Clamp", 4, docs)).expect("create");

        // top_k = 0 clamps to 1.
        let clamped_low = store
            .score_maxsim(
                "t1",
                &rec.id,
                MaxSimScoreRequest {
                    query_token_vectors: vec![vec![1.0, 0.0, 0.0, 0.0]],
                    top_k: 0,
                },
            )
            .expect("clamp low");
        assert_eq!(clamped_low.results.len(), 1);
        assert_eq!(clamped_low.results[0].doc_id, "d1");

        // Empty query vector list rejected.
        assert!(matches!(
            store.score_maxsim(
                "t1",
                &rec.id,
                MaxSimScoreRequest { query_token_vectors: vec![], top_k: 5 }
            ),
            Err(ColbertError::InvalidInput(_))
        ));
    }
}
