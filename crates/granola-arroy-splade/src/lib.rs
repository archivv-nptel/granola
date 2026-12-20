use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use heed::types::{SerdeJson, Str};
use heed::{Database, Env, EnvOpenOptions, WithoutTls};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub const SCHEMA_VERSION: &str = "20261219_batch9_f42_v1";
pub const EVENT_TYPE: &str = "com.strataiq.r24.hybrid_arroy_hnsw_learned_sparse_splade.v1";
pub const EVENT_SOURCE: &str = "granola-arroy-splade";
const LMDB_MAP_SIZE_BYTES: usize = 64 * 1024 * 1024;
const LMDB_MAX_DBS: u32 = 8;

#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum ArroySpladeError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("storage error: {0}")]
    Storage(String),
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct HybridDocEntry {
    pub doc_id: String,
    pub bm25_tokens: Vec<String>,
    pub dense_vec: Vec<f32>,
    pub sparse_weights: Vec<(String, f32)>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct HybridSpladeIndexRecord {
    pub id: String,
    pub tenant_id: String,
    pub index_name: String,
    pub dense_dim: usize,
    pub hnsw_m: u32,
    pub hnsw_ef_construction: u32,
    pub splade_top_k_prune: usize,
    pub rrf_k: f32,
    pub bm25_weight: f32,
    pub dense_weight: f32,
    pub sparse_weight: f32,
    pub docs: Vec<HybridDocEntry>,
    pub index_digest_sha256: String,
    pub version: u64,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct CreateHybridIndexInput {
    pub id: Option<String>,
    pub index_name: String,
    pub dense_dim: usize,
    pub hnsw_m: u32,
    pub hnsw_ef_construction: u32,
    pub splade_top_k_prune: usize,
    pub rrf_k: f32,
    pub bm25_weight: f32,
    pub dense_weight: f32,
    pub sparse_weight: f32,
    pub docs: Vec<HybridDocEntry>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct UpdateHybridIndexInput {
    pub expected_version: u64,
    pub index_name: Option<String>,
    pub splade_top_k_prune: Option<usize>,
    pub rrf_k: Option<f32>,
    pub bm25_weight: Option<f32>,
    pub dense_weight: Option<f32>,
    pub sparse_weight: Option<f32>,
    pub docs: Option<Vec<HybridDocEntry>>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct HybridSearchInput {
    pub query_tokens: Vec<String>,
    pub query_dense: Vec<f32>,
    pub query_sparse: Vec<(String, f32)>,
    pub top_k: usize,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct HybridSearchHit {
    pub doc_id: String,
    pub rrf_score: f64,
    pub bm25_score: f64,
    pub dense_cosine: f64,
    pub sparse_dot: f64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct HybridSearchResult {
    pub index_id: String,
    pub hits: Vec<HybridSearchHit>,
    pub pruned_sparse_limit: usize,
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

pub struct ArroySpladeStore {
    env: Env<WithoutTls>,
    indexes: Database<'static, Str, SerdeJson<HybridSpladeIndexRecord>>,
    idempotency: Database<'static, Str, Str>,
    events: Database<'static, Str, SerdeJson<CloudEventEnvelope>>,
    degraded: Database<'static, Str, SerdeJson<DegradedModeState>>,
    meta: Database<'static, Str, Str>,
}

impl ArroySpladeStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, ArroySpladeError> {
        let dir = path.as_ref();
        fs::create_dir_all(dir).map_err(storage_err)?;

        let mut opts = EnvOpenOptions::new().read_txn_without_tls();
        opts.max_dbs(LMDB_MAX_DBS).map_size(LMDB_MAP_SIZE_BYTES);
        let env: Env<WithoutTls> = unsafe { opts.open(dir) }.map_err(storage_err)?;

        let wtxn = env.write_txn().map_err(storage_err)?;
        let heed::CommitOrAbort::Commit((indexes, idempotency, events, degraded, meta)) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, heed::Error> {
                let indexes = dbo.create_database(wtxn, Some("indexes"))?;
                let idempotency = dbo.create_database(wtxn, Some("idempotency"))?;
                let events = dbo.create_database(wtxn, Some("events"))?;
                let degraded = dbo.create_database(wtxn, Some("degraded"))?;
                let meta = dbo.create_database(wtxn, Some("meta"))?;
                meta.put(wtxn, "schema_version", SCHEMA_VERSION)?;
                Ok(heed::CommitOrAbort::<_, ()>::Commit((
                    indexes,
                    idempotency,
                    events,
                    degraded,
                    meta,
                )))
            })
            .map_err(|e| ArroySpladeError::Storage(format!("lmdb init failed: {e:?}")))?
        else {
            return Err(ArroySpladeError::Storage("lmdb init aborted".to_string()));
        };

        Ok(Self { env, indexes, idempotency, events, degraded, meta })
    }

    pub fn schema_version(&self) -> Result<Option<String>, ArroySpladeError> {
        let rtxn = self.env.read_txn().map_err(storage_err)?;
        let value =
            self.meta.get(&rtxn, "schema_version").map_err(storage_err)?.map(ToOwned::to_owned);
        Ok(value)
    }

    pub fn create_index(
        &self,
        tenant_id: &str,
        actor_id: &str,
        idempotency_key: Option<&str>,
        input: CreateHybridIndexInput,
    ) -> Result<(HybridSpladeIndexRecord, bool), ArroySpladeError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("actor_id", actor_id)?;

        let mut wtxn = self.env.write_txn().map_err(storage_err)?;

        if let Some(raw_key) = idempotency_key {
            validate_non_empty("idempotency_key", raw_key)?;
            let idem_db_key = composite_key(tenant_id, raw_key);
            if let Some(existing_id) =
                self.idempotency.get(&wtxn, &idem_db_key).map_err(storage_err)?
            {
                let idx_key = composite_key(tenant_id, existing_id);
                if let Some(existing) = self.indexes.get(&wtxn, &idx_key).map_err(storage_err)? {
                    return Ok((existing, true));
                }
            }
        }

        validate_index_params(
            &input.index_name,
            input.dense_dim,
            input.hnsw_m,
            input.hnsw_ef_construction,
            input.splade_top_k_prune,
            input.rrf_k,
            input.bm25_weight,
            input.dense_weight,
            input.sparse_weight,
        )?;

        let docs = validate_and_prune_docs(input.docs, input.dense_dim, input.splade_top_k_prune)?;

        let id = match input.id {
            Some(ref custom_id) => {
                validate_non_empty("id", custom_id)?;
                custom_id.trim().to_string()
            }
            None => Uuid::new_v4().to_string(),
        };

        let idx_key = composite_key(tenant_id, &id);
        if self.indexes.get(&wtxn, &idx_key).map_err(storage_err)?.is_some() {
            return Err(ArroySpladeError::Conflict(format!(
                "index '{id}' already exists for tenant '{tenant_id}'"
            )));
        }

        let now = now_ms();
        let digest = compute_index_digest(
            &input.index_name,
            input.dense_dim,
            input.hnsw_m,
            input.hnsw_ef_construction,
            input.splade_top_k_prune,
            input.rrf_k,
            input.bm25_weight,
            input.dense_weight,
            input.sparse_weight,
            &docs,
        );

        let record = HybridSpladeIndexRecord {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            index_name: input.index_name.trim().to_string(),
            dense_dim: input.dense_dim,
            hnsw_m: input.hnsw_m,
            hnsw_ef_construction: input.hnsw_ef_construction,
            splade_top_k_prune: input.splade_top_k_prune,
            rrf_k: input.rrf_k,
            bm25_weight: input.bm25_weight,
            dense_weight: input.dense_weight,
            sparse_weight: input.sparse_weight,
            docs,
            index_digest_sha256: digest,
            version: 1,
            created_at_ms: now,
            updated_at_ms: now,
        };

        self.indexes.put(&mut wtxn, &idx_key, &record).map_err(storage_err)?;

        if let Some(raw_key) = idempotency_key {
            let idem_db_key = composite_key(tenant_id, raw_key);
            self.idempotency.put(&mut wtxn, &idem_db_key, &id).map_err(storage_err)?;
        }

        self.append_event(
            &mut wtxn,
            tenant_id,
            actor_id,
            &id,
            now,
            serde_json::json!({
                "action": "index.created",
                "index_id": record.id,
                "version": record.version,
                "doc_count": record.docs.len(),
                "splade_top_k_prune": record.splade_top_k_prune,
                "index_digest_sha256": record.index_digest_sha256,
            }),
        )?;

        wtxn.commit().map_err(storage_err)?;
        Ok((record, false))
    }

    pub fn get_index(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<HybridSpladeIndexRecord, ArroySpladeError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("id", id)?;

        let rtxn = self.env.read_txn().map_err(storage_err)?;
        let key = composite_key(tenant_id, id);
        self.indexes
            .get(&rtxn, &key)
            .map_err(storage_err)?
            .ok_or_else(|| ArroySpladeError::NotFound(format!("index '{id}' not found")))
    }

    pub fn list_indexes(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<HybridSpladeIndexRecord>, ArroySpladeError> {
        validate_non_empty("tenant_id", tenant_id)?;

        let rtxn = self.env.read_txn().map_err(storage_err)?;
        let prefix = tenant_prefix(tenant_id);
        let mut results = Vec::new();
        for item in self.indexes.prefix_iter(&rtxn, &prefix).map_err(storage_err)? {
            let (_k, record) = item.map_err(storage_err)?;
            results.push(record);
        }
        Ok(results)
    }

    pub fn update_index(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        input: UpdateHybridIndexInput,
    ) -> Result<HybridSpladeIndexRecord, ArroySpladeError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("actor_id", actor_id)?;
        validate_non_empty("id", id)?;

        let mut wtxn = self.env.write_txn().map_err(storage_err)?;
        let key = composite_key(tenant_id, id);
        let mut record = self
            .indexes
            .get(&wtxn, &key)
            .map_err(storage_err)?
            .ok_or_else(|| ArroySpladeError::NotFound(format!("index '{id}' not found")))?;

        if record.version != input.expected_version {
            return Err(ArroySpladeError::Conflict(format!(
                "version mismatch for index '{id}': expected {}, actual {}",
                input.expected_version, record.version
            )));
        }

        let new_index_name = input
            .index_name
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|| record.index_name.clone());
        let new_prune = input.splade_top_k_prune.unwrap_or(record.splade_top_k_prune);
        let new_rrf_k = input.rrf_k.unwrap_or(record.rrf_k);
        let new_bm25_weight = input.bm25_weight.unwrap_or(record.bm25_weight);
        let new_dense_weight = input.dense_weight.unwrap_or(record.dense_weight);
        let new_sparse_weight = input.sparse_weight.unwrap_or(record.sparse_weight);

        validate_index_params(
            &new_index_name,
            record.dense_dim,
            record.hnsw_m,
            record.hnsw_ef_construction,
            new_prune,
            new_rrf_k,
            new_bm25_weight,
            new_dense_weight,
            new_sparse_weight,
        )?;

        let raw_docs = match input.docs {
            Some(docs) => docs,
            None => record.docs.clone(),
        };
        let new_docs = validate_and_prune_docs(raw_docs, record.dense_dim, new_prune)?;

        let now = now_ms();
        record.index_name = new_index_name;
        record.splade_top_k_prune = new_prune;
        record.rrf_k = new_rrf_k;
        record.bm25_weight = new_bm25_weight;
        record.dense_weight = new_dense_weight;
        record.sparse_weight = new_sparse_weight;
        record.docs = new_docs;
        record.index_digest_sha256 = compute_index_digest(
            &record.index_name,
            record.dense_dim,
            record.hnsw_m,
            record.hnsw_ef_construction,
            record.splade_top_k_prune,
            record.rrf_k,
            record.bm25_weight,
            record.dense_weight,
            record.sparse_weight,
            &record.docs,
        );
        record.version += 1;
        record.updated_at_ms = now;

        self.indexes.put(&mut wtxn, &key, &record).map_err(storage_err)?;

        self.append_event(
            &mut wtxn,
            tenant_id,
            actor_id,
            id,
            now,
            serde_json::json!({
                "action": "index.updated",
                "index_id": record.id,
                "version": record.version,
                "doc_count": record.docs.len(),
                "splade_top_k_prune": record.splade_top_k_prune,
                "index_digest_sha256": record.index_digest_sha256,
            }),
        )?;

        wtxn.commit().map_err(storage_err)?;
        Ok(record)
    }

    pub fn delete_index(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
    ) -> Result<(), ArroySpladeError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("actor_id", actor_id)?;
        validate_non_empty("id", id)?;

        let mut wtxn = self.env.write_txn().map_err(storage_err)?;
        let key = composite_key(tenant_id, id);
        let existed = self.indexes.delete(&mut wtxn, &key).map_err(storage_err)?;
        if !existed {
            return Err(ArroySpladeError::NotFound(format!("index '{id}' not found")));
        }

        // Cascade delete idempotency keys pointing to this index.
        let prefix = tenant_prefix(tenant_id);
        let mut keys_to_delete = Vec::new();
        for item in self.idempotency.prefix_iter(&wtxn, &prefix).map_err(storage_err)? {
            let (k, target_id) = item.map_err(storage_err)?;
            if target_id == id {
                keys_to_delete.push(k.to_string());
            }
        }
        for k in keys_to_delete {
            self.idempotency.delete(&mut wtxn, &k).map_err(storage_err)?;
        }

        let now = now_ms();
        self.append_event(
            &mut wtxn,
            tenant_id,
            actor_id,
            id,
            now,
            serde_json::json!({
                "action": "index.deleted",
                "index_id": id,
            }),
        )?;

        wtxn.commit().map_err(storage_err)?;
        Ok(())
    }

    pub fn hybrid_search(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        input: HybridSearchInput,
    ) -> Result<HybridSearchResult, ArroySpladeError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("actor_id", actor_id)?;
        validate_non_empty("id", id)?;

        if input.top_k == 0 {
            return Err(ArroySpladeError::Validation("top_k must be greater than 0".to_string()));
        }

        let rtxn = self.env.read_txn().map_err(storage_err)?;
        let key = composite_key(tenant_id, id);
        let record = self
            .indexes
            .get(&rtxn, &key)
            .map_err(storage_err)?
            .ok_or_else(|| ArroySpladeError::NotFound(format!("index '{id}' not found")))?;

        if input.query_dense.len() != record.dense_dim {
            return Err(ArroySpladeError::Validation(format!(
                "query_dense dimension mismatch: expected {}, got {}",
                record.dense_dim,
                input.query_dense.len()
            )));
        }
        validate_dense_vec("query_dense", &input.query_dense)?;
        validate_sparse_weights("query_sparse", &input.query_sparse)?;

        let degraded_mode = self
            .degraded
            .get(&rtxn, tenant_id)
            .map_err(storage_err)?
            .map(|s| s.degraded)
            .unwrap_or(false);

        if record.docs.is_empty() {
            return Ok(HybridSearchResult {
                index_id: record.id,
                hits: Vec::new(),
                pruned_sparse_limit: record.splade_top_k_prune,
                degraded_mode,
            });
        }

        let bm25_scores = compute_bm25_scores(&record.docs, &input.query_tokens);
        let dense_scores: Vec<f64> = record
            .docs
            .iter()
            .map(|doc| cosine_similarity(&doc.dense_vec, &input.query_dense))
            .collect();
        let query_sparse_map = normalize_sparse_map(&input.query_sparse);
        let sparse_scores: Vec<f64> = record
            .docs
            .iter()
            .map(|doc| sparse_dot_product(&doc.sparse_weights, &query_sparse_map))
            .collect();

        let bm25_ranks = compute_ranks(&record.docs, &bm25_scores);
        let dense_ranks = compute_ranks(&record.docs, &dense_scores);
        let sparse_ranks = compute_ranks(&record.docs, &sparse_scores);

        let rrf_k = f64::from(record.rrf_k);
        let w_bm25 = f64::from(record.bm25_weight);
        let w_dense = f64::from(record.dense_weight);
        let w_sparse = f64::from(record.sparse_weight);

        let mut hits: Vec<HybridSearchHit> = record
            .docs
            .iter()
            .enumerate()
            .map(|(i, doc)| {
                let rrf_score = (w_bm25 / (rrf_k + bm25_ranks[i] as f64))
                    + (w_dense / (rrf_k + dense_ranks[i] as f64))
                    + (w_sparse / (rrf_k + sparse_ranks[i] as f64));
                HybridSearchHit {
                    doc_id: doc.doc_id.clone(),
                    rrf_score,
                    bm25_score: bm25_scores[i],
                    dense_cosine: dense_scores[i],
                    sparse_dot: sparse_scores[i],
                }
            })
            .collect();

        hits.sort_by(|a, b| {
            b.rrf_score.total_cmp(&a.rrf_score).then_with(|| a.doc_id.cmp(&b.doc_id))
        });
        hits.truncate(input.top_k);

        Ok(HybridSearchResult {
            index_id: record.id,
            hits,
            pruned_sparse_limit: record.splade_top_k_prune,
            degraded_mode,
        })
    }

    pub fn set_degraded_mode(
        &self,
        tenant_id: &str,
        actor_id: &str,
        degraded: bool,
        reason: Option<String>,
    ) -> Result<DegradedModeState, ArroySpladeError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("actor_id", actor_id)?;

        let mut wtxn = self.env.write_txn().map_err(storage_err)?;
        let now = now_ms();
        let state = DegradedModeState {
            tenant_id: tenant_id.to_string(),
            degraded,
            reason,
            updated_at_ms: now,
        };

        self.degraded.put(&mut wtxn, tenant_id, &state).map_err(storage_err)?;

        self.append_event(
            &mut wtxn,
            tenant_id,
            actor_id,
            tenant_id,
            now,
            serde_json::json!({
                "action": "tenant.degraded_mode_changed",
                "degraded": state.degraded,
                "reason": state.reason,
            }),
        )?;

        wtxn.commit().map_err(storage_err)?;
        Ok(state)
    }

    pub fn is_degraded(&self, tenant_id: &str) -> Result<bool, ArroySpladeError> {
        validate_non_empty("tenant_id", tenant_id)?;
        let rtxn = self.env.read_txn().map_err(storage_err)?;
        Ok(self
            .degraded
            .get(&rtxn, tenant_id)
            .map_err(storage_err)?
            .map(|s| s.degraded)
            .unwrap_or(false))
    }

    pub fn list_events(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<CloudEventEnvelope>, ArroySpladeError> {
        validate_non_empty("tenant_id", tenant_id)?;
        let rtxn = self.env.read_txn().map_err(storage_err)?;
        let prefix = tenant_prefix(tenant_id);
        let mut results = Vec::new();
        for item in self.events.prefix_iter(&rtxn, &prefix).map_err(storage_err)? {
            let (_k, event) = item.map_err(storage_err)?;
            results.push(event);
        }
        Ok(results)
    }

    fn append_event(
        &self,
        wtxn: &mut heed::RwTxn<'_>,
        tenant_id: &str,
        actor_id: &str,
        subject: &str,
        time_ms: u64,
        data: serde_json::Value,
    ) -> Result<(), ArroySpladeError> {
        let prefix = tenant_prefix(tenant_id);
        let mut last_seq = 0u64;
        for item in self.events.prefix_iter(wtxn, &prefix).map_err(storage_err)? {
            let (k, _v) = item.map_err(storage_err)?;
            if let Some(seq_str) = k.strip_prefix(&prefix) {
                if let Ok(seq) = seq_str.parse::<u64>() {
                    last_seq = seq;
                }
            }
        }
        let next_seq = last_seq + 1;
        let event_key = format!("{tenant_id}\0{next_seq:020}");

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

        self.events.put(wtxn, &event_key, &envelope).map_err(storage_err)?;
        Ok(())
    }
}

fn storage_err(err: impl std::fmt::Display) -> ArroySpladeError {
    ArroySpladeError::Storage(err.to_string())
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

fn validate_non_empty(field: &str, value: &str) -> Result<(), ArroySpladeError> {
    if value.trim().is_empty() {
        return Err(ArroySpladeError::Validation(format!("{field} must not be empty")));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn validate_index_params(
    index_name: &str,
    dense_dim: usize,
    hnsw_m: u32,
    hnsw_ef_construction: u32,
    splade_top_k_prune: usize,
    rrf_k: f32,
    bm25_weight: f32,
    dense_weight: f32,
    sparse_weight: f32,
) -> Result<(), ArroySpladeError> {
    validate_non_empty("index_name", index_name)?;
    if dense_dim == 0 {
        return Err(ArroySpladeError::Validation("dense_dim must be greater than 0".to_string()));
    }
    if hnsw_m == 0 {
        return Err(ArroySpladeError::Validation("hnsw_m must be greater than 0".to_string()));
    }
    if hnsw_ef_construction == 0 {
        return Err(ArroySpladeError::Validation(
            "hnsw_ef_construction must be greater than 0".to_string(),
        ));
    }
    if splade_top_k_prune == 0 {
        return Err(ArroySpladeError::Validation(
            "splade_top_k_prune must be greater than 0".to_string(),
        ));
    }
    if !rrf_k.is_finite() || rrf_k <= 0.0 {
        return Err(ArroySpladeError::Validation(
            "rrf_k must be finite and greater than 0".to_string(),
        ));
    }
    for (name, weight) in [
        ("bm25_weight", bm25_weight),
        ("dense_weight", dense_weight),
        ("sparse_weight", sparse_weight),
    ] {
        if !weight.is_finite() || weight < 0.0 {
            return Err(ArroySpladeError::Validation(format!(
                "{name} must be finite and non-negative"
            )));
        }
    }
    Ok(())
}

fn validate_dense_vec(field: &str, vec: &[f32]) -> Result<(), ArroySpladeError> {
    if vec.iter().any(|v| !v.is_finite()) {
        return Err(ArroySpladeError::Validation(format!(
            "{field} must contain only finite floats"
        )));
    }
    Ok(())
}

fn validate_sparse_weights(field: &str, weights: &[(String, f32)]) -> Result<(), ArroySpladeError> {
    for (term, w) in weights {
        if term.trim().is_empty() {
            return Err(ArroySpladeError::Validation(format!(
                "{field} must not contain empty terms"
            )));
        }
        if !w.is_finite() || *w < 0.0 {
            return Err(ArroySpladeError::Validation(format!(
                "{field} must contain only finite non-negative weights"
            )));
        }
    }
    Ok(())
}

fn prune_sparse_weights(weights: Vec<(String, f32)>, top_k_prune: usize) -> Vec<(String, f32)> {
    let mut merged: BTreeMap<String, f32> = BTreeMap::new();
    for (term, w) in weights {
        if w > 0.0 {
            let norm = term.trim().to_ascii_lowercase();
            let entry = merged.entry(norm).or_insert(0.0);
            *entry += w;
        }
    }

    let mut pruned: Vec<(String, f32)> = merged.into_iter().collect();
    pruned.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    pruned.truncate(top_k_prune);
    pruned
}

fn validate_and_prune_docs(
    docs: Vec<HybridDocEntry>,
    dense_dim: usize,
    splade_top_k_prune: usize,
) -> Result<Vec<HybridDocEntry>, ArroySpladeError> {
    let mut seen = HashSet::with_capacity(docs.len());
    let mut out = Vec::with_capacity(docs.len());

    for doc in docs {
        validate_non_empty("doc_id", &doc.doc_id)?;
        let doc_id = doc.doc_id.trim().to_string();
        if !seen.insert(doc_id.clone()) {
            return Err(ArroySpladeError::Validation(format!("duplicate doc_id '{doc_id}'")));
        }
        if doc.dense_vec.len() != dense_dim {
            return Err(ArroySpladeError::Validation(format!(
                "doc '{doc_id}' dense_vec dimension mismatch: expected {dense_dim}, got {}",
                doc.dense_vec.len()
            )));
        }
        validate_dense_vec("dense_vec", &doc.dense_vec)?;
        validate_sparse_weights("sparse_weights", &doc.sparse_weights)?;

        let pruned_sparse = prune_sparse_weights(doc.sparse_weights, splade_top_k_prune);
        let normalized_tokens = doc
            .bm25_tokens
            .into_iter()
            .map(|t| t.trim().to_ascii_lowercase())
            .filter(|t| !t.is_empty())
            .collect();

        out.push(HybridDocEntry {
            doc_id,
            bm25_tokens: normalized_tokens,
            dense_vec: doc.dense_vec,
            sparse_weights: pruned_sparse,
        });
    }

    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn compute_index_digest(
    index_name: &str,
    dense_dim: usize,
    hnsw_m: u32,
    hnsw_ef_construction: u32,
    splade_top_k_prune: usize,
    rrf_k: f32,
    bm25_weight: f32,
    dense_weight: f32,
    sparse_weight: f32,
    docs: &[HybridDocEntry],
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(index_name.trim().as_bytes());
    hasher.update((dense_dim as u64).to_le_bytes());
    hasher.update(hnsw_m.to_le_bytes());
    hasher.update(hnsw_ef_construction.to_le_bytes());
    hasher.update((splade_top_k_prune as u64).to_le_bytes());
    hasher.update(rrf_k.to_bits().to_le_bytes());
    hasher.update(bm25_weight.to_bits().to_le_bytes());
    hasher.update(dense_weight.to_bits().to_le_bytes());
    hasher.update(sparse_weight.to_bits().to_le_bytes());
    hasher.update((docs.len() as u64).to_le_bytes());

    for doc in docs {
        hasher.update((doc.doc_id.len() as u64).to_le_bytes());
        hasher.update(doc.doc_id.as_bytes());
        hasher.update((doc.bm25_tokens.len() as u64).to_le_bytes());
        for tok in &doc.bm25_tokens {
            hasher.update((tok.len() as u64).to_le_bytes());
            hasher.update(tok.as_bytes());
        }
        for val in &doc.dense_vec {
            hasher.update(val.to_bits().to_le_bytes());
        }
        hasher.update((doc.sparse_weights.len() as u64).to_le_bytes());
        for (term, w) in &doc.sparse_weights {
            hasher.update((term.len() as u64).to_le_bytes());
            hasher.update(term.as_bytes());
            hasher.update(w.to_bits().to_le_bytes());
        }
    }

    hex::encode(hasher.finalize())
}

fn compute_bm25_scores(docs: &[HybridDocEntry], query_tokens: &[String]) -> Vec<f64> {
    let n = docs.len() as f64;
    if n == 0.0 || query_tokens.is_empty() {
        return vec![0.0; docs.len()];
    }

    let query_terms: Vec<String> = {
        let mut seen = HashSet::new();
        let mut terms = Vec::new();
        for tok in query_tokens {
            let norm = tok.trim().to_ascii_lowercase();
            if !norm.is_empty() && seen.insert(norm.clone()) {
                terms.push(norm);
            }
        }
        terms
    };
    if query_terms.is_empty() {
        return vec![0.0; docs.len()];
    }

    let doc_term_counts: Vec<HashMap<&str, usize>> = docs
        .iter()
        .map(|doc| {
            let mut counts = HashMap::new();
            for tok in &doc.bm25_tokens {
                *counts.entry(tok.as_str()).or_insert(0) += 1;
            }
            counts
        })
        .collect();

    let total_len: usize = docs.iter().map(|d| d.bm25_tokens.len()).sum();
    let avgdl = (total_len as f64) / n;
    if avgdl == 0.0 {
        return vec![0.0; docs.len()];
    }

    let k1 = 1.5_f64;
    let b = 0.75_f64;
    let mut scores = vec![0.0_f64; docs.len()];

    for term in &query_terms {
        let df = doc_term_counts.iter().filter(|counts| counts.contains_key(term.as_str())).count()
            as f64;
        if df == 0.0 {
            continue;
        }
        let idf = ((n - df + 0.5) / (df + 0.5) + 1.0).ln();

        for (i, counts) in doc_term_counts.iter().enumerate() {
            let tf = *counts.get(term.as_str()).unwrap_or(&0) as f64;
            if tf == 0.0 {
                continue;
            }
            let dl = docs[i].bm25_tokens.len() as f64;
            let denom = tf + k1 * (1.0 - b + b * dl / avgdl);
            scores[i] += idf * (tf * (k1 + 1.0)) / denom;
        }
    }

    scores
}

fn cosine_similarity(a: &[f32], b: &[f32]) -> f64 {
    let mut dot = 0.0_f64;
    let mut norm_a = 0.0_f64;
    let mut norm_b = 0.0_f64;

    for (&x, &y) in a.iter().zip(b.iter()) {
        let xf = f64::from(x);
        let yf = f64::from(y);
        dot += xf * yf;
        norm_a += xf * xf;
        norm_b += yf * yf;
    }

    if norm_a == 0.0 || norm_b == 0.0 {
        0.0
    } else {
        dot / (norm_a.sqrt() * norm_b.sqrt())
    }
}

fn normalize_sparse_map(weights: &[(String, f32)]) -> HashMap<String, f64> {
    let mut map = HashMap::new();
    for (term, w) in weights {
        if *w > 0.0 {
            let norm = term.trim().to_ascii_lowercase();
            *map.entry(norm).or_insert(0.0) += f64::from(*w);
        }
    }
    map
}

fn sparse_dot_product(doc_weights: &[(String, f32)], query_weights: &HashMap<String, f64>) -> f64 {
    let mut dot = 0.0_f64;
    for (term, w) in doc_weights {
        if let Some(&qw) = query_weights.get(term.as_str()) {
            dot += f64::from(*w) * qw;
        }
    }
    dot
}

fn compute_ranks(docs: &[HybridDocEntry], scores: &[f64]) -> Vec<usize> {
    let mut order: Vec<usize> = (0..docs.len()).collect();
    order.sort_by(|&a, &b| {
        scores[b].total_cmp(&scores[a]).then_with(|| docs[a].doc_id.cmp(&docs[b].doc_id))
    });

    let mut ranks = vec![0usize; docs.len()];
    for (rank_idx, doc_idx) in order.into_iter().enumerate() {
        ranks[doc_idx] = rank_idx + 1;
    }
    ranks
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn sample_input(id: Option<String>, prune: usize) -> CreateHybridIndexInput {
        CreateHybridIndexInput {
            id,
            index_name: "hybrid-product-index".to_string(),
            dense_dim: 3,
            hnsw_m: 16,
            hnsw_ef_construction: 200,
            splade_top_k_prune: prune,
            rrf_k: 60.0,
            bm25_weight: 1.0,
            dense_weight: 1.0,
            sparse_weight: 1.2,
            docs: vec![
                HybridDocEntry {
                    doc_id: "doc-alpha".to_string(),
                    bm25_tokens: vec![
                        "sku-991".to_string(),
                        "thermal".to_string(),
                        "sensor".to_string(),
                    ],
                    dense_vec: vec![0.1, 0.9, 0.0],
                    sparse_weights: vec![
                        ("sku-991".to_string(), 3.2),
                        ("sensor".to_string(), 1.1),
                        ("noise".to_string(), 0.2),
                    ],
                },
                HybridDocEntry {
                    doc_id: "doc-beta".to_string(),
                    bm25_tokens: vec![
                        "temperature".to_string(),
                        "probe".to_string(),
                        "industrial".to_string(),
                    ],
                    dense_vec: vec![0.95, 0.2, 0.0],
                    sparse_weights: vec![("temp".to_string(), 1.5), ("probe".to_string(), 0.9)],
                },
            ],
        }
    }

    #[test]
    fn crud_and_reopen_persistence() {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("arroy_splade_db");

        let created = {
            let store = ArroySpladeStore::open(&path).expect("open store");
            assert_eq!(
                store.schema_version().expect("schema version").as_deref(),
                Some(SCHEMA_VERSION)
            );
            let (rec, replayed) = store
                .create_index("t1", "actor1", Some("idem-1"), sample_input(None, 2))
                .expect("create");
            assert!(!replayed);
            assert_eq!(rec.version, 1);
            assert_eq!(rec.index_digest_sha256.len(), 64);
            rec
        };

        let store = ArroySpladeStore::open(&path).expect("reopen store");
        let fetched = store.get_index("t1", &created.id).expect("get");
        assert_eq!(fetched, created);

        let listed = store.list_indexes("t1").expect("list");
        assert_eq!(listed.len(), 1);

        let updated = store
            .update_index(
                "t1",
                "actor1",
                &created.id,
                UpdateHybridIndexInput {
                    expected_version: 1,
                    index_name: Some("renamed-index".to_string()),
                    splade_top_k_prune: Some(3),
                    rrf_k: None,
                    bm25_weight: None,
                    dense_weight: None,
                    sparse_weight: None,
                    docs: None,
                },
            )
            .expect("update");
        assert_eq!(updated.version, 2);
        assert_eq!(updated.index_name, "renamed-index");
        assert_ne!(updated.index_digest_sha256, created.index_digest_sha256);
    }

    #[test]
    fn splade_top_k_pruning_enforced() {
        let dir = tempdir().expect("tempdir");
        let store = ArroySpladeStore::open(dir.path()).expect("open");

        let mut input = sample_input(Some("prune-idx".to_string()), 2);
        input.docs[0].sparse_weights = vec![
            ("LOW".to_string(), 0.1),
            ("HIGH".to_string(), 4.5),
            ("MID".to_string(), 2.0),
            ("ZERO".to_string(), 0.0),
        ];

        let (rec, _) = store.create_index("t1", "actor1", None, input).expect("create");
        let pruned = &rec.docs[0].sparse_weights;
        assert_eq!(pruned.len(), 2);
        assert_eq!(pruned[0].0, "high");
        assert_eq!(pruned[1].0, "mid");
    }

    #[test]
    fn tri_modal_rrf_boosts_exact_sku_via_sparse_and_bm25() {
        let dir = tempdir().expect("tempdir");
        let store = ArroySpladeStore::open(dir.path()).expect("open");

        let (rec, _) = store
            .create_index("t1", "actor1", None, sample_input(Some("rrf-idx".to_string()), 5))
            .expect("create");

        let result = store
            .hybrid_search(
                "t1",
                "actor1",
                &rec.id,
                HybridSearchInput {
                    query_tokens: vec!["SKU-991".to_string()],
                    query_dense: vec![1.0, 0.0, 0.0], // favors doc-beta
                    query_sparse: vec![("SKU-991".to_string(), 2.5)], // favors doc-alpha
                    top_k: 2,
                },
            )
            .expect("search");

        assert_eq!(result.hits.len(), 2);
        assert_eq!(result.hits[0].doc_id, "doc-alpha");
        assert!(result.hits[0].bm25_score > 0.0);
        assert!(result.hits[0].sparse_dot > 0.0);
        assert!(result.hits[1].dense_cosine > result.hits[0].dense_cosine);
        assert!(result.hits[0].rrf_score > result.hits[1].rrf_score);
        assert_eq!(result.pruned_sparse_limit, 5);
        assert!(!result.degraded_mode);
    }

    #[test]
    fn deterministic_tie_break_on_equal_rrf_scores() {
        let dir = tempdir().expect("tempdir");
        let store = ArroySpladeStore::open(dir.path()).expect("open");

        let input = CreateHybridIndexInput {
            id: Some("tie-idx".to_string()),
            index_name: "tie-index".to_string(),
            dense_dim: 2,
            hnsw_m: 8,
            hnsw_ef_construction: 64,
            splade_top_k_prune: 4,
            rrf_k: 60.0,
            bm25_weight: 1.0,
            dense_weight: 1.0,
            sparse_weight: 1.0,
            docs: vec![
                HybridDocEntry {
                    doc_id: "doc-z".to_string(),
                    bm25_tokens: vec!["same".to_string()],
                    dense_vec: vec![1.0, 0.0],
                    sparse_weights: vec![("same".to_string(), 1.0)],
                },
                HybridDocEntry {
                    doc_id: "doc-a".to_string(),
                    bm25_tokens: vec!["same".to_string()],
                    dense_vec: vec![1.0, 0.0],
                    sparse_weights: vec![("same".to_string(), 1.0)],
                },
            ],
        };

        store.create_index("t1", "actor1", None, input).expect("create");
        let res = store
            .hybrid_search(
                "t1",
                "actor1",
                "tie-idx",
                HybridSearchInput {
                    query_tokens: vec!["same".to_string()],
                    query_dense: vec![1.0, 0.0],
                    query_sparse: vec![("same".to_string(), 1.0)],
                    top_k: 2,
                },
            )
            .expect("search");
        assert_eq!(res.hits[0].doc_id, "doc-a");
        assert_eq!(res.hits[1].doc_id, "doc-z");
    }

    #[test]
    fn dimension_mismatch_and_invalid_params_return_validation() {
        let dir = tempdir().expect("tempdir");
        let store = ArroySpladeStore::open(dir.path()).expect("open");

        let mut bad_dim = sample_input(None, 3);
        bad_dim.docs[0].dense_vec = vec![1.0, 2.0];
        assert!(matches!(
            store.create_index("t1", "a1", None, bad_dim),
            Err(ArroySpladeError::Validation(_))
        ));

        let mut bad_prune = sample_input(None, 0);
        bad_prune.splade_top_k_prune = 0;
        assert!(matches!(
            store.create_index("t1", "a1", None, bad_prune),
            Err(ArroySpladeError::Validation(_))
        ));

        let mut bad_weight = sample_input(None, 2);
        bad_weight.sparse_weight = -0.5;
        assert!(matches!(
            store.create_index("t1", "a1", None, bad_weight),
            Err(ArroySpladeError::Validation(_))
        ));

        let (rec, _) =
            store.create_index("t1", "a1", None, sample_input(None, 3)).expect("create valid");
        let err = store.hybrid_search(
            "t1",
            "a1",
            &rec.id,
            HybridSearchInput {
                query_tokens: vec![],
                query_dense: vec![1.0],
                query_sparse: vec![],
                top_k: 1,
            },
        );
        assert!(matches!(err, Err(ArroySpladeError::Validation(_))));
    }

    #[test]
    fn idempotency_replay_returns_original_record() {
        let dir = tempdir().expect("tempdir");
        let store = ArroySpladeStore::open(dir.path()).expect("open");

        let (first, replay1) = store
            .create_index("t1", "actor1", Some("req-abc"), sample_input(None, 3))
            .expect("first create");
        let (second, replay2) = store
            .create_index("t1", "actor1", Some("req-abc"), sample_input(None, 1))
            .expect("replayed create");

        assert!(!replay1);
        assert!(replay2);
        assert_eq!(first, second);
        assert_eq!(store.list_indexes("t1").expect("list").len(), 1);
        assert_eq!(store.list_events("t1").expect("events").len(), 1);
    }

    #[test]
    fn optimistic_locking_conflict_on_stale_version() {
        let dir = tempdir().expect("tempdir");
        let store = ArroySpladeStore::open(dir.path()).expect("open");

        let (rec, _) =
            store.create_index("t1", "actor1", None, sample_input(None, 3)).expect("create");

        let err = store.update_index(
            "t1",
            "actor1",
            &rec.id,
            UpdateHybridIndexInput {
                expected_version: 99,
                index_name: Some("should-fail".to_string()),
                splade_top_k_prune: None,
                rrf_k: None,
                bm25_weight: None,
                dense_weight: None,
                sparse_weight: None,
                docs: None,
            },
        );
        assert!(matches!(err, Err(ArroySpladeError::Conflict(_))));
    }

    #[test]
    fn cross_tenant_isolation() {
        let dir = tempdir().expect("tempdir");
        let store = ArroySpladeStore::open(dir.path()).expect("open");

        let (rec, _) = store
            .create_index(
                "tenant-a",
                "actor1",
                Some("shared-key"),
                sample_input(Some("same-id".to_string()), 3),
            )
            .expect("create tenant a");

        assert!(matches!(store.get_index("tenant-b", &rec.id), Err(ArroySpladeError::NotFound(_))));
        assert!(store.list_indexes("tenant-b").expect("list b").is_empty());
        assert!(store.list_events("tenant-b").expect("events b").is_empty());

        let (rec_b, replay_b) = store
            .create_index(
                "tenant-b",
                "actor2",
                Some("shared-key"),
                sample_input(Some("same-id".to_string()), 2),
            )
            .expect("create tenant b");
        assert!(!replay_b);
        assert_eq!(rec_b.tenant_id, "tenant-b");
        assert_eq!(rec_b.splade_top_k_prune, 2);
    }

    #[test]
    fn delete_without_resurrection_and_cloudevents_survive() {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("delete_test");

        let id = {
            let store = ArroySpladeStore::open(&path).expect("open");
            let (rec, _) = store
                .create_index("t1", "actor1", Some("idem-del"), sample_input(None, 3))
                .expect("create");
            store.delete_index("t1", "actor1", &rec.id).expect("delete");

            assert!(matches!(store.get_index("t1", &rec.id), Err(ArroySpladeError::NotFound(_))));
            assert!(matches!(
                store.delete_index("t1", "actor1", &rec.id),
                Err(ArroySpladeError::NotFound(_))
            ));
            rec.id
        };

        let store = ArroySpladeStore::open(&path).expect("reopen");
        assert!(matches!(store.get_index("t1", &id), Err(ArroySpladeError::NotFound(_))));
        assert!(store.list_indexes("t1").expect("list").is_empty());

        let events = store.list_events("t1").expect("events");
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].r#type, EVENT_TYPE);
        assert_eq!(events[1].r#type, EVENT_TYPE);
        assert_eq!(events[1].data["action"], "index.deleted");

        // Idempotency key was cascaded, so reusing it creates a fresh record.
        let (recreated, replayed) = store
            .create_index("t1", "actor1", Some("idem-del"), sample_input(None, 3))
            .expect("recreate with freed key");
        assert!(!replayed);
        assert_ne!(recreated.id, id);
    }

    #[test]
    fn degraded_mode_toggle_and_search_flag() {
        let dir = tempdir().expect("tempdir");
        let store = ArroySpladeStore::open(dir.path()).expect("open");

        assert!(!store.is_degraded("t1").expect("initial"));
        let (rec, _) =
            store.create_index("t1", "actor1", None, sample_input(None, 3)).expect("create");

        let state = store
            .set_degraded_mode("t1", "ops", true, Some("gpu-fallback".to_string()))
            .expect("set degraded");
        assert!(state.degraded);
        assert!(store.is_degraded("t1").expect("is degraded"));
        assert!(!store.is_degraded("t2").expect("other tenant unaffected"));

        let res = store
            .hybrid_search(
                "t1",
                "actor1",
                &rec.id,
                HybridSearchInput {
                    query_tokens: vec!["sensor".to_string()],
                    query_dense: vec![0.1, 0.9, 0.0],
                    query_sparse: vec![("sensor".to_string(), 1.0)],
                    top_k: 1,
                },
            )
            .expect("search in degraded mode");
        assert!(res.degraded_mode);
        assert_eq!(res.hits[0].doc_id, "doc-alpha");

        store.set_degraded_mode("t1", "ops", false, None).expect("clear degraded");
        assert!(!store.is_degraded("t1").expect("cleared"));
    }

    #[test]
    fn empty_corpus_search_returns_empty_hits() {
        let dir = tempdir().expect("tempdir");
        let store = ArroySpladeStore::open(dir.path()).expect("open");

        let mut input = sample_input(Some("empty-idx".to_string()), 3);
        input.docs.clear();
        store.create_index("t1", "actor1", None, input).expect("create empty");

        let res = store
            .hybrid_search(
                "t1",
                "actor1",
                "empty-idx",
                HybridSearchInput {
                    query_tokens: vec!["test".to_string()],
                    query_dense: vec![0.1, 0.2, 0.3],
                    query_sparse: vec![("test".to_string(), 1.0)],
                    top_k: 5,
                },
            )
            .expect("search empty");
        assert!(res.hits.is_empty());
        assert_eq!(res.pruned_sparse_limit, 3);
    }
}
