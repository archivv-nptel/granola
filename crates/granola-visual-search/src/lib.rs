//! R24-F57: Multimodal Image-to-Product & Visual Search.
//!
//! ACID LMDB-backed multimodal visual search index store supporting fused
//! image + text cosine similarity ranking, ephemeral image SHA-256 digesting
//! without persisting raw image payloads, per-tenant degraded-mode fallback to
//! text-only search, optimistic locking, idempotent creation, strict tenant
//! isolation, and immutable CloudEvents 1.0 audit logs.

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

pub const FEATURE_ID: &str = "R24-F57";
pub const SCHEMA_VERSION: &str = "1";
pub const EVENT_SOURCE: &str = "granola-visual-search";
pub const EVENT_TYPE_PREFIX: &str = "com.granola.r24.visual_search";

const DB_RECORDS: &str = "visual_search_records_f57";
const DB_IDEMP: &str = "visual_search_idemp_f57";
const DB_EVENTS: &str = "visual_search_events_f57";
const DB_DEGRADED: &str = "visual_search_degraded_f57";
const DB_META: &str = "visual_search_meta_f57";

const META_SCHEMA_VERSION_KEY: &str = "schema_version";
const MIN_DIMENSIONS: usize = 2;
const MAX_DIMENSIONS: usize = 2048;
const MAX_TOP_K: usize = 100;

#[derive(Debug, Error)]
pub enum VisualSearchError {
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("not found: {0}")]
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

impl From<heed::Error> for VisualSearchError {
    fn from(err: heed::Error) -> Self {
        Self::Storage(err.to_string())
    }
}

impl From<serde_json::Error> for VisualSearchError {
    fn from(err: serde_json::Error) -> Self {
        Self::Serialization(err.to_string())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProductEmbeddingItem {
    pub sku: String,
    pub title: String,
    pub image_vector: Vec<f32>,
    pub text_vector: Vec<f32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct VisualIndexRecord {
    pub id: String,
    pub tenant_id: String,
    pub name: String,
    pub model_name: String,
    pub vector_space_version: String,
    pub dimensions: usize,
    pub image_weight: f32,
    pub items: Vec<ProductEmbeddingItem>,
    pub version: u64,
    pub created_at: u64,
    pub updated_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateVisualIndexRequest {
    pub name: String,
    pub model_name: String,
    pub vector_space_version: String,
    pub dimensions: usize,
    pub image_weight: f32,
    pub items: Vec<ProductEmbeddingItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateVisualIndexRequest {
    pub expected_version: u64,
    pub name: Option<String>,
    pub vector_space_version: Option<String>,
    pub image_weight: Option<f32>,
    pub items: Option<Vec<ProductEmbeddingItem>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VisualSearchQueryRequest {
    pub ephemeral_image_bytes_b64: Option<String>,
    pub query_image_vector: Option<Vec<f32>>,
    pub query_text_vector: Option<Vec<f32>>,
    pub top_k: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct VisualSearchHit {
    pub sku: String,
    pub title: String,
    pub score: f32,
    pub image_score: f32,
    pub text_score: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct VisualSearchQueryResponse {
    pub index_id: String,
    pub vector_space_version: String,
    pub ephemeral_image_sha256: Option<String>,
    pub degraded: bool,
    pub hits: Vec<VisualSearchHit>,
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

pub struct VisualSearchStore {
    env: Env<WithoutTls>,
    records: Database<'static, Str, SerdeJson<VisualIndexRecord>>,
    idemp: Database<'static, Str, Str>,
    events: Database<'static, Str, SerdeJson<CloudEventRecord>>,
    degraded: Database<'static, Str, SerdeJson<bool>>,
    meta: Database<'static, Str, Str>,
}

impl VisualSearchStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, VisualSearchError> {
        let dir = path.as_ref();
        fs::create_dir_all(dir).map_err(|e| VisualSearchError::Storage(e.to_string()))?;

        let env = unsafe {
            EnvOpenOptions::new()
                .read_txn_without_tls()
                .map_size(64 * 1024 * 1024)
                .max_dbs(8)
                .open(dir)?
        };

        let wtxn = env.write_txn()?;
        let CommitOrAbort::Commit((records, idemp, events, degraded, meta)) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, heed::Error> {
                let records = dbo.create_database(wtxn, Some(DB_RECORDS))?;
                let idemp = dbo.create_database(wtxn, Some(DB_IDEMP))?;
                let events = dbo.create_database(wtxn, Some(DB_EVENTS))?;
                let degraded = dbo.create_database(wtxn, Some(DB_DEGRADED))?;
                let meta = dbo.create_database(wtxn, Some(DB_META))?;
                Ok(CommitOrAbort::<_, ()>::Commit((records, idemp, events, degraded, meta)))
            })
            .map_err(|e| VisualSearchError::Storage(format!("lmdb init failed: {e:?}")))?
        else {
            return Err(VisualSearchError::Storage("lmdb init aborted".to_string()));
        };

        let mut wtxn = env.write_txn()?;
        match meta.get(&wtxn, META_SCHEMA_VERSION_KEY)? {
            Some(found) if found == SCHEMA_VERSION => {}
            Some(found) => {
                return Err(VisualSearchError::Storage(format!(
                    "unsupported schema version: expected {SCHEMA_VERSION}, found {found}"
                )));
            }
            None => {
                meta.put(&mut wtxn, META_SCHEMA_VERSION_KEY, SCHEMA_VERSION)?;
            }
        }
        wtxn.commit()?;

        Ok(Self { env, records, idemp, events, degraded, meta })
    }

    pub fn create(
        &self,
        tenant_id: &str,
        actor_id: &str,
        idempotency_key: Option<&str>,
        req: CreateVisualIndexRequest,
    ) -> Result<VisualIndexRecord, VisualSearchError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("actor_id", actor_id)?;
        validate_non_empty("name", &req.name)?;
        validate_non_empty("model_name", &req.model_name)?;
        validate_non_empty("vector_space_version", &req.vector_space_version)?;
        validate_dimensions(req.dimensions)?;
        validate_image_weight(req.image_weight)?;
        validate_items(req.dimensions, &req.items)?;

        let mut wtxn = self.env.write_txn()?;
        let normalized_idemp = idempotency_key.map(str::trim).filter(|key| !key.is_empty());

        if let Some(key) = normalized_idemp {
            let ikey = tenant_key(tenant_id, key);
            if let Some(existing_id) = self.idemp.get(&wtxn, &ikey)? {
                let rkey = tenant_key(tenant_id, existing_id);
                if let Some(existing) = self.records.get(&wtxn, &rkey)? {
                    return Ok(existing);
                }
            }
        }

        let now = now_unix_seconds();
        let id = Uuid::new_v4().to_string();
        let record = VisualIndexRecord {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            name: req.name.trim().to_string(),
            model_name: req.model_name.trim().to_string(),
            vector_space_version: req.vector_space_version.trim().to_string(),
            dimensions: req.dimensions,
            image_weight: req.image_weight,
            items: req.items,
            version: 1,
            created_at: now,
            updated_at: now,
        };

        let rkey = tenant_key(tenant_id, &id);
        self.records.put(&mut wtxn, &rkey, &record)?;
        if let Some(key) = normalized_idemp {
            let ikey = tenant_key(tenant_id, key);
            self.idemp.put(&mut wtxn, &ikey, &id)?;
        }

        self.append_event(
            &mut wtxn,
            tenant_id,
            actor_id,
            &id,
            "created",
            now,
            serde_json::json!({
                "name": record.name,
                "model_name": record.model_name,
                "vector_space_version": record.vector_space_version,
                "dimensions": record.dimensions,
                "item_count": record.items.len(),
                "version": record.version,
            }),
        )?;

        wtxn.commit()?;
        Ok(record)
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<VisualIndexRecord, VisualSearchError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("id", id)?;

        let rtxn = self.env.read_txn()?;
        let rkey = tenant_key(tenant_id, id);
        self.records.get(&rtxn, &rkey)?.ok_or_else(|| VisualSearchError::NotFound(id.to_string()))
    }

    pub fn list(&self, tenant_id: &str) -> Result<Vec<VisualIndexRecord>, VisualSearchError> {
        validate_non_empty("tenant_id", tenant_id)?;

        let rtxn = self.env.read_txn()?;
        let prefix = format!("{tenant_id}::");
        let mut records = Vec::new();
        for entry in self.records.prefix_iter(&rtxn, &prefix)? {
            let (_, record) = entry?;
            records.push(record);
        }
        records.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(records)
    }

    pub fn update(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        req: UpdateVisualIndexRequest,
    ) -> Result<VisualIndexRecord, VisualSearchError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("actor_id", actor_id)?;
        validate_non_empty("id", id)?;

        let mut wtxn = self.env.write_txn()?;
        let rkey = tenant_key(tenant_id, id);
        let mut current = self
            .records
            .get(&wtxn, &rkey)?
            .ok_or_else(|| VisualSearchError::NotFound(id.to_string()))?;

        if current.version != req.expected_version {
            return Err(VisualSearchError::VersionConflict {
                expected: req.expected_version,
                actual: current.version,
            });
        }

        if let Some(name) = req.name {
            validate_non_empty("name", &name)?;
            current.name = name.trim().to_string();
        }
        if let Some(vector_space_version) = req.vector_space_version {
            validate_non_empty("vector_space_version", &vector_space_version)?;
            current.vector_space_version = vector_space_version.trim().to_string();
        }
        if let Some(image_weight) = req.image_weight {
            validate_image_weight(image_weight)?;
            current.image_weight = image_weight;
        }
        if let Some(items) = req.items {
            validate_items(current.dimensions, &items)?;
            current.items = items;
        }

        let now = now_unix_seconds();
        current.version += 1;
        current.updated_at = now;

        self.records.put(&mut wtxn, &rkey, &current)?;
        self.append_event(
            &mut wtxn,
            tenant_id,
            actor_id,
            id,
            "updated",
            now,
            serde_json::json!({
                "name": current.name,
                "vector_space_version": current.vector_space_version,
                "image_weight": current.image_weight,
                "item_count": current.items.len(),
                "version": current.version,
            }),
        )?;

        wtxn.commit()?;
        Ok(current)
    }

    pub fn delete(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
    ) -> Result<(), VisualSearchError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("actor_id", actor_id)?;
        validate_non_empty("id", id)?;

        let mut wtxn = self.env.write_txn()?;
        let rkey = tenant_key(tenant_id, id);
        let existed = self.records.delete(&mut wtxn, &rkey)?;
        if !existed {
            return Err(VisualSearchError::NotFound(id.to_string()));
        }

        let prefix = format!("{tenant_id}::");
        let stale_keys: Vec<String> = self
            .idemp
            .prefix_iter(&wtxn, &prefix)?
            .filter_map(|entry| entry.ok())
            .filter(|(_, target_id)| *target_id == id)
            .map(|(k, _)| k.to_string())
            .collect();
        for key in stale_keys {
            self.idemp.delete(&mut wtxn, &key)?;
        }

        let now = now_unix_seconds();
        self.append_event(
            &mut wtxn,
            tenant_id,
            actor_id,
            id,
            "deleted",
            now,
            serde_json::json!({ "deleted": true }),
        )?;

        wtxn.commit()?;
        Ok(())
    }

    pub fn set_degraded_mode(
        &self,
        tenant_id: &str,
        actor_id: &str,
        degraded: bool,
    ) -> Result<bool, VisualSearchError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("actor_id", actor_id)?;

        let mut wtxn = self.env.write_txn()?;
        self.degraded.put(&mut wtxn, tenant_id, &degraded)?;

        let now = now_unix_seconds();
        self.append_event(
            &mut wtxn,
            tenant_id,
            actor_id,
            tenant_id,
            "degraded_mode_changed",
            now,
            serde_json::json!({ "degraded": degraded }),
        )?;

        wtxn.commit()?;
        Ok(degraded)
    }

    pub fn is_degraded(&self, tenant_id: &str) -> Result<bool, VisualSearchError> {
        validate_non_empty("tenant_id", tenant_id)?;
        let rtxn = self.env.read_txn()?;
        Ok(self.degraded.get(&rtxn, tenant_id)?.unwrap_or(false))
    }

    pub fn list_events(&self, tenant_id: &str) -> Result<Vec<CloudEventRecord>, VisualSearchError> {
        validate_non_empty("tenant_id", tenant_id)?;
        let rtxn = self.env.read_txn()?;
        let prefix = format!("{tenant_id}::");
        let mut events = Vec::new();
        for entry in self.events.prefix_iter(&rtxn, &prefix)? {
            let (_, event) = entry?;
            events.push(event);
        }
        Ok(events)
    }

    pub fn search(
        &self,
        tenant_id: &str,
        id: &str,
        req: VisualSearchQueryRequest,
    ) -> Result<VisualSearchQueryResponse, VisualSearchError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("id", id)?;

        let rtxn = self.env.read_txn()?;
        let rkey = tenant_key(tenant_id, id);
        let record = self
            .records
            .get(&rtxn, &rkey)?
            .ok_or_else(|| VisualSearchError::NotFound(id.to_string()))?;
        let degraded = self.degraded.get(&rtxn, tenant_id)?.unwrap_or(false);

        if let Some(ref image_vec) = req.query_image_vector {
            validate_vector("query_image_vector", record.dimensions, image_vec)?;
        }
        if let Some(ref text_vec) = req.query_text_vector {
            validate_vector("query_text_vector", record.dimensions, text_vec)?;
        }

        // Compute SHA-256 of ephemeral image payload without storing raw bytes anywhere.
        let ephemeral_image_sha256 = req
            .ephemeral_image_bytes_b64
            .as_deref()
            .filter(|b64| !b64.is_empty())
            .map(|b64| sha256_hex(b64.as_bytes()));

        let text_weight = 1.0 - record.image_weight;
        let mut hits: Vec<VisualSearchHit> = record
            .items
            .iter()
            .map(|item| {
                let image_score = if degraded {
                    0.0
                } else {
                    req.query_image_vector
                        .as_deref()
                        .map(|qv| cosine_similarity(qv, &item.image_vector))
                        .unwrap_or(0.0)
                };
                let text_score = req
                    .query_text_vector
                    .as_deref()
                    .map(|qv| cosine_similarity(qv, &item.text_vector))
                    .unwrap_or(0.0);
                let score = if degraded {
                    text_score
                } else {
                    record.image_weight * image_score + text_weight * text_score
                };

                VisualSearchHit {
                    sku: item.sku.clone(),
                    title: item.title.clone(),
                    score,
                    image_score,
                    text_score,
                }
            })
            .collect();

        hits.sort_by(|a, b| match b.score.total_cmp(&a.score) {
            Ordering::Equal => a.sku.cmp(&b.sku),
            other => other,
        });
        hits.truncate(req.top_k.clamp(1, MAX_TOP_K));

        Ok(VisualSearchQueryResponse {
            index_id: record.id,
            vector_space_version: record.vector_space_version,
            ephemeral_image_sha256,
            degraded,
            hits,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn append_event(
        &self,
        wtxn: &mut heed::RwTxn<'_>,
        tenant_id: &str,
        actor_id: &str,
        subject: &str,
        action: &str,
        time: u64,
        data: serde_json::Value,
    ) -> Result<(), VisualSearchError> {
        let seq_key = format!("event_seq::{tenant_id}");
        let next_seq =
            self.meta.get(wtxn, &seq_key)?.and_then(|s| s.parse::<u64>().ok()).unwrap_or(0) + 1;
        let next_seq_str = next_seq.to_string();
        self.meta.put(wtxn, &seq_key, &next_seq_str)?;

        let event_key = format!("{tenant_id}::{next_seq:020}");
        let event = CloudEventRecord {
            specversion: "1.0".to_string(),
            id: Uuid::new_v4().to_string(),
            source: EVENT_SOURCE.to_string(),
            r#type: format!("{EVENT_TYPE_PREFIX}.{action}.v1"),
            subject: subject.to_string(),
            time,
            tenant_id: tenant_id.to_string(),
            actor_id: actor_id.to_string(),
            data,
        };
        self.events.put(wtxn, &event_key, &event)?;
        Ok(())
    }
}

fn tenant_key(tenant_id: &str, key: &str) -> String {
    format!("{tenant_id}::{key}")
}

fn now_unix_seconds() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn cosine_similarity(a: &[f32], b: &[f32]) -> f32 {
    let mut dot = 0.0_f64;
    let mut norm_a = 0.0_f64;
    let mut norm_b = 0.0_f64;
    for (x, y) in a.iter().zip(b.iter()) {
        let xf = f64::from(*x);
        let yf = f64::from(*y);
        dot += xf * yf;
        norm_a += xf * xf;
        norm_b += yf * yf;
    }
    let denom = norm_a.sqrt() * norm_b.sqrt();
    if denom == 0.0 {
        0.0
    } else {
        (dot / denom) as f32
    }
}

fn validate_non_empty(field: &str, value: &str) -> Result<(), VisualSearchError> {
    if value.trim().is_empty() {
        return Err(VisualSearchError::InvalidInput(format!("{field} must not be empty")));
    }
    Ok(())
}

fn validate_dimensions(dimensions: usize) -> Result<(), VisualSearchError> {
    if !(MIN_DIMENSIONS..=MAX_DIMENSIONS).contains(&dimensions) {
        return Err(VisualSearchError::InvalidInput(format!(
            "dimensions must be between {MIN_DIMENSIONS} and {MAX_DIMENSIONS}, got {dimensions}"
        )));
    }
    Ok(())
}

fn validate_image_weight(weight: f32) -> Result<(), VisualSearchError> {
    if !weight.is_finite() || !(0.0..=1.0).contains(&weight) {
        return Err(VisualSearchError::InvalidInput(format!(
            "image_weight must be a finite value in [0.0, 1.0], got {weight}"
        )));
    }
    Ok(())
}

fn validate_vector(field: &str, expected: usize, vector: &[f32]) -> Result<(), VisualSearchError> {
    if vector.len() != expected {
        return Err(VisualSearchError::DimensionMismatch { expected, actual: vector.len() });
    }
    if vector.iter().any(|v| !v.is_finite()) {
        return Err(VisualSearchError::InvalidInput(format!(
            "{field} contains non-finite float value"
        )));
    }
    Ok(())
}

fn validate_items(
    dimensions: usize,
    items: &[ProductEmbeddingItem],
) -> Result<(), VisualSearchError> {
    for item in items {
        validate_non_empty("item.sku", &item.sku)?;
        validate_non_empty("item.title", &item.title)?;
        validate_vector("item.image_vector", dimensions, &item.image_vector)?;
        validate_vector("item.text_vector", dimensions, &item.text_vector)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn sample_items() -> Vec<ProductEmbeddingItem> {
        vec![
            ProductEmbeddingItem {
                sku: "SKU-RED".to_string(),
                title: "Red Running Shoe".to_string(),
                image_vector: vec![1.0, 0.0, 0.0],
                text_vector: vec![0.0, 1.0, 0.0],
            },
            ProductEmbeddingItem {
                sku: "SKU-BLUE".to_string(),
                title: "Blue Trail Shoe".to_string(),
                image_vector: vec![0.0, 1.0, 0.0],
                text_vector: vec![1.0, 0.0, 0.0],
            },
            ProductEmbeddingItem {
                sku: "SKU-BOTH".to_string(),
                title: "Hybrid Sneaker".to_string(),
                image_vector: vec![0.7, 0.7, 0.0],
                text_vector: vec![0.7, 0.7, 0.0],
            },
        ]
    }

    fn sample_create_request(items: Vec<ProductEmbeddingItem>) -> CreateVisualIndexRequest {
        CreateVisualIndexRequest {
            name: "Catalog Visual Index".to_string(),
            model_name: "clip-vit-b32".to_string(),
            vector_space_version: "v2.0".to_string(),
            dimensions: 3,
            image_weight: 0.6,
            items,
        }
    }

    #[test]
    fn test_crud_lifecycle() {
        let dir = tempdir().unwrap();
        let store = VisualSearchStore::open(dir.path()).unwrap();

        let created = store
            .create("tenant-a", "actor-1", None, sample_create_request(sample_items()))
            .unwrap();
        assert_eq!(created.version, 1);
        assert_eq!(created.tenant_id, "tenant-a");
        assert_eq!(created.items.len(), 3);

        let fetched = store.get("tenant-a", &created.id).unwrap();
        assert_eq!(fetched, created);

        let listed = store.list("tenant-a").unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, created.id);

        let updated = store
            .update(
                "tenant-a",
                "actor-2",
                &created.id,
                UpdateVisualIndexRequest {
                    expected_version: 1,
                    name: Some("Updated Catalog Index".to_string()),
                    vector_space_version: Some("v2.1".to_string()),
                    image_weight: Some(0.5),
                    items: None,
                },
            )
            .unwrap();
        assert_eq!(updated.version, 2);
        assert_eq!(updated.name, "Updated Catalog Index");
        assert_eq!(updated.vector_space_version, "v2.1");
        assert!((updated.image_weight - 0.5).abs() < 1e-6);

        store.delete("tenant-a", "actor-2", &created.id).unwrap();
        assert!(matches!(store.get("tenant-a", &created.id), Err(VisualSearchError::NotFound(_))));
    }

    #[test]
    fn test_lmdb_persistence_across_reopen() {
        let dir = tempdir().unwrap();
        let id = {
            let store = VisualSearchStore::open(dir.path()).unwrap();
            let rec = store
                .create(
                    "tenant-p",
                    "actor-p",
                    Some("persist-key"),
                    sample_create_request(sample_items()),
                )
                .unwrap();
            store.set_degraded_mode("tenant-p", "actor-p", true).unwrap();
            rec.id
        };

        let reopened = VisualSearchStore::open(dir.path()).unwrap();
        let fetched = reopened.get("tenant-p", &id).unwrap();
        assert_eq!(fetched.name, "Catalog Visual Index");
        assert_eq!(fetched.items.len(), 3);
        assert!(reopened.is_degraded("tenant-p").unwrap());
        assert_eq!(reopened.list_events("tenant-p").unwrap().len(), 2);
    }

    #[test]
    fn test_cross_tenant_idor_isolation() {
        let dir = tempdir().unwrap();
        let store = VisualSearchStore::open(dir.path()).unwrap();

        let rec = store
            .create("tenant-alpha", "actor-a", None, sample_create_request(sample_items()))
            .unwrap();

        assert!(matches!(store.get("tenant-beta", &rec.id), Err(VisualSearchError::NotFound(_))));
        assert!(store.list("tenant-beta").unwrap().is_empty());
        assert!(matches!(
            store.update(
                "tenant-beta",
                "actor-b",
                &rec.id,
                UpdateVisualIndexRequest {
                    expected_version: 1,
                    name: Some("Hijacked".to_string()),
                    vector_space_version: None,
                    image_weight: None,
                    items: None,
                },
            ),
            Err(VisualSearchError::NotFound(_))
        ));
        assert!(matches!(
            store.delete("tenant-beta", "actor-b", &rec.id),
            Err(VisualSearchError::NotFound(_))
        ));
        assert!(matches!(
            store.search(
                "tenant-beta",
                &rec.id,
                VisualSearchQueryRequest {
                    ephemeral_image_bytes_b64: None,
                    query_image_vector: Some(vec![1.0, 0.0, 0.0]),
                    query_text_vector: None,
                    top_k: 5,
                },
            ),
            Err(VisualSearchError::NotFound(_))
        ));
    }

    #[test]
    fn test_idempotency_returns_same_record() {
        let dir = tempdir().unwrap();
        let store = VisualSearchStore::open(dir.path()).unwrap();

        let first = store
            .create(
                "tenant-idem",
                "actor-1",
                Some("key-123"),
                sample_create_request(sample_items()),
            )
            .unwrap();
        let second = store
            .create(
                "tenant-idem",
                "actor-1",
                Some("key-123"),
                sample_create_request(sample_items()),
            )
            .unwrap();
        assert_eq!(first.id, second.id);
        assert_eq!(store.list("tenant-idem").unwrap().len(), 1);
        assert_eq!(store.list_events("tenant-idem").unwrap().len(), 1);
    }

    #[test]
    fn test_optimistic_lock_version_conflict() {
        let dir = tempdir().unwrap();
        let store = VisualSearchStore::open(dir.path()).unwrap();

        let rec = store
            .create("tenant-lock", "actor-1", None, sample_create_request(sample_items()))
            .unwrap();

        let err = store
            .update(
                "tenant-lock",
                "actor-1",
                &rec.id,
                UpdateVisualIndexRequest {
                    expected_version: 99,
                    name: Some("Stale Write".to_string()),
                    vector_space_version: None,
                    image_weight: None,
                    items: None,
                },
            )
            .unwrap_err();
        assert!(matches!(err, VisualSearchError::VersionConflict { expected: 99, actual: 1 }));
    }

    #[test]
    fn test_dimension_mismatch_validation_on_create_and_search() {
        let dir = tempdir().unwrap();
        let store = VisualSearchStore::open(dir.path()).unwrap();

        let bad_items = vec![ProductEmbeddingItem {
            sku: "SKU-BAD".to_string(),
            title: "Bad Vector".to_string(),
            image_vector: vec![1.0, 0.0],
            text_vector: vec![0.0, 1.0, 0.0],
        }];
        let create_err = store
            .create("tenant-dim", "actor-1", None, sample_create_request(bad_items))
            .unwrap_err();
        assert!(matches!(
            create_err,
            VisualSearchError::DimensionMismatch { expected: 3, actual: 2 }
        ));

        let rec = store
            .create("tenant-dim", "actor-1", None, sample_create_request(sample_items()))
            .unwrap();

        let search_err = store
            .search(
                "tenant-dim",
                &rec.id,
                VisualSearchQueryRequest {
                    ephemeral_image_bytes_b64: None,
                    query_image_vector: Some(vec![1.0, 2.0, 3.0, 4.0]),
                    query_text_vector: None,
                    top_k: 5,
                },
            )
            .unwrap_err();
        assert!(matches!(
            search_err,
            VisualSearchError::DimensionMismatch { expected: 3, actual: 4 }
        ));
    }

    #[test]
    fn test_unified_text_and_image_cosine_ranking() {
        let dir = tempdir().unwrap();
        let store = VisualSearchStore::open(dir.path()).unwrap();

        let rec = store
            .create("tenant-rank", "actor-1", None, sample_create_request(sample_items()))
            .unwrap();

        let resp = store
            .search(
                "tenant-rank",
                &rec.id,
                VisualSearchQueryRequest {
                    ephemeral_image_bytes_b64: None,
                    query_image_vector: Some(vec![1.0, 0.0, 0.0]),
                    query_text_vector: Some(vec![0.0, 1.0, 0.0]),
                    top_k: 2,
                },
            )
            .unwrap();

        assert!(!resp.degraded);
        assert_eq!(resp.hits.len(), 2);
        // SKU-BOTH: 0.6 * cos([1,0,0],[0.7,0.7,0]) + 0.4 * cos([0,1,0],[0.7,0.7,0]) = ~0.7071
        // SKU-RED:  0.6 * 1.0 + 0.4 * 1.0 = 1.0
        assert_eq!(resp.hits[0].sku, "SKU-RED");
        assert!((resp.hits[0].score - 1.0).abs() < 1e-5);
        assert_eq!(resp.hits[1].sku, "SKU-BOTH");
    }

    #[test]
    fn test_ephemeral_image_sha256_not_persisted() {
        let dir = tempdir().unwrap();
        let store = VisualSearchStore::open(dir.path()).unwrap();

        let rec = store
            .create("tenant-eph", "actor-1", None, sample_create_request(sample_items()))
            .unwrap();

        let raw_b64 = "aGVsbG8taW1hZ2UtYnl0ZXM=";
        let expected_sha = sha256_hex(raw_b64.as_bytes());
        let resp = store
            .search(
                "tenant-eph",
                &rec.id,
                VisualSearchQueryRequest {
                    ephemeral_image_bytes_b64: Some(raw_b64.to_string()),
                    query_image_vector: Some(vec![1.0, 0.0, 0.0]),
                    query_text_vector: None,
                    top_k: 3,
                },
            )
            .unwrap();

        assert_eq!(resp.ephemeral_image_sha256.as_deref(), Some(expected_sha.as_str()));
        let stored_json =
            serde_json::to_string(&store.get("tenant-eph", &rec.id).unwrap()).unwrap();
        assert!(!stored_json.contains(raw_b64));
        let events_json = serde_json::to_string(&store.list_events("tenant-eph").unwrap()).unwrap();
        assert!(!events_json.contains(raw_b64));
    }

    #[test]
    fn test_degraded_mode_falls_back_to_text_only() {
        let dir = tempdir().unwrap();
        let store = VisualSearchStore::open(dir.path()).unwrap();

        let rec = store
            .create("tenant-deg", "actor-1", None, sample_create_request(sample_items()))
            .unwrap();

        assert!(!store.is_degraded("tenant-deg").unwrap());
        let enabled = store.set_degraded_mode("tenant-deg", "actor-ops", true).unwrap();
        assert!(enabled);
        assert!(store.is_degraded("tenant-deg").unwrap());

        let resp = store
            .search(
                "tenant-deg",
                &rec.id,
                VisualSearchQueryRequest {
                    ephemeral_image_bytes_b64: None,
                    query_image_vector: Some(vec![1.0, 0.0, 0.0]),
                    query_text_vector: Some(vec![1.0, 0.0, 0.0]),
                    top_k: 3,
                },
            )
            .unwrap();

        assert!(resp.degraded);
        // Text-only favors SKU-BLUE whose text_vector is [1, 0, 0].
        assert_eq!(resp.hits[0].sku, "SKU-BLUE");
        assert_eq!(resp.hits[0].image_score, 0.0);
        assert!((resp.hits[0].text_score - 1.0).abs() < 1e-5);
        assert!((resp.hits[0].score - 1.0).abs() < 1e-5);
    }

    #[test]
    fn test_cascading_delete_clears_idemp_and_preserves_events() {
        let dir = tempdir().unwrap();
        let store = VisualSearchStore::open(dir.path()).unwrap();

        let first = store
            .create(
                "tenant-del",
                "actor-1",
                Some("reusable-key"),
                sample_create_request(sample_items()),
            )
            .unwrap();

        store.delete("tenant-del", "actor-2", &first.id).unwrap();

        // After delete, idempotency key is removed so re-creating mints a fresh ID.
        let recreated = store
            .create(
                "tenant-del",
                "actor-3",
                Some("reusable-key"),
                sample_create_request(sample_items()),
            )
            .unwrap();
        assert_ne!(first.id, recreated.id);

        let events = store.list_events("tenant-del").unwrap();
        assert_eq!(events.len(), 3);
        assert!(events[0].r#type.ends_with(".created.v1"));
        assert!(events[1].r#type.ends_with(".deleted.v1"));
        assert!(events[2].r#type.ends_with(".created.v1"));
    }
}
