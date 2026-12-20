//! R24-F53: Semantic Query Caching & Prefix Autocomplete
//!
//! ACID LMDB (`heed 0.23.0`) persistence for normalized semantic query cache entries,
//! exact SHA-256 and cosine-similarity matching, LMDB commit-epoch stale invalidation,
//! deterministic prefix autocomplete suggestions, per-tenant isolation, optimistic locking,
//! idempotency deduplication, cascading delete without resurrection, degraded-mode bypass,
//! and immutable CloudEvents 1.0 audit logging.

use std::collections::BTreeSet;
use std::path::Path;

use chrono::Utc;
use heed::types::{SerdeJson, Str};
use heed::{Database, Env, EnvOpenOptions, WithoutTls};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub const FEATURE_ID: &str = "R24-F53";
pub const SCHEMA_VERSION: &str = "20261219_batch11_f53_v1";
pub const CLOUD_EVENT_TYPE: &str = "com.strataiq.r24.semantic_query_caching_prefix_autocomplete.v1";

const DB_CACHES: &str = "granola_semantic_caches_f53";
const DB_IDEMPOTENCY: &str = "granola_semantic_caches_f53_idemp";
const DB_EVENTS: &str = "granola_semantic_caches_f53_events";
const DB_META: &str = "granola_semantic_caches_f53_meta";
const DB_DEGRADED: &str = "granola_semantic_caches_f53_degraded";

#[derive(Debug, Error)]
pub enum SemanticCacheError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("conflict: expected version {expected}, actual version {actual}")]
    Conflict { expected: u64, actual: u64 },
    #[error("storage error: {0}")]
    Storage(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SemanticCacheEntry {
    pub id: String,
    pub tenant_id: String,
    pub index_uid: String,
    pub normalized_query: String,
    pub query_hash_sha256: String,
    pub query_embedding: Vec<f32>,
    pub cached_response_json: String,
    pub commit_epoch: u64,
    pub similarity_threshold: f32,
    pub hit_count: u64,
    pub prefix_suggestions: Vec<String>,
    pub version: u64,
    pub created_at: String,
    pub updated_at: String,
    pub created_by: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateSemanticCacheRequest {
    pub index_uid: String,
    pub raw_query: String,
    pub query_embedding: Vec<f32>,
    pub cached_response_json: String,
    pub commit_epoch: u64,
    pub similarity_threshold: f32,
    pub prefix_suggestions: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateSemanticCacheRequest {
    pub expected_version: u64,
    pub cached_response_json: Option<String>,
    pub commit_epoch: Option<u64>,
    pub similarity_threshold: Option<f32>,
    pub prefix_suggestions: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LookupRequest {
    pub index_uid: String,
    pub query: String,
    pub query_embedding: Vec<f32>,
    pub current_commit_epoch: u64,
    pub max_suggestions: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LookupResult {
    pub cache_hit: bool,
    pub matched_entry_id: Option<String>,
    pub similarity_score: f32,
    pub stale_invalidated: bool,
    pub cached_response_json: Option<String>,
    pub autocomplete_suggestions: Vec<String>,
    pub degraded_mode: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DegradedModeState {
    pub tenant_id: String,
    pub degraded: bool,
    pub reason: Option<String>,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CloudEventEnvelope {
    pub specversion: String,
    pub id: String,
    pub source: String,
    pub r#type: String,
    pub subject: String,
    pub time: String,
    pub tenant_id: String,
    pub actor_id: String,
    pub data: serde_json::Value,
}

#[derive(Clone)]
pub struct SemanticCacheStore {
    env: Env<WithoutTls>,
    caches: Database<'static, Str, SerdeJson<SemanticCacheEntry>>,
    idempotency: Database<'static, Str, Str>,
    events: Database<'static, Str, SerdeJson<CloudEventEnvelope>>,
    meta: Database<'static, Str, Str>,
    degraded: Database<'static, Str, SerdeJson<DegradedModeState>>,
}

fn now_rfc3339() -> String {
    Utc::now().to_rfc3339()
}

fn scoped_key(tenant_id: &str, id: &str) -> String {
    format!("{tenant_id}::{id}")
}

fn tenant_prefix(tenant_id: &str) -> String {
    format!("{tenant_id}::")
}

fn validate_non_empty(val: &str, field: &str) -> Result<(), SemanticCacheError> {
    if val.trim().is_empty() {
        return Err(SemanticCacheError::Validation(format!("{field} must not be empty")));
    }
    Ok(())
}

fn validate_embedding(embedding: &[f32]) -> Result<(), SemanticCacheError> {
    if embedding.is_empty() {
        return Err(SemanticCacheError::Validation(
            "query_embedding must not be empty".to_string(),
        ));
    }
    if embedding.iter().any(|v| !v.is_finite()) {
        return Err(SemanticCacheError::Validation(
            "query_embedding values must be finite".to_string(),
        ));
    }
    Ok(())
}

fn validate_threshold(threshold: f32) -> Result<(), SemanticCacheError> {
    if !threshold.is_finite() || !(0.5..=1.0).contains(&threshold) {
        return Err(SemanticCacheError::Validation(
            "similarity_threshold must be within 0.5..=1.0".to_string(),
        ));
    }
    Ok(())
}

fn validate_json(payload: &str, field: &str) -> Result<(), SemanticCacheError> {
    validate_non_empty(payload, field)?;
    serde_json::from_str::<serde_json::Value>(payload)
        .map_err(|e| SemanticCacheError::Validation(format!("{field} must be valid JSON: {e}")))?;
    Ok(())
}

fn sanitize_suggestions(raw: Vec<String>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(raw.len());
    for item in raw {
        let trimmed = item.trim().to_string();
        if !trimmed.is_empty() && seen.insert(trimmed.to_lowercase()) {
            out.push(trimmed);
        }
    }
    out
}

/// Normalizes a query string by trimming, collapsing whitespace, and lowercasing.
pub fn normalize_query(raw: &str) -> String {
    raw.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase()
}

/// Computes the deterministic SHA-256 hex digest for `"{tenant_id}:{index_uid}:{normalized_query}"`.
pub fn compute_query_hash_sha256(
    tenant_id: &str,
    index_uid: &str,
    normalized_query: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(format!("{tenant_id}:{index_uid}:{normalized_query}").as_bytes());
    hex::encode(hasher.finalize())
}

/// Computes cosine similarity between two equal-length vectors in `[-1.0, 1.0]`.
pub fn cosine_similarity(a: &[f32], b: &[f32]) -> f32 {
    if a.is_empty() || a.len() != b.len() {
        return 0.0;
    }
    let mut dot = 0.0_f64;
    let mut norm_a = 0.0_f64;
    let mut norm_b = 0.0_f64;
    for (&x, &y) in a.iter().zip(b.iter()) {
        if !x.is_finite() || !y.is_finite() {
            return 0.0;
        }
        let xf = f64::from(x);
        let yf = f64::from(y);
        dot += xf * yf;
        norm_a += xf * xf;
        norm_b += yf * yf;
    }
    let denom = norm_a.sqrt() * norm_b.sqrt();
    if denom == 0.0 {
        return 0.0;
    }
    (dot / denom).clamp(-1.0, 1.0) as f32
}

impl SemanticCacheStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, SemanticCacheError> {
        std::fs::create_dir_all(path.as_ref())
            .map_err(|e| SemanticCacheError::Storage(format!("create_dir_all failed: {e}")))?;
        let mut opts = EnvOpenOptions::new().read_txn_without_tls();
        opts.map_size(64 * 1024 * 1024).max_dbs(12);
        let env: Env<WithoutTls> = unsafe { opts.open(path.as_ref()) }
            .map_err(|e| SemanticCacheError::Storage(format!("open lmdb failed: {e}")))?;
        let wtxn = env
            .write_txn()
            .map_err(|e| SemanticCacheError::Storage(format!("write_txn failed: {e}")))?;
        let heed::CommitOrAbort::Commit((caches, idempotency, events, meta, degraded)) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, heed::Error> {
                let caches = dbo.create_database(wtxn, Some(DB_CACHES))?;
                let idempotency = dbo.create_database(wtxn, Some(DB_IDEMPOTENCY))?;
                let events = dbo.create_database(wtxn, Some(DB_EVENTS))?;
                let meta = dbo.create_database(wtxn, Some(DB_META))?;
                let degraded = dbo.create_database(wtxn, Some(DB_DEGRADED))?;
                meta.put(wtxn, "schema_version", SCHEMA_VERSION)?;
                meta.put(wtxn, "feature_id", FEATURE_ID)?;
                Ok(heed::CommitOrAbort::<_, ()>::Commit((
                    caches,
                    idempotency,
                    events,
                    meta,
                    degraded,
                )))
            })
            .map_err(|e| SemanticCacheError::Storage(format!("lmdb init failed: {e:?}")))?
        else {
            return Err(SemanticCacheError::Storage("lmdb init aborted".to_string()));
        };
        Ok(Self { env, caches, idempotency, events, meta, degraded })
    }

    pub fn schema_version(&self) -> Result<String, SemanticCacheError> {
        let rtxn = self.env.read_txn().map_err(|e| SemanticCacheError::Storage(e.to_string()))?;
        Ok(self
            .meta
            .get(&rtxn, "schema_version")
            .map_err(|e| SemanticCacheError::Storage(e.to_string()))?
            .unwrap_or(SCHEMA_VERSION)
            .to_string())
    }

    fn append_event(
        &self,
        wtxn: &mut heed::RwTxn<'_>,
        tenant_id: &str,
        actor_id: &str,
        subject: &str,
        data: serde_json::Value,
    ) -> Result<(), SemanticCacheError> {
        let prefix = tenant_prefix(tenant_id);
        let seq = self
            .events
            .prefix_iter(wtxn, &prefix)
            .map_err(|e| SemanticCacheError::Storage(e.to_string()))?
            .count() as u64
            + 1;
        let key = format!("{prefix}{seq:020}");
        let envelope = CloudEventEnvelope {
            specversion: "1.0".to_string(),
            id: Uuid::new_v4().to_string(),
            source: "/api/v2/granola/semantic-query-caching-prefix-autocomplete".to_string(),
            r#type: CLOUD_EVENT_TYPE.to_string(),
            subject: subject.to_string(),
            time: now_rfc3339(),
            tenant_id: tenant_id.to_string(),
            actor_id: actor_id.to_string(),
            data,
        };
        self.events
            .put(wtxn, &key, &envelope)
            .map_err(|e| SemanticCacheError::Storage(e.to_string()))
    }

    pub fn create(
        &self,
        tenant_id: &str,
        actor_id: &str,
        idempotency_key: Option<&str>,
        req: CreateSemanticCacheRequest,
    ) -> Result<(SemanticCacheEntry, bool), SemanticCacheError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(actor_id, "actor_id")?;
        validate_non_empty(&req.index_uid, "index_uid")?;
        validate_non_empty(&req.raw_query, "raw_query")?;
        validate_embedding(&req.query_embedding)?;
        validate_json(&req.cached_response_json, "cached_response_json")?;
        validate_threshold(req.similarity_threshold)?;

        let normalized_query = normalize_query(&req.raw_query);
        let query_hash_sha256 =
            compute_query_hash_sha256(tenant_id, &req.index_uid, &normalized_query);
        let prefix_suggestions = sanitize_suggestions(req.prefix_suggestions);

        let mut wtxn =
            self.env.write_txn().map_err(|e| SemanticCacheError::Storage(e.to_string()))?;

        if let Some(idem) = idempotency_key.filter(|k| !k.trim().is_empty()) {
            let idem_key = scoped_key(tenant_id, idem.trim());
            if let Some(existing_id) = self
                .idempotency
                .get(&wtxn, &idem_key)
                .map_err(|e| SemanticCacheError::Storage(e.to_string()))?
            {
                let rk = scoped_key(tenant_id, existing_id);
                if let Some(existing) = self
                    .caches
                    .get(&wtxn, &rk)
                    .map_err(|e| SemanticCacheError::Storage(e.to_string()))?
                {
                    return Ok((existing, false));
                }
            }
        }

        let id = Uuid::new_v4().to_string();
        let key = scoped_key(tenant_id, &id);
        let ts = now_rfc3339();
        let entry = SemanticCacheEntry {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            index_uid: req.index_uid,
            normalized_query,
            query_hash_sha256,
            query_embedding: req.query_embedding,
            cached_response_json: req.cached_response_json,
            commit_epoch: req.commit_epoch,
            similarity_threshold: req.similarity_threshold,
            hit_count: 0,
            prefix_suggestions,
            version: 1,
            created_at: ts.clone(),
            updated_at: ts,
            created_by: actor_id.to_string(),
        };

        self.caches
            .put(&mut wtxn, &key, &entry)
            .map_err(|e| SemanticCacheError::Storage(e.to_string()))?;

        if let Some(idem) = idempotency_key.filter(|k| !k.trim().is_empty()) {
            let idem_key = scoped_key(tenant_id, idem.trim());
            self.idempotency
                .put(&mut wtxn, &idem_key, &id)
                .map_err(|e| SemanticCacheError::Storage(e.to_string()))?;
        }

        self.append_event(
            &mut wtxn,
            tenant_id,
            actor_id,
            &id,
            serde_json::json!({
                "action": "semantic_cache.created",
                "feature_id": FEATURE_ID,
                "index_uid": entry.index_uid,
                "query_hash_sha256": entry.query_hash_sha256,
                "commit_epoch": entry.commit_epoch,
            }),
        )?;

        wtxn.commit().map_err(|e| SemanticCacheError::Storage(e.to_string()))?;
        Ok((entry, true))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<SemanticCacheEntry, SemanticCacheError> {
        let rtxn = self.env.read_txn().map_err(|e| SemanticCacheError::Storage(e.to_string()))?;
        let key = scoped_key(tenant_id, id);
        self.caches
            .get(&rtxn, &key)
            .map_err(|e| SemanticCacheError::Storage(e.to_string()))?
            .ok_or_else(|| SemanticCacheError::NotFound(format!("cache entry '{id}' not found")))
    }

    pub fn list(&self, tenant_id: &str) -> Result<Vec<SemanticCacheEntry>, SemanticCacheError> {
        let rtxn = self.env.read_txn().map_err(|e| SemanticCacheError::Storage(e.to_string()))?;
        let prefix = tenant_prefix(tenant_id);
        let mut out = Vec::new();
        for item in self
            .caches
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| SemanticCacheError::Storage(e.to_string()))?
        {
            let (_, val) = item.map_err(|e| SemanticCacheError::Storage(e.to_string()))?;
            out.push(val);
        }
        Ok(out)
    }

    pub fn update(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        req: UpdateSemanticCacheRequest,
    ) -> Result<SemanticCacheEntry, SemanticCacheError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(actor_id, "actor_id")?;

        let mut wtxn =
            self.env.write_txn().map_err(|e| SemanticCacheError::Storage(e.to_string()))?;
        let key = scoped_key(tenant_id, id);
        let mut entry = self
            .caches
            .get(&wtxn, &key)
            .map_err(|e| SemanticCacheError::Storage(e.to_string()))?
            .ok_or_else(|| SemanticCacheError::NotFound(format!("cache entry '{id}' not found")))?;

        if entry.version != req.expected_version {
            return Err(SemanticCacheError::Conflict {
                expected: req.expected_version,
                actual: entry.version,
            });
        }

        if let Some(json) = req.cached_response_json {
            validate_json(&json, "cached_response_json")?;
            entry.cached_response_json = json;
        }
        if let Some(epoch) = req.commit_epoch {
            entry.commit_epoch = epoch;
        }
        if let Some(threshold) = req.similarity_threshold {
            validate_threshold(threshold)?;
            entry.similarity_threshold = threshold;
        }
        if let Some(suggestions) = req.prefix_suggestions {
            entry.prefix_suggestions = sanitize_suggestions(suggestions);
        }

        entry.version += 1;
        entry.updated_at = now_rfc3339();

        self.caches
            .put(&mut wtxn, &key, &entry)
            .map_err(|e| SemanticCacheError::Storage(e.to_string()))?;
        self.append_event(
            &mut wtxn,
            tenant_id,
            actor_id,
            id,
            serde_json::json!({
                "action": "semantic_cache.updated",
                "feature_id": FEATURE_ID,
                "version": entry.version,
                "commit_epoch": entry.commit_epoch,
            }),
        )?;

        wtxn.commit().map_err(|e| SemanticCacheError::Storage(e.to_string()))?;
        Ok(entry)
    }

    pub fn delete(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
    ) -> Result<(), SemanticCacheError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(actor_id, "actor_id")?;

        let mut wtxn =
            self.env.write_txn().map_err(|e| SemanticCacheError::Storage(e.to_string()))?;
        let key = scoped_key(tenant_id, id);
        if self
            .caches
            .get(&wtxn, &key)
            .map_err(|e| SemanticCacheError::Storage(e.to_string()))?
            .is_none()
        {
            return Err(SemanticCacheError::NotFound(format!("cache entry '{id}' not found")));
        }

        self.caches
            .delete(&mut wtxn, &key)
            .map_err(|e| SemanticCacheError::Storage(e.to_string()))?;

        let prefix = tenant_prefix(tenant_id);
        let mut idem_keys_to_delete = Vec::new();
        for item in self
            .idempotency
            .prefix_iter(&wtxn, &prefix)
            .map_err(|e| SemanticCacheError::Storage(e.to_string()))?
        {
            let (k, v) = item.map_err(|e| SemanticCacheError::Storage(e.to_string()))?;
            if v == id {
                idem_keys_to_delete.push(k.to_string());
            }
        }
        for idem_key in idem_keys_to_delete {
            self.idempotency
                .delete(&mut wtxn, &idem_key)
                .map_err(|e| SemanticCacheError::Storage(e.to_string()))?;
        }

        self.append_event(
            &mut wtxn,
            tenant_id,
            actor_id,
            id,
            serde_json::json!({
                "action": "semantic_cache.deleted",
                "feature_id": FEATURE_ID,
            }),
        )?;

        wtxn.commit().map_err(|e| SemanticCacheError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn lookup_or_autocomplete(
        &self,
        tenant_id: &str,
        actor_id: &str,
        req: LookupRequest,
    ) -> Result<LookupResult, SemanticCacheError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(actor_id, "actor_id")?;
        validate_non_empty(&req.index_uid, "index_uid")?;

        let normalized_query = normalize_query(&req.query);
        let target_hash = compute_query_hash_sha256(tenant_id, &req.index_uid, &normalized_query);
        let degraded_mode = self.is_degraded(tenant_id)?;

        let mut wtxn =
            self.env.write_txn().map_err(|e| SemanticCacheError::Storage(e.to_string()))?;
        let prefix = tenant_prefix(tenant_id);
        let mut entries = Vec::new();
        for item in self
            .caches
            .prefix_iter(&wtxn, &prefix)
            .map_err(|e| SemanticCacheError::Storage(e.to_string()))?
        {
            let (k, v) = item.map_err(|e| SemanticCacheError::Storage(e.to_string()))?;
            if v.index_uid == req.index_uid {
                entries.push((k.to_string(), v));
            }
        }

        let mut stale_invalidated = false;
        let mut suggestions_set = BTreeSet::new();
        let mut best_match: Option<(String, SemanticCacheEntry, f32)> = None;

        for (key, entry) in entries {
            if entry.commit_epoch < req.current_commit_epoch {
                stale_invalidated = true;
                continue;
            }

            if req.max_suggestions > 0 {
                for suggestion in &entry.prefix_suggestions {
                    let candidate_lower = suggestion.to_lowercase();
                    if normalized_query.is_empty() || candidate_lower.starts_with(&normalized_query)
                    {
                        suggestions_set.insert(suggestion.clone());
                    }
                }
                if normalized_query.is_empty()
                    || entry.normalized_query.starts_with(&normalized_query)
                {
                    suggestions_set.insert(entry.normalized_query.clone());
                }
            }

            if degraded_mode {
                continue;
            }

            let score = if !normalized_query.is_empty() && entry.query_hash_sha256 == target_hash {
                Some(1.0_f32)
            } else if !req.query_embedding.is_empty() {
                let sim = cosine_similarity(&entry.query_embedding, &req.query_embedding);
                if sim >= entry.similarity_threshold {
                    Some(sim)
                } else {
                    None
                }
            } else {
                None
            };

            if let Some(s) = score {
                let replace = match &best_match {
                    None => true,
                    Some((_, current, best_score)) => {
                        s > *best_score || (s == *best_score && entry.id < current.id)
                    }
                };
                if replace {
                    best_match = Some((key, entry, s));
                }
            }
        }

        let autocomplete_suggestions: Vec<String> =
            suggestions_set.into_iter().take(req.max_suggestions).collect();

        if degraded_mode {
            return Ok(LookupResult {
                cache_hit: false,
                matched_entry_id: None,
                similarity_score: 0.0,
                stale_invalidated,
                cached_response_json: None,
                autocomplete_suggestions,
                degraded_mode: true,
            });
        }

        if let Some((key, mut matched, similarity_score)) = best_match {
            matched.hit_count += 1;
            matched.updated_at = now_rfc3339();
            self.caches
                .put(&mut wtxn, &key, &matched)
                .map_err(|e| SemanticCacheError::Storage(e.to_string()))?;
            self.append_event(
                &mut wtxn,
                tenant_id,
                actor_id,
                &matched.id,
                serde_json::json!({
                    "action": "semantic_cache.hit",
                    "feature_id": FEATURE_ID,
                    "similarity_score": similarity_score,
                    "hit_count": matched.hit_count,
                }),
            )?;
            wtxn.commit().map_err(|e| SemanticCacheError::Storage(e.to_string()))?;

            return Ok(LookupResult {
                cache_hit: true,
                matched_entry_id: Some(matched.id),
                similarity_score,
                stale_invalidated,
                cached_response_json: Some(matched.cached_response_json),
                autocomplete_suggestions,
                degraded_mode: false,
            });
        }

        Ok(LookupResult {
            cache_hit: false,
            matched_entry_id: None,
            similarity_score: 0.0,
            stale_invalidated,
            cached_response_json: None,
            autocomplete_suggestions,
            degraded_mode: false,
        })
    }

    pub fn set_degraded_mode(
        &self,
        tenant_id: &str,
        actor_id: &str,
        degraded: bool,
        reason: Option<String>,
    ) -> Result<DegradedModeState, SemanticCacheError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(actor_id, "actor_id")?;

        let mut wtxn =
            self.env.write_txn().map_err(|e| SemanticCacheError::Storage(e.to_string()))?;
        let state = DegradedModeState {
            tenant_id: tenant_id.to_string(),
            degraded,
            reason,
            updated_at: now_rfc3339(),
        };
        self.degraded
            .put(&mut wtxn, tenant_id, &state)
            .map_err(|e| SemanticCacheError::Storage(e.to_string()))?;
        self.append_event(
            &mut wtxn,
            tenant_id,
            actor_id,
            tenant_id,
            serde_json::json!({
                "action": "degraded_mode.updated",
                "feature_id": FEATURE_ID,
                "degraded": degraded,
            }),
        )?;
        wtxn.commit().map_err(|e| SemanticCacheError::Storage(e.to_string()))?;
        Ok(state)
    }

    pub fn is_degraded(&self, tenant_id: &str) -> Result<bool, SemanticCacheError> {
        let rtxn = self.env.read_txn().map_err(|e| SemanticCacheError::Storage(e.to_string()))?;
        Ok(self
            .degraded
            .get(&rtxn, tenant_id)
            .map_err(|e| SemanticCacheError::Storage(e.to_string()))?
            .map(|s| s.degraded)
            .unwrap_or(false))
    }

    pub fn list_events(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<CloudEventEnvelope>, SemanticCacheError> {
        let rtxn = self.env.read_txn().map_err(|e| SemanticCacheError::Storage(e.to_string()))?;
        let prefix = tenant_prefix(tenant_id);
        let mut out = Vec::new();
        for item in self
            .events
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| SemanticCacheError::Storage(e.to_string()))?
        {
            let (_, val) = item.map_err(|e| SemanticCacheError::Storage(e.to_string()))?;
            out.push(val);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn sample_create_request(
        index_uid: &str,
        raw_query: &str,
        embedding: Vec<f32>,
        epoch: u64,
    ) -> CreateSemanticCacheRequest {
        CreateSemanticCacheRequest {
            index_uid: index_uid.to_string(),
            raw_query: raw_query.to_string(),
            query_embedding: embedding,
            cached_response_json: r#"{"hits":[{"id":"doc-1"}]}"#.to_string(),
            commit_epoch: epoch,
            similarity_threshold: 0.9,
            prefix_suggestions: vec![
                "running shoes men".to_string(),
                "running shoes trail".to_string(),
            ],
        }
    }

    #[test]
    fn crud_and_lmdb_persistence_across_reopen() {
        let dir = tempdir().unwrap();
        let entry_id;
        {
            let store = SemanticCacheStore::open(dir.path()).unwrap();
            assert_eq!(store.schema_version().unwrap(), SCHEMA_VERSION);
            let (entry, created) = store
                .create(
                    "t1",
                    "actor-1",
                    Some("idem-1"),
                    sample_create_request("products", "  Running   Shoes  ", vec![1.0, 0.0], 10),
                )
                .unwrap();
            assert!(created);
            assert_eq!(entry.normalized_query, "running shoes");
            assert_eq!(entry.version, 1);
            assert_eq!(entry.hit_count, 0);
            assert_eq!(entry.created_by, "actor-1");
            entry_id = entry.id;
        }

        let reopened = SemanticCacheStore::open(dir.path()).unwrap();
        let fetched = reopened.get("t1", &entry_id).unwrap();
        assert_eq!(fetched.normalized_query, "running shoes");
        assert_eq!(reopened.list("t1").unwrap().len(), 1);

        let updated = reopened
            .update(
                "t1",
                "actor-2",
                &entry_id,
                UpdateSemanticCacheRequest {
                    expected_version: 1,
                    cached_response_json: Some(r#"{"hits":[{"id":"doc-2"}]}"#.to_string()),
                    commit_epoch: Some(12),
                    similarity_threshold: Some(0.92),
                    prefix_suggestions: Some(vec!["running socks".to_string()]),
                },
            )
            .unwrap();
        assert_eq!(updated.version, 2);
        assert_eq!(updated.commit_epoch, 12);
        assert_eq!(updated.similarity_threshold, 0.92);
        assert_eq!(updated.prefix_suggestions, vec!["running socks".to_string()]);
    }

    #[test]
    fn idempotency_deduplicates_create() {
        let dir = tempdir().unwrap();
        let store = SemanticCacheStore::open(dir.path()).unwrap();
        let (e1, c1) = store
            .create(
                "t1",
                "u1",
                Some("idem-dup"),
                sample_create_request("idx", "cloud search", vec![0.5, 0.5], 1),
            )
            .unwrap();
        let (e2, c2) = store
            .create(
                "t1",
                "u1",
                Some("idem-dup"),
                sample_create_request("idx", "cloud search", vec![0.5, 0.5], 1),
            )
            .unwrap();
        assert!(c1);
        assert!(!c2);
        assert_eq!(e1.id, e2.id);
        assert_eq!(store.list("t1").unwrap().len(), 1);
    }

    #[test]
    fn cross_tenant_isolation_returns_not_found() {
        let dir = tempdir().unwrap();
        let store = SemanticCacheStore::open(dir.path()).unwrap();
        let (entry, _) = store
            .create(
                "tenant-a",
                "u1",
                None,
                sample_create_request("idx", "secret query", vec![1.0, 0.0], 5),
            )
            .unwrap();

        assert!(matches!(store.get("tenant-b", &entry.id), Err(SemanticCacheError::NotFound(_))));
        assert!(store.list("tenant-b").unwrap().is_empty());
        assert!(matches!(
            store.delete("tenant-b", "u2", &entry.id),
            Err(SemanticCacheError::NotFound(_))
        ));
    }

    #[test]
    fn optimistic_lock_conflict_on_stale_version() {
        let dir = tempdir().unwrap();
        let store = SemanticCacheStore::open(dir.path()).unwrap();
        let (entry, _) = store
            .create("t1", "u1", None, sample_create_request("idx", "vector db", vec![1.0, 0.0], 1))
            .unwrap();

        let err = store
            .update(
                "t1",
                "u1",
                &entry.id,
                UpdateSemanticCacheRequest {
                    expected_version: 9,
                    cached_response_json: None,
                    commit_epoch: Some(2),
                    similarity_threshold: None,
                    prefix_suggestions: None,
                },
            )
            .unwrap_err();
        assert!(matches!(err, SemanticCacheError::Conflict { expected: 9, actual: 1 }));
    }

    #[test]
    fn sha256_hash_is_deterministic_and_normalized() {
        let h1 = compute_query_hash_sha256("t1", "idx", &normalize_query("  Hello World "));
        let h2 = compute_query_hash_sha256("t1", "idx", &normalize_query("hello   world"));
        let h3 = compute_query_hash_sha256("t2", "idx", &normalize_query("hello world"));
        assert_eq!(h1.len(), 64);
        assert_eq!(h1, h2);
        assert_ne!(h1, h3);
    }

    #[test]
    fn exact_query_hash_hit_increments_hit_count() {
        let dir = tempdir().unwrap();
        let store = SemanticCacheStore::open(dir.path()).unwrap();
        let (entry, _) = store
            .create(
                "t1",
                "u1",
                None,
                sample_create_request("products", "Running Shoes", vec![1.0, 0.0], 10),
            )
            .unwrap();

        let res = store
            .lookup_or_autocomplete(
                "t1",
                "reader",
                LookupRequest {
                    index_uid: "products".to_string(),
                    query: "  running   shoes ".to_string(),
                    query_embedding: vec![0.0, 1.0],
                    current_commit_epoch: 10,
                    max_suggestions: 5,
                },
            )
            .unwrap();
        assert!(res.cache_hit);
        assert_eq!(res.matched_entry_id.as_deref(), Some(entry.id.as_str()));
        assert_eq!(res.similarity_score, 1.0);
        assert!(!res.stale_invalidated);
        assert!(res.cached_response_json.is_some());
        assert!(!res.degraded_mode);
        assert_eq!(store.get("t1", &entry.id).unwrap().hit_count, 1);
    }

    #[test]
    fn semantic_cosine_hit_picks_highest_score() {
        let dir = tempdir().unwrap();
        let store = SemanticCacheStore::open(dir.path()).unwrap();
        let (lower, _) = store
            .create(
                "t1",
                "u1",
                None,
                sample_create_request("products", "trail sneakers", vec![0.92, 0.39], 10),
            )
            .unwrap();
        let (higher, _) = store
            .create(
                "t1",
                "u1",
                None,
                sample_create_request("products", "marathon shoes", vec![0.99, 0.14], 10),
            )
            .unwrap();

        let res = store
            .lookup_or_autocomplete(
                "t1",
                "reader",
                LookupRequest {
                    index_uid: "products".to_string(),
                    query: "distance footwear".to_string(),
                    query_embedding: vec![1.0, 0.0],
                    current_commit_epoch: 10,
                    max_suggestions: 5,
                },
            )
            .unwrap();
        assert!(res.cache_hit);
        assert_eq!(res.matched_entry_id.as_deref(), Some(higher.id.as_str()));
        assert!(res.similarity_score > 0.98);
        assert_eq!(store.get("t1", &higher.id).unwrap().hit_count, 1);
        assert_eq!(store.get("t1", &lower.id).unwrap().hit_count, 0);
    }

    #[test]
    fn commit_epoch_invalidates_stale_entries() {
        let dir = tempdir().unwrap();
        let store = SemanticCacheStore::open(dir.path()).unwrap();
        let (entry, _) = store
            .create(
                "t1",
                "u1",
                None,
                sample_create_request("products", "running shoes", vec![1.0, 0.0], 5),
            )
            .unwrap();

        let res = store
            .lookup_or_autocomplete(
                "t1",
                "reader",
                LookupRequest {
                    index_uid: "products".to_string(),
                    query: "running shoes".to_string(),
                    query_embedding: vec![1.0, 0.0],
                    current_commit_epoch: 6,
                    max_suggestions: 5,
                },
            )
            .unwrap();
        assert!(!res.cache_hit);
        assert!(res.stale_invalidated);
        assert!(res.matched_entry_id.is_none());
        assert!(res.cached_response_json.is_none());
        assert_eq!(store.get("t1", &entry.id).unwrap().hit_count, 0);
    }

    #[test]
    fn prefix_autocomplete_deduplicates_sorts_and_caps() {
        let dir = tempdir().unwrap();
        let store = SemanticCacheStore::open(dir.path()).unwrap();
        store
            .create(
                "t1",
                "u1",
                None,
                CreateSemanticCacheRequest {
                    index_uid: "catalog".to_string(),
                    raw_query: "run belt".to_string(),
                    query_embedding: vec![1.0, 0.0],
                    cached_response_json: "{}".to_string(),
                    commit_epoch: 1,
                    similarity_threshold: 0.9,
                    prefix_suggestions: vec![
                        "run shorts".to_string(),
                        "run belt".to_string(),
                        "run vest".to_string(),
                    ],
                },
            )
            .unwrap();
        store
            .create(
                "t1",
                "u1",
                None,
                CreateSemanticCacheRequest {
                    index_uid: "catalog".to_string(),
                    raw_query: "run cap".to_string(),
                    query_embedding: vec![0.0, 1.0],
                    cached_response_json: "{}".to_string(),
                    commit_epoch: 1,
                    similarity_threshold: 0.9,
                    prefix_suggestions: vec![
                        "run belt".to_string(),
                        "run socks".to_string(),
                        "other term".to_string(),
                    ],
                },
            )
            .unwrap();

        let res = store
            .lookup_or_autocomplete(
                "t1",
                "reader",
                LookupRequest {
                    index_uid: "catalog".to_string(),
                    query: "run".to_string(),
                    query_embedding: vec![],
                    current_commit_epoch: 1,
                    max_suggestions: 3,
                },
            )
            .unwrap();
        assert!(!res.cache_hit);
        assert_eq!(
            res.autocomplete_suggestions,
            vec!["run belt".to_string(), "run cap".to_string(), "run shorts".to_string()]
        );
    }

    #[test]
    fn degraded_mode_bypasses_cache_hit_and_preserves_hit_count() {
        let dir = tempdir().unwrap();
        let store = SemanticCacheStore::open(dir.path()).unwrap();
        let (entry, _) = store
            .create(
                "t1",
                "u1",
                None,
                sample_create_request("products", "running shoes", vec![1.0, 0.0], 10),
            )
            .unwrap();

        let state = store
            .set_degraded_mode("t1", "ops", true, Some("nvme latency spike".to_string()))
            .unwrap();
        assert!(state.degraded);
        assert!(store.is_degraded("t1").unwrap());

        let res = store
            .lookup_or_autocomplete(
                "t1",
                "reader",
                LookupRequest {
                    index_uid: "products".to_string(),
                    query: "running shoes".to_string(),
                    query_embedding: vec![1.0, 0.0],
                    current_commit_epoch: 10,
                    max_suggestions: 5,
                },
            )
            .unwrap();
        assert!(!res.cache_hit);
        assert!(res.degraded_mode);
        assert!(res.cached_response_json.is_none());
        assert_eq!(store.get("t1", &entry.id).unwrap().hit_count, 0);
    }

    #[test]
    fn delete_cascades_idempotency_and_cloudevents_survive() {
        let dir = tempdir().unwrap();
        let store = SemanticCacheStore::open(dir.path()).unwrap();
        let (entry, _) = store
            .create(
                "t1",
                "u1",
                Some("idem-del"),
                sample_create_request("products", "hiking boots", vec![1.0, 0.0], 1),
            )
            .unwrap();

        store.delete("t1", "u1", &entry.id).unwrap();
        assert!(matches!(store.get("t1", &entry.id), Err(SemanticCacheError::NotFound(_))));
        assert!(store.list("t1").unwrap().is_empty());

        let events = store.list_events("t1").unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].r#type, CLOUD_EVENT_TYPE);
        assert_eq!(events[0].data["action"], "semantic_cache.created");
        assert_eq!(events[1].data["action"], "semantic_cache.deleted");

        // Re-creating with same idempotency key creates a fresh record (no resurrection).
        let (recreated, was_created) = store
            .create(
                "t1",
                "u1",
                Some("idem-del"),
                sample_create_request("products", "hiking boots", vec![1.0, 0.0], 2),
            )
            .unwrap();
        assert!(was_created);
        assert_ne!(recreated.id, entry.id);
    }

    #[test]
    fn validation_rejects_bad_threshold_embedding_and_json() {
        let dir = tempdir().unwrap();
        let store = SemanticCacheStore::open(dir.path()).unwrap();

        let mut bad_threshold = sample_create_request("idx", "q", vec![1.0], 1);
        bad_threshold.similarity_threshold = 0.4;
        assert!(matches!(
            store.create("t1", "u1", None, bad_threshold),
            Err(SemanticCacheError::Validation(_))
        ));

        let bad_embedding = sample_create_request("idx", "q", vec![], 1);
        assert!(matches!(
            store.create("t1", "u1", None, bad_embedding),
            Err(SemanticCacheError::Validation(_))
        ));

        let mut bad_json = sample_create_request("idx", "q", vec![1.0], 1);
        bad_json.cached_response_json = "{not-json".to_string();
        assert!(matches!(
            store.create("t1", "u1", None, bad_json),
            Err(SemanticCacheError::Validation(_))
        ));
    }
}
