//! R24-F78: Adaptive Per-Tenant Learned Ranking (LTR) Engine.
//!
//! Provides ACID LMDB (`heed 0.23.0`) storage for tenant-scoped linear LTR
//! ranking models with Inverse Propensity Scoring (IPS) position-debiased
//! online click updates, deterministic candidate reranking, optimistic
//! concurrency control, idempotency keys, cascading deletes, per-tenant
//! degraded-mode gating, and immutable CloudEvents 1.0 audit records.

use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use heed::{types::Str, CommitOrAbort, Database, Env, EnvOpenOptions, WithoutTls};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub const FEATURE_ID: &str = "R24-F78";
pub const SCHEMA_VERSION: &str = "v1";
pub const EVENT_SOURCE: &str = "granola://ltr-engine/r24-f78";

const DB_MODELS: &str = "granola_ltr_engine_f78_models_v1";
const DB_CLICKS: &str = "granola_ltr_engine_f78_clicks_v1";
const DB_IDEMPOTENCY: &str = "granola_ltr_engine_f78_idempotency_v1";
const DB_DEGRADED: &str = "granola_ltr_engine_f78_degraded_v1";
const DB_EVENTS: &str = "granola_ltr_engine_f78_events_v1";
const DB_META: &str = "granola_ltr_engine_f78_meta_v1";

const META_SCHEMA_VERSION_KEY: &str = "schema_version";
const LMDB_MAP_SIZE: usize = 64 * 1024 * 1024;
const MAX_LMDB_DBS: u32 = 8;
const MIN_WEIGHT: f64 = 1e-6;
const MAX_LEARNING_RATE: f64 = 1.0;
const MAX_IPS_EXPONENT: f64 = 5.0;

#[derive(Debug, Error)]
pub enum LtrError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("version conflict: expected {expected}, actual {actual}")]
    VersionConflict { expected: u64, actual: u64 },
    #[error("degraded mode active: {0}")]
    DegradedMode(String),
    #[error("storage error: {0}")]
    Storage(String),
    #[error("serialization error: {0}")]
    Serialization(String),
}

impl From<heed::Error> for LtrError {
    fn from(err: heed::Error) -> Self {
        Self::Storage(err.to_string())
    }
}

impl From<serde_json::Error> for LtrError {
    fn from(err: serde_json::Error) -> Self {
        Self::Serialization(err.to_string())
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
pub struct LtrWeights {
    pub bm25: f64,
    pub dense: f64,
    pub freshness: f64,
    pub ctr_prior: f64,
}

impl LtrWeights {
    fn validate(&self) -> Result<(), LtrError> {
        validate_finite_non_negative(self.bm25, "weights.bm25")?;
        validate_finite_non_negative(self.dense, "weights.dense")?;
        validate_finite_non_negative(self.freshness, "weights.freshness")?;
        validate_finite_non_negative(self.ctr_prior, "weights.ctr_prior")?;
        let sum = self.bm25 + self.dense + self.freshness + self.ctr_prior;
        if !sum.is_finite() || sum <= 0.0 {
            return Err(LtrError::Validation(
                "weights must sum to a positive finite value".to_string(),
            ));
        }
        Ok(())
    }

    /// Projects each component to be strictly positive and normalizes weights to sum to `1.0`.
    pub fn normalized_positive(self) -> Self {
        let bm25 = self.bm25.max(MIN_WEIGHT);
        let dense = self.dense.max(MIN_WEIGHT);
        let freshness = self.freshness.max(MIN_WEIGHT);
        let ctr_prior = self.ctr_prior.max(MIN_WEIGHT);
        let total = bm25 + dense + freshness + ctr_prior;
        Self {
            bm25: bm25 / total,
            dense: dense / total,
            freshness: freshness / total,
            ctr_prior: ctr_prior / total,
        }
    }

    fn dot(&self, bm25: f64, dense: f64, freshness: f64, ctr_prior: f64) -> f64 {
        self.bm25 * bm25
            + self.dense * dense
            + self.freshness * freshness
            + self.ctr_prior * ctr_prior
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LtrModel {
    pub id: String,
    pub tenant_id: String,
    pub name: String,
    pub learning_rate: f64,
    pub ips_exponent: f64,
    pub weights: LtrWeights,
    pub trained_clicks: u64,
    pub model_sha256: String,
    pub version: u64,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateLtrModelRequest {
    pub name: String,
    pub learning_rate: f64,
    pub ips_exponent: f64,
    pub weights: LtrWeights,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpdateLtrModelRequest {
    pub expected_version: u64,
    pub name: Option<String>,
    pub learning_rate: Option<f64>,
    pub ips_exponent: Option<f64>,
    pub weights: Option<LtrWeights>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClickFeedbackEvent {
    pub model_id: String,
    pub query: String,
    pub doc_id: String,
    pub position: usize,
    pub clicked: bool,
    pub bm25_score: f64,
    pub dense_score: f64,
    pub freshness_score: f64,
    pub ctr_prior_score: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RankCandidate {
    pub doc_id: String,
    pub bm25_score: f64,
    pub dense_score: f64,
    pub freshness_score: f64,
    pub ctr_prior_score: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RankCandidatesRequest {
    pub model_id: String,
    pub candidates: Vec<RankCandidate>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RankedCandidate {
    pub doc_id: String,
    pub score: f64,
    pub rank: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CloudEventRecord {
    pub specversion: String,
    pub id: String,
    pub source: String,
    #[serde(rename = "type")]
    pub event_type: String,
    pub subject: String,
    pub tenant_id: String,
    pub time_ms: u64,
    pub data: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct IdempotencyRecord {
    model_id: String,
    request_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredClickRecord {
    click_id: String,
    tenant_id: String,
    model_id: String,
    query: String,
    doc_id: String,
    position: usize,
    clicked: bool,
    propensity: f64,
    ips_weight: f64,
    bm25_score: f64,
    dense_score: f64,
    freshness_score: f64,
    ctr_prior_score: f64,
    actor: String,
    recorded_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DegradedStateRecord {
    tenant_id: String,
    enabled: bool,
    updated_at_ms: u64,
}

pub struct LtrEngineStore {
    env: Env<WithoutTls>,
    models: Database<'static, Str, Str>,
    clicks: Database<'static, Str, Str>,
    idempotency: Database<'static, Str, Str>,
    degraded: Database<'static, Str, Str>,
    events: Database<'static, Str, Str>,
    meta: Database<'static, Str, Str>,
}

impl LtrEngineStore {
    pub fn open(path: &Path) -> Result<Self, LtrError> {
        fs::create_dir_all(path).map_err(|e| LtrError::Storage(e.to_string()))?;

        let env = unsafe {
            EnvOpenOptions::new()
                .read_txn_without_tls()
                .map_size(LMDB_MAP_SIZE)
                .max_dbs(MAX_LMDB_DBS)
                .open(path)?
        };

        let wtxn = env.write_txn()?;
        let CommitOrAbort::Commit((models, clicks, idempotency, degraded, events, meta)) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, heed::Error> {
                let models = dbo.create_database::<Str, Str>(wtxn, Some(DB_MODELS))?;
                let clicks = dbo.create_database::<Str, Str>(wtxn, Some(DB_CLICKS))?;
                let idempotency = dbo.create_database::<Str, Str>(wtxn, Some(DB_IDEMPOTENCY))?;
                let degraded = dbo.create_database::<Str, Str>(wtxn, Some(DB_DEGRADED))?;
                let events = dbo.create_database::<Str, Str>(wtxn, Some(DB_EVENTS))?;
                let meta = dbo.create_database::<Str, Str>(wtxn, Some(DB_META))?;
                meta.put(wtxn, META_SCHEMA_VERSION_KEY, SCHEMA_VERSION)?;
                Ok(CommitOrAbort::<_, ()>::Commit((
                    models,
                    clicks,
                    idempotency,
                    degraded,
                    events,
                    meta,
                )))
            })
            .map_err(|e| LtrError::Storage(format!("lmdb init failed: {e:?}")))?
        else {
            return Err(LtrError::Storage("aborted lmdb initialization".to_string()));
        };

        Ok(Self { env, models, clicks, idempotency, degraded, events, meta })
    }

    pub fn schema_version(&self) -> Result<String, LtrError> {
        let rtxn = self.env.read_txn()?;
        let version = self
            .meta
            .get(&rtxn, META_SCHEMA_VERSION_KEY)?
            .ok_or_else(|| LtrError::Storage("missing schema_version metadata".to_string()))?;
        Ok(version.to_string())
    }

    pub fn create_model(
        &self,
        tenant_id: &str,
        actor: &str,
        idempotency_key: Option<&str>,
        req: CreateLtrModelRequest,
    ) -> Result<(LtrModel, bool), LtrError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(actor, "actor")?;

        let name = req.name.trim().to_string();
        validate_non_empty(&name, "name")?;
        validate_learning_rate(req.learning_rate)?;
        validate_ips_exponent(req.ips_exponent)?;
        req.weights.validate()?;
        let weights = req.weights.normalized_positive();

        let clean_idemp = idempotency_key.map(str::trim).filter(|s| !s.is_empty());
        let request_hash = compute_sha256_json(&serde_json::json!({
            "name": name,
            "learning_rate": req.learning_rate.to_bits(),
            "ips_exponent": req.ips_exponent.to_bits(),
            "weights": {
                "bm25": weights.bm25.to_bits(),
                "dense": weights.dense.to_bits(),
                "freshness": weights.freshness.to_bits(),
                "ctr_prior": weights.ctr_prior.to_bits(),
            }
        }))?;

        let mut wtxn = self.env.write_txn()?;

        if let Some(idem_key) = clean_idemp {
            let db_key = tenant_key(tenant_id, idem_key);
            if let Some(existing_raw) = self.idempotency.get(&wtxn, &db_key)? {
                let record: IdempotencyRecord = serde_json::from_str(existing_raw)?;
                if record.request_hash != request_hash {
                    return Err(LtrError::Validation(
                        "idempotency key reused with a different request payload".to_string(),
                    ));
                }
                let model_key = tenant_key(tenant_id, &record.model_id);
                if let Some(model_raw) = self.models.get(&wtxn, &model_key)? {
                    let model: LtrModel = serde_json::from_str(model_raw)?;
                    return Ok((model, true));
                }
            }
        }

        let now = now_ms();
        let id = Uuid::new_v4().to_string();
        let version = 1;
        let trained_clicks = 0;
        let model_sha256 = compute_model_sha256(
            tenant_id,
            &id,
            &name,
            req.learning_rate,
            req.ips_exponent,
            weights,
            trained_clicks,
            version,
        )?;

        let model = LtrModel {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            name,
            learning_rate: req.learning_rate,
            ips_exponent: req.ips_exponent,
            weights,
            trained_clicks,
            model_sha256,
            version,
            created_at_ms: now,
            updated_at_ms: now,
        };

        let model_key = tenant_key(tenant_id, &id);
        let serialized_model = serde_json::to_string(&model)?;
        self.models.put(&mut wtxn, &model_key, &serialized_model)?;

        if let Some(idem_key) = clean_idemp {
            let db_key = tenant_key(tenant_id, idem_key);
            let record = IdempotencyRecord { model_id: id.clone(), request_hash };
            self.idempotency.put(&mut wtxn, &db_key, &serde_json::to_string(&record)?)?;
        }

        self.append_event(
            &mut wtxn,
            tenant_id,
            "com.granola.ltr.model.created.v1",
            &id,
            now,
            serde_json::json!({
                "actor": actor,
                "model_id": id,
                "name": model.name,
                "version": model.version,
                "model_sha256": model.model_sha256,
            }),
        )?;

        wtxn.commit()?;
        Ok((model, false))
    }

    pub fn list_models(&self, tenant_id: &str) -> Result<Vec<LtrModel>, LtrError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        let rtxn = self.env.read_txn()?;
        let prefix = tenant_prefix(tenant_id);
        let mut results = Vec::new();

        for entry in self.models.prefix_iter(&rtxn, &prefix)? {
            let (_key, val) = entry?;
            let model: LtrModel = serde_json::from_str(val)?;
            results.push(model);
        }

        results.sort_by(|a, b| a.created_at_ms.cmp(&b.created_at_ms).then_with(|| a.id.cmp(&b.id)));
        Ok(results)
    }

    pub fn get_model(&self, tenant_id: &str, id: &str) -> Result<LtrModel, LtrError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(id, "id")?;
        let rtxn = self.env.read_txn()?;
        let key = tenant_key(tenant_id, id);
        let raw = self
            .models
            .get(&rtxn, &key)?
            .ok_or_else(|| LtrError::NotFound(format!("model '{id}' not found")))?;
        let model: LtrModel = serde_json::from_str(raw)?;
        Ok(model)
    }

    pub fn update_model(
        &self,
        tenant_id: &str,
        actor: &str,
        id: &str,
        req: UpdateLtrModelRequest,
    ) -> Result<LtrModel, LtrError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(actor, "actor")?;
        validate_non_empty(id, "id")?;

        let mut wtxn = self.env.write_txn()?;
        let key = tenant_key(tenant_id, id);
        let raw = self
            .models
            .get(&wtxn, &key)?
            .ok_or_else(|| LtrError::NotFound(format!("model '{id}' not found")))?;
        let mut model: LtrModel = serde_json::from_str(raw)?;

        if model.version != req.expected_version {
            return Err(LtrError::VersionConflict {
                expected: req.expected_version,
                actual: model.version,
            });
        }

        if let Some(name) = req.name {
            let trimmed = name.trim().to_string();
            validate_non_empty(&trimmed, "name")?;
            model.name = trimmed;
        }
        if let Some(lr) = req.learning_rate {
            validate_learning_rate(lr)?;
            model.learning_rate = lr;
        }
        if let Some(exp) = req.ips_exponent {
            validate_ips_exponent(exp)?;
            model.ips_exponent = exp;
        }
        if let Some(weights) = req.weights {
            weights.validate()?;
            model.weights = weights.normalized_positive();
        }

        let now = now_ms();
        model.version += 1;
        model.updated_at_ms = now;
        model.model_sha256 = compute_model_sha256(
            tenant_id,
            &model.id,
            &model.name,
            model.learning_rate,
            model.ips_exponent,
            model.weights,
            model.trained_clicks,
            model.version,
        )?;

        self.models.put(&mut wtxn, &key, &serde_json::to_string(&model)?)?;

        self.append_event(
            &mut wtxn,
            tenant_id,
            "com.granola.ltr.model.updated.v1",
            &model.id,
            now,
            serde_json::json!({
                "actor": actor,
                "model_id": model.id,
                "version": model.version,
                "model_sha256": model.model_sha256,
            }),
        )?;

        wtxn.commit()?;
        Ok(model)
    }

    pub fn delete_model(&self, tenant_id: &str, actor: &str, id: &str) -> Result<bool, LtrError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(actor, "actor")?;
        validate_non_empty(id, "id")?;

        let mut wtxn = self.env.write_txn()?;
        let model_key = tenant_key(tenant_id, id);
        if self.models.get(&wtxn, &model_key)?.is_none() {
            return Ok(false);
        }

        self.models.delete(&mut wtxn, &model_key)?;

        // Cascade delete clicks associated with this tenant + model.
        let click_prefix = format!("{tenant_id}::{id}::");
        let click_keys_to_delete: Vec<String> = self
            .clicks
            .prefix_iter(&wtxn, &click_prefix)?
            .map(|entry| entry.map(|(k, _v)| k.to_string()))
            .collect::<Result<Vec<_>, _>>()?;
        let deleted_clicks = click_keys_to_delete.len();
        for key in click_keys_to_delete {
            self.clicks.delete(&mut wtxn, &key)?;
        }

        // Cascade delete idempotency keys pointing to this model.
        let idemp_prefix = tenant_prefix(tenant_id);
        let mut idemp_keys_to_delete = Vec::new();
        for entry in self.idempotency.prefix_iter(&wtxn, &idemp_prefix)? {
            let (k, v) = entry?;
            let rec: IdempotencyRecord = serde_json::from_str(v)?;
            if rec.model_id == id {
                idemp_keys_to_delete.push(k.to_string());
            }
        }
        let deleted_idemp = idemp_keys_to_delete.len();
        for key in idemp_keys_to_delete {
            self.idempotency.delete(&mut wtxn, &key)?;
        }

        let now = now_ms();
        self.append_event(
            &mut wtxn,
            tenant_id,
            "com.granola.ltr.model.deleted.v1",
            id,
            now,
            serde_json::json!({
                "actor": actor,
                "model_id": id,
                "deleted_clicks": deleted_clicks,
                "deleted_idempotency_keys": deleted_idemp,
            }),
        )?;

        wtxn.commit()?;
        Ok(true)
    }

    pub fn record_click_and_train(
        &self,
        tenant_id: &str,
        actor: &str,
        req: ClickFeedbackEvent,
    ) -> Result<LtrModel, LtrError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(actor, "actor")?;
        validate_non_empty(&req.model_id, "model_id")?;
        validate_non_empty(&req.query, "query")?;
        validate_non_empty(&req.doc_id, "doc_id")?;
        validate_finite(req.bm25_score, "bm25_score")?;
        validate_finite(req.dense_score, "dense_score")?;
        validate_finite(req.freshness_score, "freshness_score")?;
        validate_finite(req.ctr_prior_score, "ctr_prior_score")?;

        let mut wtxn = self.env.write_txn()?;

        if self.is_degraded_in_txn(&wtxn, tenant_id)? {
            return Err(LtrError::DegradedMode(format!(
                "tenant '{tenant_id}' is in degraded mode; online LTR training is disabled"
            )));
        }

        let model_key = tenant_key(tenant_id, &req.model_id);
        let raw = self
            .models
            .get(&wtxn, &model_key)?
            .ok_or_else(|| LtrError::NotFound(format!("model '{}' not found", req.model_id)))?;
        let mut model: LtrModel = serde_json::from_str(raw)?;

        // Position-debiased Inverse Propensity Scoring (IPS):
        // p(pos) = 1.0 / (pos + 1)^ips_exponent
        // w = 1.0 / p(pos)
        let propensity = 1.0 / (req.position as f64 + 1.0).powf(model.ips_exponent);
        let ips_weight = 1.0 / propensity;

        let pred_score = model.weights.dot(
            req.bm25_score,
            req.dense_score,
            req.freshness_score,
            req.ctr_prior_score,
        );
        let pred_prob = sigmoid(pred_score);
        let target = if req.clicked { 1.0 } else { 0.0 };
        let grad_factor = model.learning_rate * ips_weight * (target - pred_prob);

        let updated = LtrWeights {
            bm25: model.weights.bm25 + grad_factor * req.bm25_score,
            dense: model.weights.dense + grad_factor * req.dense_score,
            freshness: model.weights.freshness + grad_factor * req.freshness_score,
            ctr_prior: model.weights.ctr_prior + grad_factor * req.ctr_prior_score,
        }
        .normalized_positive();

        let now = now_ms();
        model.weights = updated;
        model.trained_clicks += 1;
        model.version += 1;
        model.updated_at_ms = now;
        model.model_sha256 = compute_model_sha256(
            tenant_id,
            &model.id,
            &model.name,
            model.learning_rate,
            model.ips_exponent,
            model.weights,
            model.trained_clicks,
            model.version,
        )?;

        self.models.put(&mut wtxn, &model_key, &serde_json::to_string(&model)?)?;

        let click_id = Uuid::new_v4().to_string();
        let click_key = format!("{tenant_id}::{}::{click_id}", model.id);
        let click_record = StoredClickRecord {
            click_id: click_id.clone(),
            tenant_id: tenant_id.to_string(),
            model_id: model.id.clone(),
            query: req.query.trim().to_string(),
            doc_id: req.doc_id.trim().to_string(),
            position: req.position,
            clicked: req.clicked,
            propensity,
            ips_weight,
            bm25_score: req.bm25_score,
            dense_score: req.dense_score,
            freshness_score: req.freshness_score,
            ctr_prior_score: req.ctr_prior_score,
            actor: actor.to_string(),
            recorded_at_ms: now,
        };
        self.clicks.put(&mut wtxn, &click_key, &serde_json::to_string(&click_record)?)?;

        self.append_event(
            &mut wtxn,
            tenant_id,
            "com.granola.ltr.model.trained.v1",
            &model.id,
            now,
            serde_json::json!({
                "actor": actor,
                "model_id": model.id,
                "click_id": click_id,
                "doc_id": click_record.doc_id,
                "position": req.position,
                "clicked": req.clicked,
                "propensity": propensity,
                "ips_weight": ips_weight,
                "trained_clicks": model.trained_clicks,
                "version": model.version,
                "model_sha256": model.model_sha256,
            }),
        )?;

        wtxn.commit()?;
        Ok(model)
    }

    pub fn rank_candidates(
        &self,
        tenant_id: &str,
        actor: &str,
        req: RankCandidatesRequest,
    ) -> Result<Vec<RankedCandidate>, LtrError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(actor, "actor")?;
        validate_non_empty(&req.model_id, "model_id")?;

        let model = self.get_model(tenant_id, &req.model_id)?;

        let mut scored = Vec::with_capacity(req.candidates.len());
        for cand in req.candidates {
            validate_non_empty(&cand.doc_id, "candidate.doc_id")?;
            validate_finite(cand.bm25_score, "candidate.bm25_score")?;
            validate_finite(cand.dense_score, "candidate.dense_score")?;
            validate_finite(cand.freshness_score, "candidate.freshness_score")?;
            validate_finite(cand.ctr_prior_score, "candidate.ctr_prior_score")?;

            let score = model.weights.dot(
                cand.bm25_score,
                cand.dense_score,
                cand.freshness_score,
                cand.ctr_prior_score,
            );
            scored.push((cand.doc_id, score));
        }

        scored.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

        let ranked = scored
            .into_iter()
            .enumerate()
            .map(|(idx, (doc_id, score))| RankedCandidate { doc_id, score, rank: idx + 1 })
            .collect();

        Ok(ranked)
    }

    pub fn set_degraded_mode(
        &self,
        tenant_id: &str,
        actor: &str,
        enabled: bool,
    ) -> Result<bool, LtrError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(actor, "actor")?;

        let mut wtxn = self.env.write_txn()?;
        let now = now_ms();
        let state =
            DegradedStateRecord { tenant_id: tenant_id.to_string(), enabled, updated_at_ms: now };
        self.degraded.put(&mut wtxn, tenant_id, &serde_json::to_string(&state)?)?;

        self.append_event(
            &mut wtxn,
            tenant_id,
            "com.granola.ltr.degraded_mode.changed.v1",
            tenant_id,
            now,
            serde_json::json!({
                "actor": actor,
                "enabled": enabled,
            }),
        )?;

        wtxn.commit()?;
        Ok(enabled)
    }

    pub fn is_degraded(&self, tenant_id: &str) -> Result<bool, LtrError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        let rtxn = self.env.read_txn()?;
        match self.degraded.get(&rtxn, tenant_id)? {
            Some(raw) => {
                let state: DegradedStateRecord = serde_json::from_str(raw)?;
                Ok(state.enabled)
            }
            None => Ok(false),
        }
    }

    pub fn list_events(&self, tenant_id: &str) -> Result<Vec<CloudEventRecord>, LtrError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        let rtxn = self.env.read_txn()?;
        let prefix = tenant_prefix(tenant_id);
        let mut results = Vec::new();

        for entry in self.events.prefix_iter(&rtxn, &prefix)? {
            let (_k, v) = entry?;
            let event: CloudEventRecord = serde_json::from_str(v)?;
            results.push(event);
        }

        results.sort_by(|a, b| a.time_ms.cmp(&b.time_ms).then_with(|| a.id.cmp(&b.id)));
        Ok(results)
    }

    fn is_degraded_in_txn(&self, txn: &heed::RwTxn<'_>, tenant_id: &str) -> Result<bool, LtrError> {
        match self.degraded.get(txn, tenant_id)? {
            Some(raw) => {
                let state: DegradedStateRecord = serde_json::from_str(raw)?;
                Ok(state.enabled)
            }
            None => Ok(false),
        }
    }

    fn append_event(
        &self,
        wtxn: &mut heed::RwTxn<'_>,
        tenant_id: &str,
        event_type: &str,
        subject: &str,
        time_ms: u64,
        data: serde_json::Value,
    ) -> Result<(), LtrError> {
        let id = Uuid::new_v4().to_string();
        let event = CloudEventRecord {
            specversion: "1.0".to_string(),
            id: id.clone(),
            source: EVENT_SOURCE.to_string(),
            event_type: event_type.to_string(),
            subject: subject.to_string(),
            tenant_id: tenant_id.to_string(),
            time_ms,
            data,
        };
        let key = format!("{tenant_id}::{time_ms:020}::{id}");
        self.events.put(wtxn, &key, &serde_json::to_string(&event)?)?;
        Ok(())
    }
}

fn tenant_key(tenant_id: &str, id: &str) -> String {
    format!("{tenant_id}::{id}")
}

fn tenant_prefix(tenant_id: &str) -> String {
    format!("{tenant_id}::")
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

fn sigmoid(x: f64) -> f64 {
    1.0 / (1.0 + (-x).exp())
}

fn validate_non_empty(value: &str, field: &str) -> Result<(), LtrError> {
    if value.trim().is_empty() {
        return Err(LtrError::Validation(format!("{field} must not be empty")));
    }
    Ok(())
}

fn validate_finite(value: f64, field: &str) -> Result<(), LtrError> {
    if !value.is_finite() {
        return Err(LtrError::Validation(format!("{field} must be finite")));
    }
    Ok(())
}

fn validate_finite_non_negative(value: f64, field: &str) -> Result<(), LtrError> {
    validate_finite(value, field)?;
    if value < 0.0 {
        return Err(LtrError::Validation(format!("{field} must be non-negative")));
    }
    Ok(())
}

fn validate_learning_rate(lr: f64) -> Result<(), LtrError> {
    validate_finite(lr, "learning_rate")?;
    if lr <= 0.0 || lr > MAX_LEARNING_RATE {
        return Err(LtrError::Validation(format!(
            "learning_rate must be in (0.0, {MAX_LEARNING_RATE}]"
        )));
    }
    Ok(())
}

fn validate_ips_exponent(exp: f64) -> Result<(), LtrError> {
    validate_finite(exp, "ips_exponent")?;
    if !(0.0..=MAX_IPS_EXPONENT).contains(&exp) {
        return Err(LtrError::Validation(format!(
            "ips_exponent must be in [0.0, {MAX_IPS_EXPONENT}]"
        )));
    }
    Ok(())
}

fn compute_sha256_json(value: &serde_json::Value) -> Result<String, LtrError> {
    let bytes = serde_json::to_vec(value)?;
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    Ok(hex::encode(hasher.finalize()))
}

#[allow(clippy::too_many_arguments)]
fn compute_model_sha256(
    tenant_id: &str,
    id: &str,
    name: &str,
    learning_rate: f64,
    ips_exponent: f64,
    weights: LtrWeights,
    trained_clicks: u64,
    version: u64,
) -> Result<String, LtrError> {
    compute_sha256_json(&serde_json::json!({
        "tenant_id": tenant_id,
        "id": id,
        "name": name,
        "learning_rate": learning_rate.to_bits(),
        "ips_exponent": ips_exponent.to_bits(),
        "weights": {
            "bm25": weights.bm25.to_bits(),
            "dense": weights.dense.to_bits(),
            "freshness": weights.freshness.to_bits(),
            "ctr_prior": weights.ctr_prior.to_bits(),
        },
        "trained_clicks": trained_clicks,
        "version": version,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn sample_weights() -> LtrWeights {
        LtrWeights { bm25: 0.4, dense: 0.3, freshness: 0.2, ctr_prior: 0.1 }
    }

    fn open_store() -> (tempfile::TempDir, LtrEngineStore) {
        let dir = tempdir().expect("create tempdir");
        let store = LtrEngineStore::open(dir.path()).expect("open store");
        (dir, store)
    }

    #[test]
    fn test_crud_and_schema_version() {
        let (_dir, store) = open_store();
        assert_eq!(store.schema_version().expect("schema"), "v1");

        let (created, replayed) = store
            .create_model(
                "tenant-a",
                "admin",
                None,
                CreateLtrModelRequest {
                    name: "Default Ranker".to_string(),
                    learning_rate: 0.05,
                    ips_exponent: 0.7,
                    weights: sample_weights(),
                },
            )
            .expect("create model");
        assert!(!replayed);
        assert_eq!(created.version, 1);
        assert_eq!(created.trained_clicks, 0);
        assert_eq!(created.model_sha256.len(), 64);

        let fetched = store.get_model("tenant-a", &created.id).expect("get model");
        assert_eq!(fetched, created);

        let listed = store.list_models("tenant-a").expect("list models");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, created.id);

        let updated = store
            .update_model(
                "tenant-a",
                "admin",
                &created.id,
                UpdateLtrModelRequest {
                    expected_version: 1,
                    name: Some("Updated Ranker".to_string()),
                    learning_rate: Some(0.1),
                    ips_exponent: None,
                    weights: None,
                },
            )
            .expect("update model");
        assert_eq!(updated.version, 2);
        assert_eq!(updated.name, "Updated Ranker");
        assert!((updated.learning_rate - 0.1).abs() < 1e-12);
        assert_ne!(updated.model_sha256, created.model_sha256);

        let deleted = store.delete_model("tenant-a", "admin", &created.id).expect("delete model");
        assert!(deleted);
        assert!(store.list_models("tenant-a").expect("list").is_empty());

        let events = store.list_events("tenant-a").expect("events");
        let event_types: Vec<&str> = events.iter().map(|e| e.event_type.as_str()).collect();
        assert!(event_types.contains(&"com.granola.ltr.model.created.v1"));
        assert!(event_types.contains(&"com.granola.ltr.model.updated.v1"));
        assert!(event_types.contains(&"com.granola.ltr.model.deleted.v1"));
    }

    #[test]
    fn test_idempotency_replay_and_mismatch() {
        let (_dir, store) = open_store();
        let req = CreateLtrModelRequest {
            name: "Idempotent Model".to_string(),
            learning_rate: 0.05,
            ips_exponent: 0.5,
            weights: sample_weights(),
        };

        let (m1, replayed1) = store
            .create_model("tenant-a", "alice", Some("idem-1"), req.clone())
            .expect("first create");
        assert!(!replayed1);

        let (m2, replayed2) =
            store.create_model("tenant-a", "alice", Some("idem-1"), req).expect("replayed create");
        assert!(replayed2);
        assert_eq!(m1.id, m2.id);
        assert_eq!(m1.model_sha256, m2.model_sha256);

        let err = store
            .create_model(
                "tenant-a",
                "alice",
                Some("idem-1"),
                CreateLtrModelRequest {
                    name: "Different Name".to_string(),
                    learning_rate: 0.05,
                    ips_exponent: 0.5,
                    weights: sample_weights(),
                },
            )
            .expect_err("payload mismatch must error");
        assert!(matches!(err, LtrError::Validation(_)));
    }

    #[test]
    fn test_version_conflict() {
        let (_dir, store) = open_store();
        let (model, _) = store
            .create_model(
                "tenant-a",
                "alice",
                None,
                CreateLtrModelRequest {
                    name: "Conflict Test".to_string(),
                    learning_rate: 0.05,
                    ips_exponent: 0.5,
                    weights: sample_weights(),
                },
            )
            .expect("create");

        let err = store
            .update_model(
                "tenant-a",
                "alice",
                &model.id,
                UpdateLtrModelRequest {
                    expected_version: 99,
                    name: Some("Stale Update".to_string()),
                    ..Default::default()
                },
            )
            .expect_err("must conflict");
        assert!(matches!(err, LtrError::VersionConflict { expected: 99, actual: 1 }));
    }

    #[test]
    fn test_tenant_isolation() {
        let (_dir, store) = open_store();
        let (m_a, _) = store
            .create_model(
                "tenant-a",
                "alice",
                None,
                CreateLtrModelRequest {
                    name: "Alpha".to_string(),
                    learning_rate: 0.05,
                    ips_exponent: 0.5,
                    weights: sample_weights(),
                },
            )
            .expect("create a");

        assert!(store.list_models("tenant-b").expect("list b").is_empty());
        assert!(matches!(store.get_model("tenant-b", &m_a.id), Err(LtrError::NotFound(_))));
        assert!(!store.delete_model("tenant-b", "bob", &m_a.id).expect("cross-tenant delete"));
        assert!(store.get_model("tenant-a", &m_a.id).is_ok());
    }

    #[test]
    fn test_degraded_mode_blocks_online_training() {
        let (_dir, store) = open_store();
        let (model, _) = store
            .create_model(
                "tenant-a",
                "alice",
                None,
                CreateLtrModelRequest {
                    name: "Guarded Model".to_string(),
                    learning_rate: 0.1,
                    ips_exponent: 0.8,
                    weights: sample_weights(),
                },
            )
            .expect("create");

        assert!(!store.is_degraded("tenant-a").expect("not degraded"));
        assert!(store.set_degraded_mode("tenant-a", "ops", true).expect("enable degraded"));
        assert!(store.is_degraded("tenant-a").expect("is degraded"));

        let err = store
            .record_click_and_train(
                "tenant-a",
                "worker",
                ClickFeedbackEvent {
                    model_id: model.id.clone(),
                    query: "rust lmdb".to_string(),
                    doc_id: "doc-1".to_string(),
                    position: 2,
                    clicked: true,
                    bm25_score: 1.0,
                    dense_score: 0.5,
                    freshness_score: 0.2,
                    ctr_prior_score: 0.1,
                },
            )
            .expect_err("must reject in degraded mode");
        assert!(matches!(err, LtrError::DegradedMode(_)));

        // Other tenant remains unaffected.
        assert!(!store.is_degraded("tenant-b").expect("tenant b healthy"));

        // Re-enable training.
        assert!(!store.set_degraded_mode("tenant-a", "ops", false).expect("disable degraded"));
        let trained = store
            .record_click_and_train(
                "tenant-a",
                "worker",
                ClickFeedbackEvent {
                    model_id: model.id,
                    query: "rust lmdb".to_string(),
                    doc_id: "doc-1".to_string(),
                    position: 2,
                    clicked: true,
                    bm25_score: 1.0,
                    dense_score: 0.5,
                    freshness_score: 0.2,
                    ctr_prior_score: 0.1,
                },
            )
            .expect("training resumes");
        assert_eq!(trained.trained_clicks, 1);
    }

    #[test]
    fn test_cascading_delete_removes_clicks_and_idempotency() {
        let (_dir, store) = open_store();
        let req = CreateLtrModelRequest {
            name: "Cascade Model".to_string(),
            learning_rate: 0.1,
            ips_exponent: 0.6,
            weights: sample_weights(),
        };
        let (model, _) = store
            .create_model("tenant-a", "alice", Some("idem-cascade"), req.clone())
            .expect("create");

        store
            .record_click_and_train(
                "tenant-a",
                "worker",
                ClickFeedbackEvent {
                    model_id: model.id.clone(),
                    query: "cascade".to_string(),
                    doc_id: "doc-1".to_string(),
                    position: 1,
                    clicked: true,
                    bm25_score: 0.8,
                    dense_score: 0.9,
                    freshness_score: 0.1,
                    ctr_prior_score: 0.2,
                },
            )
            .expect("record click");

        assert!(store.delete_model("tenant-a", "alice", &model.id).expect("delete"));

        let rtxn = store.env.read_txn().expect("read txn");
        let click_prefix = format!("tenant-a::{}::", model.id);
        let remaining_clicks =
            store.clicks.prefix_iter(&rtxn, &click_prefix).expect("iter clicks").count();
        assert_eq!(remaining_clicks, 0);

        let idemp_key = tenant_key("tenant-a", "idem-cascade");
        assert!(store.idempotency.get(&rtxn, &idemp_key).expect("get idemp").is_none());
        drop(rtxn);

        // Same idempotency key can now create a fresh model without resurrection.
        let (recreated, replayed) =
            store.create_model("tenant-a", "alice", Some("idem-cascade"), req).expect("recreate");
        assert!(!replayed);
        assert_ne!(recreated.id, model.id);
    }

    #[test]
    fn test_ips_debiased_online_weight_update() {
        let (_dir, store) = open_store();
        let equal_weights =
            LtrWeights { bm25: 0.25, dense: 0.25, freshness: 0.25, ctr_prior: 0.25 };
        let (top_model, _) = store
            .create_model(
                "tenant-a",
                "alice",
                None,
                CreateLtrModelRequest {
                    name: "Top Click".to_string(),
                    learning_rate: 0.1,
                    ips_exponent: 1.0,
                    weights: equal_weights,
                },
            )
            .expect("create top");
        let (deep_model, _) = store
            .create_model(
                "tenant-a",
                "alice",
                None,
                CreateLtrModelRequest {
                    name: "Deep Click".to_string(),
                    learning_rate: 0.1,
                    ips_exponent: 1.0,
                    weights: equal_weights,
                },
            )
            .expect("create deep");

        let top_after = store
            .record_click_and_train(
                "tenant-a",
                "worker",
                ClickFeedbackEvent {
                    model_id: top_model.id,
                    query: "vector search".to_string(),
                    doc_id: "doc-dense".to_string(),
                    position: 0,
                    clicked: true,
                    bm25_score: 0.0,
                    dense_score: 1.0,
                    freshness_score: 0.0,
                    ctr_prior_score: 0.0,
                },
            )
            .expect("train top");

        let deep_after = store
            .record_click_and_train(
                "tenant-a",
                "worker",
                ClickFeedbackEvent {
                    model_id: deep_model.id,
                    query: "vector search".to_string(),
                    doc_id: "doc-dense".to_string(),
                    position: 4,
                    clicked: true,
                    bm25_score: 0.0,
                    dense_score: 1.0,
                    freshness_score: 0.0,
                    ctr_prior_score: 0.0,
                },
            )
            .expect("train deep");

        // Both clicks boost dense weight above initial 0.25, and lower position
        // carries a larger IPS weight (5.0 vs 1.0) so it produces a bigger boost.
        assert!(top_after.weights.dense > 0.25);
        assert!(deep_after.weights.dense > top_after.weights.dense);

        let sum = deep_after.weights.bm25
            + deep_after.weights.dense
            + deep_after.weights.freshness
            + deep_after.weights.ctr_prior;
        assert!((sum - 1.0).abs() < 1e-9);
        assert_ne!(deep_after.model_sha256, deep_model.model_sha256);
    }

    #[test]
    fn test_rank_candidates_order_changes_after_training() {
        let (_dir, store) = open_store();
        let (model, _) = store
            .create_model(
                "tenant-a",
                "alice",
                None,
                CreateLtrModelRequest {
                    name: "Reranker".to_string(),
                    learning_rate: 0.25,
                    ips_exponent: 0.8,
                    weights: LtrWeights { bm25: 0.7, dense: 0.1, freshness: 0.1, ctr_prior: 0.1 },
                },
            )
            .expect("create");

        let candidates = vec![
            RankCandidate {
                doc_id: "doc-bm25".to_string(),
                bm25_score: 1.0,
                dense_score: 0.1,
                freshness_score: 0.0,
                ctr_prior_score: 0.0,
            },
            RankCandidate {
                doc_id: "doc-dense".to_string(),
                bm25_score: 0.1,
                dense_score: 1.0,
                freshness_score: 0.0,
                ctr_prior_score: 0.0,
            },
        ];

        let before = store
            .rank_candidates(
                "tenant-a",
                "searcher",
                RankCandidatesRequest {
                    model_id: model.id.clone(),
                    candidates: candidates.clone(),
                },
            )
            .expect("rank before");
        assert_eq!(before[0].doc_id, "doc-bm25");
        assert_eq!(before[0].rank, 1);
        assert_eq!(before[1].doc_id, "doc-dense");
        assert_eq!(before[1].rank, 2);

        // Simulate repeated position-debiased clicks favoring dense relevance.
        for _ in 0..8 {
            store
                .record_click_and_train(
                    "tenant-a",
                    "worker",
                    ClickFeedbackEvent {
                        model_id: model.id.clone(),
                        query: "semantic query".to_string(),
                        doc_id: "doc-dense".to_string(),
                        position: 3,
                        clicked: true,
                        bm25_score: 0.0,
                        dense_score: 1.0,
                        freshness_score: 0.0,
                        ctr_prior_score: 0.0,
                    },
                )
                .expect("train dense");
        }

        let after = store
            .rank_candidates(
                "tenant-a",
                "searcher",
                RankCandidatesRequest { model_id: model.id, candidates },
            )
            .expect("rank after");
        assert_eq!(after[0].doc_id, "doc-dense");
        assert_eq!(after[0].rank, 1);
        assert!(after[0].score > after[1].score);
    }
}
