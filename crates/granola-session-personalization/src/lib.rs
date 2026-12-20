//! R24-F52: Real-Time Session & User Behavioral Personalization
//!
//! ACID LMDB (`heed 0.23.0`) persistence for pseudonymized real-time session profiles,
//! GDPR consent enforcement, exponential time-decay behavioral reranking, cold-start
//! category prior fallback, per-tenant degraded-mode switching, optimistic locking,
//! idempotency deduplication, GDPR erasure without resurrection, and immutable
//! CloudEvents 1.0 audit logging.

use std::collections::HashMap;
use std::path::Path;

use chrono::Utc;
use heed::types::{SerdeJson, Str};
use heed::{Database, Env, EnvOpenOptions, WithoutTls};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub const FEATURE_ID: &str = "R24-F52";
pub const CLOUD_EVENT_TYPE: &str =
    "com.strataiq.r24.real_time_session_user_behavioral_personalization.v1";
pub const SCHEMA_VERSION: &str = "20261219_batch10_f52_v1";

const DB_PROFILES: &str = "granola_session_profiles_f52";
const DB_IDEMP: &str = "granola_session_profiles_f52_idemp";
const DB_EVENTS: &str = "granola_session_profiles_f52_events";
const DB_META: &str = "granola_session_profiles_f52_meta";
const DB_DEGRADED: &str = "granola_session_profiles_f52_degraded";

const MIN_TTL_SECONDS: u64 = 60;
const MAX_TTL_SECONDS: u64 = 86_400;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PersonalizationError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("conflict: expected version {expected}, actual {actual}")]
    Conflict { expected: u64, actual: u64 },
    #[error("storage error: {0}")]
    Storage(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CategoryWeight {
    pub category: String,
    pub weight: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SessionProfile {
    pub id: String,
    pub tenant_id: String,
    pub session_alias: String,
    pub pseudonym_sha256: String,
    pub gdpr_consent: bool,
    pub ttl_seconds: u64,
    pub decay_half_life_secs: f64,
    pub category_priors: Vec<CategoryWeight>,
    pub intent_vector: Vec<f32>,
    pub events_observed: u64,
    pub r38_intent_label: String,
    pub version: u64,
    pub created_at: String,
    pub updated_at: String,
    pub created_by: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateSessionProfileRequest {
    pub session_alias: String,
    pub gdpr_consent: bool,
    pub ttl_seconds: u64,
    pub decay_half_life_secs: f64,
    pub category_priors: Vec<CategoryWeight>,
    pub intent_vector: Vec<f32>,
    pub r38_intent_label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct UpdateSessionProfileRequest {
    pub expected_version: u64,
    pub gdpr_consent: Option<bool>,
    pub ttl_seconds: Option<u64>,
    pub decay_half_life_secs: Option<f64>,
    pub category_priors: Option<Vec<CategoryWeight>>,
    pub intent_vector: Option<Vec<f32>>,
    pub r38_intent_label: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RerankCandidate {
    pub doc_id: String,
    pub base_score: f64,
    pub category: String,
    pub embedding: Vec<f32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RerankRequest {
    pub elapsed_secs: f64,
    pub candidates: Vec<RerankCandidate>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RerankedItem {
    pub doc_id: String,
    pub final_score: f64,
    pub boost_applied: f64,
    pub used_cold_start_prior: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RerankResult {
    pub session_id: String,
    pub decay_factor: f64,
    pub cold_start: bool,
    pub degraded_mode: bool,
    pub items: Vec<RerankedItem>,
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
pub struct SessionPersonalizationStore {
    env: Env<WithoutTls>,
    profiles: Database<'static, Str, SerdeJson<SessionProfile>>,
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

fn validate_non_empty(value: &str, field: &str) -> Result<(), PersonalizationError> {
    if value.trim().is_empty() {
        return Err(PersonalizationError::Validation(format!("{field} must not be empty")));
    }
    Ok(())
}

fn validate_ttl(ttl_seconds: u64) -> Result<(), PersonalizationError> {
    if !(MIN_TTL_SECONDS..=MAX_TTL_SECONDS).contains(&ttl_seconds) {
        return Err(PersonalizationError::Validation(format!(
            "ttl_seconds must be within {MIN_TTL_SECONDS}..={MAX_TTL_SECONDS}"
        )));
    }
    Ok(())
}

fn validate_half_life(half_life_secs: f64) -> Result<(), PersonalizationError> {
    if !half_life_secs.is_finite() || half_life_secs <= 0.0 {
        return Err(PersonalizationError::Validation(
            "decay_half_life_secs must be a finite number > 0.0".to_string(),
        ));
    }
    Ok(())
}

fn validate_priors(priors: &[CategoryWeight]) -> Result<(), PersonalizationError> {
    for prior in priors {
        validate_non_empty(&prior.category, "category_priors.category")?;
        if !prior.weight.is_finite() {
            return Err(PersonalizationError::Validation(
                "category_priors.weight must be finite".to_string(),
            ));
        }
    }
    Ok(())
}

fn validate_vector(vec: &[f32], field: &str) -> Result<(), PersonalizationError> {
    if vec.iter().any(|v| !v.is_finite()) {
        return Err(PersonalizationError::Validation(format!(
            "{field} must contain finite values"
        )));
    }
    Ok(())
}

/// Computes the deterministic SHA-256 hex digest of `"{tenant_id}:{session_alias}"`.
pub fn compute_pseudonym_sha256(tenant_id: &str, session_alias: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(tenant_id.as_bytes());
    hasher.update(b":");
    hasher.update(session_alias.as_bytes());
    hex::encode(hasher.finalize())
}

fn cosine_similarity(a: &[f32], b: &[f32]) -> f64 {
    if a.is_empty() || a.len() != b.len() {
        return 0.0;
    }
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
    let denom = norm_a.sqrt() * norm_b.sqrt();
    if denom == 0.0 || !denom.is_finite() {
        return 0.0;
    }
    (dot / denom).clamp(-1.0, 1.0)
}

impl SessionPersonalizationStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, PersonalizationError> {
        std::fs::create_dir_all(path.as_ref())
            .map_err(|e| PersonalizationError::Storage(format!("create_dir_all failed: {e}")))?;
        let mut opts = EnvOpenOptions::new().read_txn_without_tls();
        opts.map_size(64 * 1024 * 1024).max_dbs(12);
        let env: Env<WithoutTls> = unsafe { opts.open(path.as_ref()) }
            .map_err(|e| PersonalizationError::Storage(format!("open lmdb failed: {e}")))?;
        let wtxn = env
            .write_txn()
            .map_err(|e| PersonalizationError::Storage(format!("write_txn failed: {e}")))?;
        let heed::CommitOrAbort::Commit((profiles, idempotency, events, meta, degraded)) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, heed::Error> {
                let profiles = dbo.create_database(wtxn, Some(DB_PROFILES))?;
                let idempotency = dbo.create_database(wtxn, Some(DB_IDEMP))?;
                let events = dbo.create_database(wtxn, Some(DB_EVENTS))?;
                let meta = dbo.create_database(wtxn, Some(DB_META))?;
                let degraded = dbo.create_database(wtxn, Some(DB_DEGRADED))?;
                meta.put(wtxn, "schema_version", SCHEMA_VERSION)?;
                meta.put(wtxn, "feature_id", FEATURE_ID)?;
                Ok(heed::CommitOrAbort::<_, ()>::Commit((
                    profiles,
                    idempotency,
                    events,
                    meta,
                    degraded,
                )))
            })
            .map_err(|e| PersonalizationError::Storage(format!("lmdb init failed: {e:?}")))?
        else {
            return Err(PersonalizationError::Storage("lmdb init aborted".to_string()));
        };
        Ok(Self { env, profiles, idempotency, events, meta, degraded })
    }

    pub fn schema_version(&self) -> Result<String, PersonalizationError> {
        let rtxn = self.env.read_txn().map_err(|e| PersonalizationError::Storage(e.to_string()))?;
        Ok(self
            .meta
            .get(&rtxn, "schema_version")
            .map_err(|e| PersonalizationError::Storage(e.to_string()))?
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
    ) -> Result<(), PersonalizationError> {
        let prefix = tenant_prefix(tenant_id);
        let seq = self
            .events
            .prefix_iter(wtxn, &prefix)
            .map_err(|e| PersonalizationError::Storage(e.to_string()))?
            .count() as u64
            + 1;
        let key = format!("{prefix}{seq:020}");
        let envelope = CloudEventEnvelope {
            specversion: "1.0".to_string(),
            id: Uuid::new_v4().to_string(),
            source: "/api/v2/granola/real-time-session-user-behavioral-personalization".to_string(),
            r#type: CLOUD_EVENT_TYPE.to_string(),
            subject: subject.to_string(),
            time: now_rfc3339(),
            tenant_id: tenant_id.to_string(),
            actor_id: actor_id.to_string(),
            data,
        };
        self.events
            .put(wtxn, &key, &envelope)
            .map_err(|e| PersonalizationError::Storage(e.to_string()))
    }

    pub fn create(
        &self,
        tenant_id: &str,
        actor_id: &str,
        idempotency_key: Option<&str>,
        req: CreateSessionProfileRequest,
    ) -> Result<(SessionProfile, bool), PersonalizationError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(actor_id, "actor_id")?;
        validate_non_empty(&req.session_alias, "session_alias")?;
        validate_ttl(req.ttl_seconds)?;
        validate_half_life(req.decay_half_life_secs)?;
        validate_priors(&req.category_priors)?;
        validate_vector(&req.intent_vector, "intent_vector")?;

        let mut wtxn =
            self.env.write_txn().map_err(|e| PersonalizationError::Storage(e.to_string()))?;

        if let Some(idem) = idempotency_key.filter(|k| !k.trim().is_empty()) {
            let idem_key = scoped_key(tenant_id, idem);
            if let Some(existing_id) = self
                .idempotency
                .get(&wtxn, &idem_key)
                .map_err(|e| PersonalizationError::Storage(e.to_string()))?
            {
                let profile_key = scoped_key(tenant_id, existing_id);
                if let Some(existing) = self
                    .profiles
                    .get(&wtxn, &profile_key)
                    .map_err(|e| PersonalizationError::Storage(e.to_string()))?
                {
                    return Ok((existing, false));
                }
            }
        }

        let id = Uuid::new_v4().to_string();
        let key = scoped_key(tenant_id, &id);
        let ts = now_rfc3339();
        let pseudonym_sha256 = compute_pseudonym_sha256(tenant_id, &req.session_alias);

        let profile = SessionProfile {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            session_alias: req.session_alias,
            pseudonym_sha256,
            gdpr_consent: req.gdpr_consent,
            ttl_seconds: req.ttl_seconds,
            decay_half_life_secs: req.decay_half_life_secs,
            category_priors: req.category_priors,
            intent_vector: req.intent_vector,
            events_observed: 0,
            r38_intent_label: req.r38_intent_label,
            version: 1,
            created_at: ts.clone(),
            updated_at: ts,
            created_by: actor_id.to_string(),
        };

        self.profiles
            .put(&mut wtxn, &key, &profile)
            .map_err(|e| PersonalizationError::Storage(e.to_string()))?;

        if let Some(idem) = idempotency_key.filter(|k| !k.trim().is_empty()) {
            let idem_key = scoped_key(tenant_id, idem);
            self.idempotency
                .put(&mut wtxn, &idem_key, &id)
                .map_err(|e| PersonalizationError::Storage(e.to_string()))?;
        }

        self.append_event(
            &mut wtxn,
            tenant_id,
            actor_id,
            &id,
            serde_json::json!({
                "action": "profile.created",
                "pseudonym_sha256": profile.pseudonym_sha256,
                "gdpr_consent": profile.gdpr_consent,
                "version": profile.version,
            }),
        )?;

        wtxn.commit().map_err(|e| PersonalizationError::Storage(e.to_string()))?;
        Ok((profile, true))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<SessionProfile, PersonalizationError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(id, "id")?;
        let rtxn = self.env.read_txn().map_err(|e| PersonalizationError::Storage(e.to_string()))?;
        let key = scoped_key(tenant_id, id);
        self.profiles
            .get(&rtxn, &key)
            .map_err(|e| PersonalizationError::Storage(e.to_string()))?
            .ok_or_else(|| {
                PersonalizationError::NotFound(format!("session profile '{id}' not found"))
            })
    }

    pub fn list(&self, tenant_id: &str) -> Result<Vec<SessionProfile>, PersonalizationError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        let rtxn = self.env.read_txn().map_err(|e| PersonalizationError::Storage(e.to_string()))?;
        let prefix = tenant_prefix(tenant_id);
        let mut out = Vec::new();
        for item in self
            .profiles
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| PersonalizationError::Storage(e.to_string()))?
        {
            let (_, val) = item.map_err(|e| PersonalizationError::Storage(e.to_string()))?;
            out.push(val);
        }
        Ok(out)
    }

    pub fn update(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        req: UpdateSessionProfileRequest,
    ) -> Result<SessionProfile, PersonalizationError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(actor_id, "actor_id")?;
        validate_non_empty(id, "id")?;

        if let Some(ttl) = req.ttl_seconds {
            validate_ttl(ttl)?;
        }
        if let Some(hl) = req.decay_half_life_secs {
            validate_half_life(hl)?;
        }
        if let Some(ref priors) = req.category_priors {
            validate_priors(priors)?;
        }
        if let Some(ref vec) = req.intent_vector {
            validate_vector(vec, "intent_vector")?;
        }

        let mut wtxn =
            self.env.write_txn().map_err(|e| PersonalizationError::Storage(e.to_string()))?;
        let key = scoped_key(tenant_id, id);
        let mut profile = self
            .profiles
            .get(&wtxn, &key)
            .map_err(|e| PersonalizationError::Storage(e.to_string()))?
            .ok_or_else(|| {
                PersonalizationError::NotFound(format!("session profile '{id}' not found"))
            })?;

        if profile.version != req.expected_version {
            return Err(PersonalizationError::Conflict {
                expected: req.expected_version,
                actual: profile.version,
            });
        }

        if let Some(consent) = req.gdpr_consent {
            profile.gdpr_consent = consent;
        }
        if let Some(ttl) = req.ttl_seconds {
            profile.ttl_seconds = ttl;
        }
        if let Some(hl) = req.decay_half_life_secs {
            profile.decay_half_life_secs = hl;
        }
        if let Some(priors) = req.category_priors {
            profile.category_priors = priors;
        }
        if let Some(vec) = req.intent_vector {
            profile.intent_vector = vec;
        }
        if let Some(label) = req.r38_intent_label {
            profile.r38_intent_label = label;
        }

        profile.version += 1;
        profile.updated_at = now_rfc3339();

        self.profiles
            .put(&mut wtxn, &key, &profile)
            .map_err(|e| PersonalizationError::Storage(e.to_string()))?;

        self.append_event(
            &mut wtxn,
            tenant_id,
            actor_id,
            id,
            serde_json::json!({
                "action": "profile.updated",
                "gdpr_consent": profile.gdpr_consent,
                "version": profile.version,
            }),
        )?;

        wtxn.commit().map_err(|e| PersonalizationError::Storage(e.to_string()))?;
        Ok(profile)
    }

    /// GDPR erasure: removes the session profile and its idempotency bindings so it cannot
    /// be resurrected via replay, while keeping immutable CloudEvents in the audit ledger.
    pub fn delete(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
    ) -> Result<(), PersonalizationError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(actor_id, "actor_id")?;
        validate_non_empty(id, "id")?;

        let mut wtxn =
            self.env.write_txn().map_err(|e| PersonalizationError::Storage(e.to_string()))?;
        let key = scoped_key(tenant_id, id);
        if self
            .profiles
            .get(&wtxn, &key)
            .map_err(|e| PersonalizationError::Storage(e.to_string()))?
            .is_none()
        {
            return Err(PersonalizationError::NotFound(format!(
                "session profile '{id}' not found"
            )));
        }

        self.profiles
            .delete(&mut wtxn, &key)
            .map_err(|e| PersonalizationError::Storage(e.to_string()))?;

        let prefix = tenant_prefix(tenant_id);
        let mut idem_to_delete = Vec::new();
        for item in self
            .idempotency
            .prefix_iter(&wtxn, &prefix)
            .map_err(|e| PersonalizationError::Storage(e.to_string()))?
        {
            let (k, v) = item.map_err(|e| PersonalizationError::Storage(e.to_string()))?;
            if v == id {
                idem_to_delete.push(k.to_string());
            }
        }
        for k in idem_to_delete {
            self.idempotency
                .delete(&mut wtxn, &k)
                .map_err(|e| PersonalizationError::Storage(e.to_string()))?;
        }

        self.append_event(
            &mut wtxn,
            tenant_id,
            actor_id,
            id,
            serde_json::json!({ "action": "profile.deleted", "gdpr_erased": true }),
        )?;

        wtxn.commit().map_err(|e| PersonalizationError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn set_degraded_mode(
        &self,
        tenant_id: &str,
        actor_id: &str,
        degraded: bool,
        reason: Option<String>,
    ) -> Result<DegradedModeState, PersonalizationError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(actor_id, "actor_id")?;

        let mut wtxn =
            self.env.write_txn().map_err(|e| PersonalizationError::Storage(e.to_string()))?;
        let state = DegradedModeState {
            tenant_id: tenant_id.to_string(),
            degraded,
            reason,
            updated_at: now_rfc3339(),
        };
        self.degraded
            .put(&mut wtxn, tenant_id, &state)
            .map_err(|e| PersonalizationError::Storage(e.to_string()))?;

        self.append_event(
            &mut wtxn,
            tenant_id,
            actor_id,
            tenant_id,
            serde_json::json!({
                "action": "degraded_mode.updated",
                "degraded": degraded,
            }),
        )?;

        wtxn.commit().map_err(|e| PersonalizationError::Storage(e.to_string()))?;
        Ok(state)
    }

    pub fn is_degraded(&self, tenant_id: &str) -> Result<bool, PersonalizationError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        let rtxn = self.env.read_txn().map_err(|e| PersonalizationError::Storage(e.to_string()))?;
        Ok(self
            .degraded
            .get(&rtxn, tenant_id)
            .map_err(|e| PersonalizationError::Storage(e.to_string()))?
            .map(|s| s.degraded)
            .unwrap_or(false))
    }

    pub fn list_events(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<CloudEventEnvelope>, PersonalizationError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        let rtxn = self.env.read_txn().map_err(|e| PersonalizationError::Storage(e.to_string()))?;
        let prefix = tenant_prefix(tenant_id);
        let mut out = Vec::new();
        for item in self
            .events
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| PersonalizationError::Storage(e.to_string()))?
        {
            let (_, val) = item.map_err(|e| PersonalizationError::Storage(e.to_string()))?;
            out.push(val);
        }
        Ok(out)
    }

    /// Reranks candidates using exponential time-decay behavioral scoring or cold-start
    /// category priors when `intent_vector` is empty or the tenant is in degraded mode.
    pub fn rerank(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        req: RerankRequest,
    ) -> Result<RerankResult, PersonalizationError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(actor_id, "actor_id")?;
        validate_non_empty(id, "id")?;
        if !req.elapsed_secs.is_finite() {
            return Err(PersonalizationError::Validation(
                "elapsed_secs must be a finite number".to_string(),
            ));
        }

        let mut wtxn =
            self.env.write_txn().map_err(|e| PersonalizationError::Storage(e.to_string()))?;
        let key = scoped_key(tenant_id, id);
        let mut profile = self
            .profiles
            .get(&wtxn, &key)
            .map_err(|e| PersonalizationError::Storage(e.to_string()))?
            .ok_or_else(|| {
                PersonalizationError::NotFound(format!("session profile '{id}' not found"))
            })?;

        if !profile.gdpr_consent {
            return Err(PersonalizationError::Validation(
                "GDPR consent required for behavioral reranking".to_string(),
            ));
        }

        let degraded_mode = self
            .degraded
            .get(&wtxn, tenant_id)
            .map_err(|e| PersonalizationError::Storage(e.to_string()))?
            .map(|s| s.degraded)
            .unwrap_or(false);

        let decay_factor = 0.5_f64.powf(req.elapsed_secs.max(0.0) / profile.decay_half_life_secs);
        let cold_start = profile.intent_vector.is_empty() || degraded_mode;

        let prior_map: HashMap<&str, f64> =
            profile.category_priors.iter().map(|cw| (cw.category.as_str(), cw.weight)).collect();

        let mut items: Vec<RerankedItem> = req
            .candidates
            .into_iter()
            .map(|candidate| {
                let prior_boost =
                    prior_map.get(candidate.category.as_str()).copied().unwrap_or(0.0);
                let (boost_applied, used_cold_start_prior) = if cold_start {
                    (prior_boost, true)
                } else {
                    let decayed_sim =
                        cosine_similarity(&profile.intent_vector, &candidate.embedding)
                            * decay_factor;
                    (decayed_sim + prior_boost, false)
                };
                RerankedItem {
                    doc_id: candidate.doc_id,
                    final_score: candidate.base_score + boost_applied,
                    boost_applied,
                    used_cold_start_prior,
                }
            })
            .collect();

        items.sort_by(|a, b| {
            b.final_score.total_cmp(&a.final_score).then_with(|| a.doc_id.cmp(&b.doc_id))
        });

        profile.events_observed += 1;
        profile.updated_at = now_rfc3339();
        self.profiles
            .put(&mut wtxn, &key, &profile)
            .map_err(|e| PersonalizationError::Storage(e.to_string()))?;

        self.append_event(
            &mut wtxn,
            tenant_id,
            actor_id,
            id,
            serde_json::json!({
                "action": "profile.reranked",
                "candidates": items.len(),
                "decay_factor": decay_factor,
                "cold_start": cold_start,
                "degraded_mode": degraded_mode,
            }),
        )?;

        wtxn.commit().map_err(|e| PersonalizationError::Storage(e.to_string()))?;

        Ok(RerankResult { session_id: profile.id, decay_factor, cold_start, degraded_mode, items })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn sample_create_req(
        alias: &str,
        consent: bool,
        intent_vector: Vec<f32>,
    ) -> CreateSessionProfileRequest {
        CreateSessionProfileRequest {
            session_alias: alias.to_string(),
            gdpr_consent: consent,
            ttl_seconds: 3600,
            decay_half_life_secs: 60.0,
            category_priors: vec![
                CategoryWeight { category: "electronics".to_string(), weight: 0.4 },
                CategoryWeight { category: "books".to_string(), weight: 0.1 },
            ],
            intent_vector,
            r38_intent_label: "product_discovery".to_string(),
        }
    }

    #[test]
    fn crud_and_persistence_across_reopen() {
        let dir = tempdir().unwrap();
        let created_id;
        {
            let store = SessionPersonalizationStore::open(dir.path()).unwrap();
            assert_eq!(store.schema_version().unwrap(), SCHEMA_VERSION);
            let (profile, created) = store
                .create(
                    "tenant-a",
                    "actor-1",
                    None,
                    sample_create_req("sess-1", true, vec![1.0, 0.0]),
                )
                .unwrap();
            assert!(created);
            assert_eq!(profile.version, 1);
            assert_eq!(profile.events_observed, 0);
            created_id = profile.id;
        }

        let reopened = SessionPersonalizationStore::open(dir.path()).unwrap();
        let fetched = reopened.get("tenant-a", &created_id).unwrap();
        assert_eq!(fetched.session_alias, "sess-1");
        assert_eq!(reopened.list("tenant-a").unwrap().len(), 1);
        assert_eq!(reopened.list("tenant-b").unwrap().len(), 0);
    }

    #[test]
    fn idempotency_returns_same_profile_without_duplicate() {
        let dir = tempdir().unwrap();
        let store = SessionPersonalizationStore::open(dir.path()).unwrap();
        let (p1, c1) = store
            .create(
                "tenant-a",
                "actor-1",
                Some("idem-key-1"),
                sample_create_req("sess-idem", true, vec![0.5, 0.5]),
            )
            .unwrap();
        let (p2, c2) = store
            .create(
                "tenant-a",
                "actor-1",
                Some("idem-key-1"),
                sample_create_req("sess-idem", true, vec![0.5, 0.5]),
            )
            .unwrap();
        assert!(c1);
        assert!(!c2);
        assert_eq!(p1.id, p2.id);
        assert_eq!(store.list("tenant-a").unwrap().len(), 1);
    }

    #[test]
    fn cross_tenant_isolation_returns_not_found() {
        let dir = tempdir().unwrap();
        let store = SessionPersonalizationStore::open(dir.path()).unwrap();
        let (p, _) = store
            .create(
                "tenant-a",
                "actor-1",
                None,
                sample_create_req("sess-iso", true, vec![1.0, 0.0]),
            )
            .unwrap();

        assert!(matches!(store.get("tenant-b", &p.id), Err(PersonalizationError::NotFound(_))));
        assert!(matches!(
            store.delete("tenant-b", "actor-2", &p.id),
            Err(PersonalizationError::NotFound(_))
        ));
    }

    #[test]
    fn optimistic_lock_conflict_on_stale_version() {
        let dir = tempdir().unwrap();
        let store = SessionPersonalizationStore::open(dir.path()).unwrap();
        let (p, _) = store
            .create(
                "tenant-a",
                "actor-1",
                None,
                sample_create_req("sess-opt", true, vec![1.0, 0.0]),
            )
            .unwrap();

        let updated = store
            .update(
                "tenant-a",
                "actor-1",
                &p.id,
                UpdateSessionProfileRequest {
                    expected_version: 1,
                    r38_intent_label: Some("purchase_intent".to_string()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(updated.version, 2);
        assert_eq!(updated.r38_intent_label, "purchase_intent");

        let err = store
            .update(
                "tenant-a",
                "actor-1",
                &p.id,
                UpdateSessionProfileRequest {
                    expected_version: 1,
                    gdpr_consent: Some(false),
                    ..Default::default()
                },
            )
            .unwrap_err();
        assert_eq!(err, PersonalizationError::Conflict { expected: 1, actual: 2 });
    }

    #[test]
    fn gdpr_consent_required_for_reranking() {
        let dir = tempdir().unwrap();
        let store = SessionPersonalizationStore::open(dir.path()).unwrap();
        let (p, _) = store
            .create(
                "tenant-a",
                "actor-1",
                None,
                sample_create_req("sess-no-consent", false, vec![1.0, 0.0]),
            )
            .unwrap();

        let err = store
            .rerank(
                "tenant-a",
                "actor-1",
                &p.id,
                RerankRequest {
                    elapsed_secs: 0.0,
                    candidates: vec![RerankCandidate {
                        doc_id: "d1".to_string(),
                        base_score: 1.0,
                        category: "electronics".to_string(),
                        embedding: vec![1.0, 0.0],
                    }],
                },
            )
            .unwrap_err();
        assert_eq!(
            err,
            PersonalizationError::Validation(
                "GDPR consent required for behavioral reranking".to_string()
            )
        );
    }

    #[test]
    fn validation_enforces_ttl_and_half_life_bounds() {
        let dir = tempdir().unwrap();
        let store = SessionPersonalizationStore::open(dir.path()).unwrap();

        let mut bad_ttl_low = sample_create_req("s1", true, vec![]);
        bad_ttl_low.ttl_seconds = 59;
        assert!(matches!(
            store.create("tenant-a", "actor-1", None, bad_ttl_low),
            Err(PersonalizationError::Validation(_))
        ));

        let mut bad_ttl_high = sample_create_req("s2", true, vec![]);
        bad_ttl_high.ttl_seconds = 86_401;
        assert!(matches!(
            store.create("tenant-a", "actor-1", None, bad_ttl_high),
            Err(PersonalizationError::Validation(_))
        ));

        let mut bad_hl = sample_create_req("s3", true, vec![]);
        bad_hl.decay_half_life_secs = 0.0;
        assert!(matches!(
            store.create("tenant-a", "actor-1", None, bad_hl),
            Err(PersonalizationError::Validation(_))
        ));
    }

    #[test]
    fn exponential_decay_reranking_reduces_boost_over_time() {
        let dir = tempdir().unwrap();
        let store = SessionPersonalizationStore::open(dir.path()).unwrap();
        let (p, _) = store
            .create(
                "tenant-a",
                "actor-1",
                None,
                sample_create_req("sess-decay", true, vec![1.0, 0.0]),
            )
            .unwrap();

        let r0 = store
            .rerank(
                "tenant-a",
                "actor-1",
                &p.id,
                RerankRequest {
                    elapsed_secs: 0.0,
                    candidates: vec![
                        RerankCandidate {
                            doc_id: "doc-aligned".to_string(),
                            base_score: 1.0,
                            category: "other".to_string(),
                            embedding: vec![1.0, 0.0],
                        },
                        RerankCandidate {
                            doc_id: "doc-ortho".to_string(),
                            base_score: 1.0,
                            category: "other".to_string(),
                            embedding: vec![0.0, 1.0],
                        },
                    ],
                },
            )
            .unwrap();
        assert!(!r0.cold_start);
        assert!(!r0.degraded_mode);
        assert!((r0.decay_factor - 1.0).abs() < 1e-9);
        assert_eq!(r0.items[0].doc_id, "doc-aligned");
        assert!((r0.items[0].boost_applied - 1.0).abs() < 1e-6);

        let r_half = store
            .rerank(
                "tenant-a",
                "actor-1",
                &p.id,
                RerankRequest {
                    elapsed_secs: 60.0,
                    candidates: vec![RerankCandidate {
                        doc_id: "doc-aligned".to_string(),
                        base_score: 1.0,
                        category: "other".to_string(),
                        embedding: vec![1.0, 0.0],
                    }],
                },
            )
            .unwrap();
        assert!((r_half.decay_factor - 0.5).abs() < 1e-9);
        assert!((r_half.items[0].boost_applied - 0.5).abs() < 1e-6);
        assert_eq!(store.get("tenant-a", &p.id).unwrap().events_observed, 2);
    }

    #[test]
    fn cold_start_prior_fallback_when_intent_vector_empty() {
        let dir = tempdir().unwrap();
        let store = SessionPersonalizationStore::open(dir.path()).unwrap();
        let (p, _) = store
            .create("tenant-a", "actor-1", None, sample_create_req("sess-cold", true, vec![]))
            .unwrap();

        let res = store
            .rerank(
                "tenant-a",
                "actor-1",
                &p.id,
                RerankRequest {
                    elapsed_secs: 10.0,
                    candidates: vec![
                        RerankCandidate {
                            doc_id: "doc-books".to_string(),
                            base_score: 1.0,
                            category: "books".to_string(),
                            embedding: vec![1.0, 0.0],
                        },
                        RerankCandidate {
                            doc_id: "doc-elec".to_string(),
                            base_score: 1.0,
                            category: "electronics".to_string(),
                            embedding: vec![0.0, 1.0],
                        },
                    ],
                },
            )
            .unwrap();

        assert!(res.cold_start);
        assert!(!res.degraded_mode);
        assert_eq!(res.items[0].doc_id, "doc-elec");
        assert!(res.items[0].used_cold_start_prior);
        assert!((res.items[0].boost_applied - 0.4).abs() < 1e-9);
    }

    #[test]
    fn degraded_mode_forces_cold_start_fallback() {
        let dir = tempdir().unwrap();
        let store = SessionPersonalizationStore::open(dir.path()).unwrap();
        let (p, _) = store
            .create(
                "tenant-a",
                "actor-1",
                None,
                sample_create_req("sess-deg", true, vec![1.0, 0.0]),
            )
            .unwrap();

        assert!(!store.is_degraded("tenant-a").unwrap());
        store
            .set_degraded_mode("tenant-a", "ops", true, Some("vector-cache-down".to_string()))
            .unwrap();
        assert!(store.is_degraded("tenant-a").unwrap());
        assert!(!store.is_degraded("tenant-b").unwrap());

        let res = store
            .rerank(
                "tenant-a",
                "actor-1",
                &p.id,
                RerankRequest {
                    elapsed_secs: 0.0,
                    candidates: vec![
                        RerankCandidate {
                            doc_id: "doc-vec".to_string(),
                            base_score: 1.0,
                            category: "other".to_string(),
                            embedding: vec![1.0, 0.0],
                        },
                        RerankCandidate {
                            doc_id: "doc-prior".to_string(),
                            base_score: 1.0,
                            category: "electronics".to_string(),
                            embedding: vec![0.0, 1.0],
                        },
                    ],
                },
            )
            .unwrap();

        assert!(res.degraded_mode);
        assert!(res.cold_start);
        assert_eq!(res.items[0].doc_id, "doc-prior");
        assert!(res.items[0].used_cold_start_prior);
    }

    #[test]
    fn pseudonym_sha256_is_deterministic_and_tenant_scoped() {
        let h1 = compute_pseudonym_sha256("tenant-a", "session-xyz");
        let h2 = compute_pseudonym_sha256("tenant-a", "session-xyz");
        let h3 = compute_pseudonym_sha256("tenant-b", "session-xyz");
        assert_eq!(h1, h2);
        assert_ne!(h1, h3);
        assert_eq!(h1.len(), 64);
        assert!(h1.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn delete_prevents_resurrection_and_cloudevents_survive() {
        let dir = tempdir().unwrap();
        let store = SessionPersonalizationStore::open(dir.path()).unwrap();
        let (p, _) = store
            .create(
                "tenant-a",
                "actor-1",
                Some("idem-del"),
                sample_create_req("sess-del", true, vec![1.0, 0.0]),
            )
            .unwrap();

        store.delete("tenant-a", "actor-1", &p.id).unwrap();
        assert!(matches!(store.get("tenant-a", &p.id), Err(PersonalizationError::NotFound(_))));

        // Replaying with the same idempotency key creates a fresh record rather than resurrecting.
        let (p_new, created_new) = store
            .create(
                "tenant-a",
                "actor-1",
                Some("idem-del"),
                sample_create_req("sess-del", true, vec![1.0, 0.0]),
            )
            .unwrap();
        assert!(created_new);
        assert_ne!(p.id, p_new.id);

        let events = store.list_events("tenant-a").unwrap();
        assert_eq!(events.len(), 3);
        assert!(events.iter().all(|e| e.specversion == "1.0" && e.r#type == CLOUD_EVENT_TYPE));
        assert!(events.iter().any(|e| e.subject == p.id && e.data["action"] == "profile.deleted"));
    }

    #[test]
    fn rerank_tie_breaks_by_doc_id_ascending() {
        let dir = tempdir().unwrap();
        let store = SessionPersonalizationStore::open(dir.path()).unwrap();
        let (p, _) = store
            .create("tenant-a", "actor-1", None, sample_create_req("sess-tie", true, vec![]))
            .unwrap();

        let res = store
            .rerank(
                "tenant-a",
                "actor-1",
                &p.id,
                RerankRequest {
                    elapsed_secs: 0.0,
                    candidates: vec![
                        RerankCandidate {
                            doc_id: "doc-z".to_string(),
                            base_score: 1.0,
                            category: "other".to_string(),
                            embedding: vec![],
                        },
                        RerankCandidate {
                            doc_id: "doc-a".to_string(),
                            base_score: 1.0,
                            category: "other".to_string(),
                            embedding: vec![],
                        },
                    ],
                },
            )
            .unwrap();
        assert_eq!(res.items[0].doc_id, "doc-a");
        assert_eq!(res.items[1].doc_id, "doc-z");
    }
}
