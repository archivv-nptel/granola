//! R24-F70: Dynamic Time-Decay & Freshness Ranking Curves (Part of #7).
//!
//! ACID LMDB-backed store for tenant-scoped time-decay ranking profiles,
//! Gaussian/Exponential/Linear freshness scoring with evergreen exemptions,
//! optimistic locking, idempotency, per-tenant degraded-mode gating, and
//! immutable CloudEvents 1.0 audit logs.

use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use heed::{types::Str, CommitOrAbort, Database, Env, EnvOpenOptions, WithoutTls};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub const FEATURE_ID: &str = "R24-F70";
pub const EVENT_SOURCE: &str = "granola://time-decay/r24-f70";

const DB_PROFILES: &str = "granola_time_decay_f70_profiles";
const DB_IDEMP: &str = "granola_time_decay_f70_idemp";
const DB_EVENTS: &str = "granola_time_decay_f70_events";
const DB_DEGRADED: &str = "granola_time_decay_f70_degraded";

const DEFAULT_OFFSET_SECONDS: f64 = 0.0;
const DEFAULT_DECAY_AT_SCALE: f64 = 0.5;

#[derive(Debug, Error)]
pub enum TimeDecayError {
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("version conflict: expected {expected}, actual {actual}")]
    VersionConflict { expected: u64, actual: u64 },
    #[error("degraded: {0}")]
    Degraded(String),
    #[error("storage error: {0}")]
    Storage(String),
}

impl From<heed::Error> for TimeDecayError {
    fn from(err: heed::Error) -> Self {
        Self::Storage(err.to_string())
    }
}

impl From<serde_json::Error> for TimeDecayError {
    fn from(err: serde_json::Error) -> Self {
        Self::Storage(format!("serialization error: {err}"))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimeDecayProfile {
    pub id: String,
    pub tenant_id: String,
    pub name: String,
    pub curve: String,
    pub scale_seconds: f64,
    pub offset_seconds: f64,
    pub decay_at_scale: f64,
    pub exempt_doc_types: Vec<String>,
    pub pinned_doc_ids: Vec<String>,
    pub active: bool,
    pub version: u64,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateTimeDecayProfileRequest {
    pub name: String,
    pub curve: String,
    pub scale_seconds: f64,
    pub offset_seconds: Option<f64>,
    pub decay_at_scale: Option<f64>,
    pub exempt_doc_types: Option<Vec<String>>,
    pub pinned_doc_ids: Option<Vec<String>>,
    pub active: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateTimeDecayProfileRequest {
    pub expected_version: u64,
    pub name: Option<String>,
    pub curve: Option<String>,
    pub scale_seconds: Option<f64>,
    pub offset_seconds: Option<f64>,
    pub decay_at_scale: Option<f64>,
    pub exempt_doc_types: Option<Vec<String>>,
    pub pinned_doc_ids: Option<Vec<String>>,
    pub active: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecayCandidateDoc {
    pub doc_id: String,
    pub base_score: f64,
    pub published_at_sec: i64,
    pub doc_type: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScoreDecayRequest {
    pub origin_sec: i64,
    pub candidates: Vec<DecayCandidateDoc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScoredDecayDoc {
    pub doc_id: String,
    pub base_score: f64,
    pub decay_factor: f64,
    pub final_score: f64,
    pub decay_exempt: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScoreDecayResponse {
    pub profile_id: String,
    pub curve: String,
    pub results: Vec<ScoredDecayDoc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimeDecayCloudEvent {
    pub specversion: String,
    pub id: String,
    pub source: String,
    pub event_type: String,
    pub tenant_id: String,
    pub subject: String,
    pub time_ms: i64,
    pub data: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimeDecayDegradedState {
    pub tenant_id: String,
    pub degraded: bool,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct IdempotencyRecord {
    profile_id: String,
    request_hash: String,
}

pub struct TimeDecayStore {
    env: Env<WithoutTls>,
    profiles: Database<'static, Str, Str>,
    idemp: Database<'static, Str, Str>,
    events: Database<'static, Str, Str>,
    degraded: Database<'static, Str, Str>,
}

impl TimeDecayStore {
    pub fn open<P: AsRef<Path>>(dir: P) -> Result<Self, TimeDecayError> {
        let path = dir.as_ref();
        fs::create_dir_all(path).map_err(|e| TimeDecayError::Storage(e.to_string()))?;

        let env = unsafe {
            EnvOpenOptions::new()
                .read_txn_without_tls()
                .map_size(64 * 1024 * 1024)
                .max_dbs(8)
                .open(path)?
        };

        let wtxn = env.write_txn()?;
        let CommitOrAbort::Commit((profiles, idemp, events, degraded)) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, heed::Error> {
                let profiles = dbo.create_database::<Str, Str>(wtxn, Some(DB_PROFILES))?;
                let idemp = dbo.create_database::<Str, Str>(wtxn, Some(DB_IDEMP))?;
                let events = dbo.create_database::<Str, Str>(wtxn, Some(DB_EVENTS))?;
                let degraded = dbo.create_database::<Str, Str>(wtxn, Some(DB_DEGRADED))?;
                Ok(CommitOrAbort::<_, ()>::Commit((profiles, idemp, events, degraded)))
            })
            .map_err(|e| TimeDecayError::Storage(format!("lmdb init failed: {e:?}")))?
        else {
            return Err(TimeDecayError::Storage("aborted db init".to_string()));
        };

        Ok(Self { env, profiles, idemp, events, degraded })
    }

    pub fn list_profiles(&self, tenant_id: &str) -> Result<Vec<TimeDecayProfile>, TimeDecayError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        let rtxn = self.env.read_txn()?;
        let prefix = tenant_prefix(tenant_id);
        let mut out = Vec::new();
        for item in self.profiles.prefix_iter(&rtxn, &prefix)? {
            let (_key, val) = item?;
            let profile: TimeDecayProfile = serde_json::from_str(val)?;
            out.push(profile);
        }
        out.sort_by(|a, b| a.created_at_ms.cmp(&b.created_at_ms).then_with(|| a.id.cmp(&b.id)));
        Ok(out)
    }

    pub fn get_profile(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<TimeDecayProfile, TimeDecayError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(id, "id")?;
        let rtxn = self.env.read_txn()?;
        let key = tenant_key(tenant_id, id);
        let raw = self
            .profiles
            .get(&rtxn, &key)?
            .ok_or_else(|| TimeDecayError::NotFound(format!("time-decay profile {id}")))?;
        Ok(serde_json::from_str(raw)?)
    }

    pub fn create_profile(
        &self,
        tenant_id: &str,
        actor: &str,
        idempotency_key: Option<&str>,
        req: CreateTimeDecayProfileRequest,
    ) -> Result<TimeDecayProfile, TimeDecayError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(actor, "actor")?;

        let name = req.name.trim().to_string();
        validate_non_empty(&name, "name")?;

        let curve = validate_curve(&req.curve)?;
        validate_scale(req.scale_seconds)?;

        let offset_seconds = req.offset_seconds.unwrap_or(DEFAULT_OFFSET_SECONDS);
        validate_offset(offset_seconds)?;

        let decay_at_scale = req.decay_at_scale.unwrap_or(DEFAULT_DECAY_AT_SCALE);
        validate_decay_at_scale(decay_at_scale)?;

        let exempt_doc_types = normalize_string_list(req.exempt_doc_types.unwrap_or_default());
        let pinned_doc_ids = normalize_string_list(req.pinned_doc_ids.unwrap_or_default());
        let active = req.active.unwrap_or(true);

        let clean_idemp = idempotency_key.map(str::trim).filter(|s| !s.is_empty());
        let request_hash = compute_sha256_hex(&serde_json::json!({
            "name": name,
            "curve": curve,
            "scale_seconds": scale_seconds_bits(req.scale_seconds),
            "offset_seconds": scale_seconds_bits(offset_seconds),
            "decay_at_scale": scale_seconds_bits(decay_at_scale),
            "exempt_doc_types": exempt_doc_types,
            "pinned_doc_ids": pinned_doc_ids,
            "active": active,
        }))?;

        let mut wtxn = self.env.write_txn()?;

        if let Some(idem_key) = clean_idemp {
            let db_key = tenant_key(tenant_id, idem_key);
            if let Some(existing_raw) = self.idemp.get(&wtxn, &db_key)? {
                let record: IdempotencyRecord = serde_json::from_str(existing_raw)?;
                if record.request_hash != request_hash {
                    return Err(TimeDecayError::InvalidInput(
                        "idempotency key reused with a different request payload".to_string(),
                    ));
                }
                let profile_key = tenant_key(tenant_id, &record.profile_id);
                if let Some(profile_raw) = self.profiles.get(&wtxn, &profile_key)? {
                    return Ok(serde_json::from_str(profile_raw)?);
                }
                return Err(TimeDecayError::NotFound(format!(
                    "idempotent time-decay profile {}",
                    record.profile_id
                )));
            }
        }

        let now = now_ms();
        let id = format!("tdp_{}", Uuid::new_v4().simple());
        let profile = TimeDecayProfile {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            name,
            curve,
            scale_seconds: req.scale_seconds,
            offset_seconds,
            decay_at_scale,
            exempt_doc_types,
            pinned_doc_ids,
            active,
            version: 1,
            created_at_ms: now,
            updated_at_ms: now,
        };

        let profile_key = tenant_key(tenant_id, &id);
        let profile_json = serde_json::to_string(&profile)?;
        self.profiles.put(&mut wtxn, &profile_key, &profile_json)?;

        if let Some(idem_key) = clean_idemp {
            let db_key = tenant_key(tenant_id, idem_key);
            let record = IdempotencyRecord { profile_id: id.clone(), request_hash };
            let record_json = serde_json::to_string(&record)?;
            self.idemp.put(&mut wtxn, &db_key, &record_json)?;
        }

        self.append_event(
            &mut wtxn,
            tenant_id,
            "time_decay.profile.created",
            &id,
            serde_json::json!({
                "actor": actor,
                "profile_id": id,
                "curve": profile.curve,
                "scale_seconds": profile.scale_seconds,
                "offset_seconds": profile.offset_seconds,
                "decay_at_scale": profile.decay_at_scale,
                "version": profile.version,
            }),
        )?;

        wtxn.commit()?;
        Ok(profile)
    }

    pub fn update_profile(
        &self,
        tenant_id: &str,
        actor: &str,
        id: &str,
        req: UpdateTimeDecayProfileRequest,
    ) -> Result<TimeDecayProfile, TimeDecayError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(actor, "actor")?;
        validate_non_empty(id, "id")?;

        let mut wtxn = self.env.write_txn()?;
        let key = tenant_key(tenant_id, id);
        let raw = self
            .profiles
            .get(&wtxn, &key)?
            .ok_or_else(|| TimeDecayError::NotFound(format!("time-decay profile {id}")))?;
        let mut profile: TimeDecayProfile = serde_json::from_str(raw)?;

        if profile.version != req.expected_version {
            return Err(TimeDecayError::VersionConflict {
                expected: req.expected_version,
                actual: profile.version,
            });
        }

        if let Some(name) = req.name {
            let trimmed = name.trim().to_string();
            validate_non_empty(&trimmed, "name")?;
            profile.name = trimmed;
        }
        if let Some(curve) = req.curve {
            profile.curve = validate_curve(&curve)?;
        }
        if let Some(scale_seconds) = req.scale_seconds {
            validate_scale(scale_seconds)?;
            profile.scale_seconds = scale_seconds;
        }
        if let Some(offset_seconds) = req.offset_seconds {
            validate_offset(offset_seconds)?;
            profile.offset_seconds = offset_seconds;
        }
        if let Some(decay_at_scale) = req.decay_at_scale {
            validate_decay_at_scale(decay_at_scale)?;
            profile.decay_at_scale = decay_at_scale;
        }
        if let Some(exempt_doc_types) = req.exempt_doc_types {
            profile.exempt_doc_types = normalize_string_list(exempt_doc_types);
        }
        if let Some(pinned_doc_ids) = req.pinned_doc_ids {
            profile.pinned_doc_ids = normalize_string_list(pinned_doc_ids);
        }
        if let Some(active) = req.active {
            profile.active = active;
        }

        profile.version += 1;
        profile.updated_at_ms = now_ms();

        let profile_json = serde_json::to_string(&profile)?;
        self.profiles.put(&mut wtxn, &key, &profile_json)?;

        self.append_event(
            &mut wtxn,
            tenant_id,
            "time_decay.profile.updated",
            id,
            serde_json::json!({
                "actor": actor,
                "profile_id": id,
                "curve": profile.curve,
                "scale_seconds": profile.scale_seconds,
                "offset_seconds": profile.offset_seconds,
                "decay_at_scale": profile.decay_at_scale,
                "version": profile.version,
                "active": profile.active,
            }),
        )?;

        wtxn.commit()?;
        Ok(profile)
    }

    pub fn delete_profile(
        &self,
        tenant_id: &str,
        actor: &str,
        id: &str,
    ) -> Result<(), TimeDecayError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(actor, "actor")?;
        validate_non_empty(id, "id")?;

        let mut wtxn = self.env.write_txn()?;
        let key = tenant_key(tenant_id, id);
        let existed = self.profiles.delete(&mut wtxn, &key)?;
        if !existed {
            return Err(TimeDecayError::NotFound(format!("time-decay profile {id}")));
        }

        // Cascade delete any idempotency records pointing to this profile in the same tenant.
        let prefix = tenant_prefix(tenant_id);
        let mut stale_idemp_keys = Vec::new();
        for item in self.idemp.prefix_iter(&wtxn, &prefix)? {
            let (k, v) = item?;
            let record: IdempotencyRecord = serde_json::from_str(v)?;
            if record.profile_id == id {
                stale_idemp_keys.push(k.to_string());
            }
        }
        for stale_key in &stale_idemp_keys {
            self.idemp.delete(&mut wtxn, stale_key)?;
        }

        self.append_event(
            &mut wtxn,
            tenant_id,
            "time_decay.profile.deleted",
            id,
            serde_json::json!({
                "actor": actor,
                "profile_id": id,
                "cascaded_idempotency_keys": stale_idemp_keys.len(),
            }),
        )?;

        wtxn.commit()?;
        Ok(())
    }

    pub fn score_candidates(
        &self,
        tenant_id: &str,
        actor: &str,
        id: &str,
        req: ScoreDecayRequest,
    ) -> Result<ScoreDecayResponse, TimeDecayError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(actor, "actor")?;
        validate_non_empty(id, "id")?;

        let mut wtxn = self.env.write_txn()?;
        if self.is_degraded_in_txn(&wtxn, tenant_id)? {
            return Err(TimeDecayError::Degraded(format!(
                "time-decay scoring is degraded for tenant {tenant_id}"
            )));
        }

        let key = tenant_key(tenant_id, id);
        let raw = self
            .profiles
            .get(&wtxn, &key)?
            .ok_or_else(|| TimeDecayError::NotFound(format!("time-decay profile {id}")))?;
        let profile: TimeDecayProfile = serde_json::from_str(raw)?;

        let pinned: HashSet<&str> = profile.pinned_doc_ids.iter().map(String::as_str).collect();
        let exempt_types: HashSet<&str> =
            profile.exempt_doc_types.iter().map(String::as_str).collect();

        let mut results = Vec::with_capacity(req.candidates.len());
        let mut exempt_count = 0usize;

        for cand in req.candidates {
            if !cand.base_score.is_finite() {
                return Err(TimeDecayError::InvalidInput(format!(
                    "base_score for doc '{}' must be finite",
                    cand.doc_id
                )));
            }

            let is_pinned = pinned.contains(cand.doc_id.as_str());
            let is_exempt_type =
                cand.doc_type.as_deref().map(|dt| exempt_types.contains(dt)).unwrap_or(false);
            let decay_exempt = is_pinned || is_exempt_type;

            let decay_factor = if decay_exempt || !profile.active {
                if decay_exempt {
                    exempt_count += 1;
                }
                1.0
            } else {
                let raw_dist = req.origin_sec.abs_diff(cand.published_at_sec) as f64;
                let distance = (raw_dist - profile.offset_seconds).max(0.0);
                compute_decay_factor(
                    &profile.curve,
                    distance,
                    profile.scale_seconds,
                    profile.decay_at_scale,
                )?
            };

            let final_score = cand.base_score * decay_factor;
            results.push(ScoredDecayDoc {
                doc_id: cand.doc_id,
                base_score: cand.base_score,
                decay_factor,
                final_score,
                decay_exempt,
            });
        }

        results.sort_by(|a, b| {
            b.final_score.total_cmp(&a.final_score).then_with(|| a.doc_id.cmp(&b.doc_id))
        });

        self.append_event(
            &mut wtxn,
            tenant_id,
            "time_decay.candidates.scored",
            id,
            serde_json::json!({
                "actor": actor,
                "profile_id": id,
                "curve": profile.curve,
                "origin_sec": req.origin_sec,
                "candidate_count": results.len(),
                "exempt_count": exempt_count,
                "active": profile.active,
            }),
        )?;

        wtxn.commit()?;
        Ok(ScoreDecayResponse { profile_id: profile.id, curve: profile.curve, results })
    }

    pub fn list_events(&self, tenant_id: &str) -> Result<Vec<TimeDecayCloudEvent>, TimeDecayError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        let rtxn = self.env.read_txn()?;
        let prefix = tenant_prefix(tenant_id);
        let mut out = Vec::new();
        for item in self.events.prefix_iter(&rtxn, &prefix)? {
            let (_key, val) = item?;
            let event: TimeDecayCloudEvent = serde_json::from_str(val)?;
            out.push(event);
        }
        out.sort_by(|a, b| a.time_ms.cmp(&b.time_ms).then_with(|| a.id.cmp(&b.id)));
        Ok(out)
    }

    pub fn set_degraded(
        &self,
        tenant_id: &str,
        actor: &str,
        degraded: bool,
    ) -> Result<TimeDecayDegradedState, TimeDecayError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(actor, "actor")?;

        let mut wtxn = self.env.write_txn()?;
        let state = TimeDecayDegradedState {
            tenant_id: tenant_id.to_string(),
            degraded,
            updated_at_ms: now_ms(),
        };
        let key = tenant_key(tenant_id, "state");
        let val = serde_json::to_string(&state)?;
        self.degraded.put(&mut wtxn, &key, &val)?;

        self.append_event(
            &mut wtxn,
            tenant_id,
            "time_decay.degraded.updated",
            tenant_id,
            serde_json::json!({
                "actor": actor,
                "degraded": degraded,
            }),
        )?;

        wtxn.commit()?;
        Ok(state)
    }

    pub fn is_degraded(&self, tenant_id: &str) -> Result<bool, TimeDecayError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        let rtxn = self.env.read_txn()?;
        self.is_degraded_in_txn(&rtxn, tenant_id)
    }

    fn is_degraded_in_txn(
        &self,
        txn: &heed::RoTxn<'_>,
        tenant_id: &str,
    ) -> Result<bool, TimeDecayError> {
        let key = tenant_key(tenant_id, "state");
        match self.degraded.get(txn, &key)? {
            Some(raw) => {
                let state: TimeDecayDegradedState = serde_json::from_str(raw)?;
                Ok(state.degraded)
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
        data: serde_json::Value,
    ) -> Result<(), TimeDecayError> {
        let time_ms = now_ms();
        let event_id = format!("evt_{}", Uuid::new_v4().simple());
        let event = TimeDecayCloudEvent {
            specversion: "1.0".to_string(),
            id: event_id.clone(),
            source: EVENT_SOURCE.to_string(),
            event_type: event_type.to_string(),
            tenant_id: tenant_id.to_string(),
            subject: subject.to_string(),
            time_ms,
            data,
        };
        let key = tenant_key(tenant_id, &format!("{time_ms:020}_{event_id}"));
        let val = serde_json::to_string(&event)?;
        self.events.put(wtxn, &key, &val)?;
        Ok(())
    }
}

fn compute_decay_factor(
    curve: &str,
    distance: f64,
    scale_seconds: f64,
    decay_at_scale: f64,
) -> Result<f64, TimeDecayError> {
    if distance == 0.0 {
        return Ok(1.0);
    }
    let factor = match curve {
        "gaussian" => {
            let sigma = scale_seconds / (-2.0 * decay_at_scale.ln()).sqrt();
            (-0.5 * (distance / sigma).powi(2)).exp()
        }
        "exponential" => ((decay_at_scale.ln() * distance) / scale_seconds).exp(),
        "linear" => (1.0 - (1.0 - decay_at_scale) * distance / scale_seconds).max(0.0),
        other => {
            return Err(TimeDecayError::InvalidInput(format!("unsupported decay curve: {other}")));
        }
    };
    Ok(factor.clamp(0.0, 1.0))
}

fn tenant_prefix(tenant_id: &str) -> String {
    format!("{tenant_id}::")
}

fn tenant_key(tenant_id: &str, id: &str) -> String {
    format!("{tenant_id}::{id}")
}

fn validate_non_empty(value: &str, field: &str) -> Result<(), TimeDecayError> {
    if value.trim().is_empty() {
        return Err(TimeDecayError::InvalidInput(format!("{field} must not be empty")));
    }
    Ok(())
}

fn validate_curve(curve: &str) -> Result<String, TimeDecayError> {
    let normalized = curve.trim().to_ascii_lowercase();
    match normalized.as_str() {
        "gaussian" | "exponential" | "linear" => Ok(normalized),
        _ => Err(TimeDecayError::InvalidInput(format!(
            "curve must be one of 'gaussian', 'exponential', or 'linear', got '{curve}'"
        ))),
    }
}

fn validate_scale(scale_seconds: f64) -> Result<(), TimeDecayError> {
    if !scale_seconds.is_finite() || scale_seconds <= 0.0 {
        return Err(TimeDecayError::InvalidInput(
            "scale_seconds must be a finite number > 0.0".to_string(),
        ));
    }
    Ok(())
}

fn validate_offset(offset_seconds: f64) -> Result<(), TimeDecayError> {
    if !offset_seconds.is_finite() || offset_seconds < 0.0 {
        return Err(TimeDecayError::InvalidInput(
            "offset_seconds must be a finite number >= 0.0".to_string(),
        ));
    }
    Ok(())
}

fn validate_decay_at_scale(decay_at_scale: f64) -> Result<(), TimeDecayError> {
    if !decay_at_scale.is_finite() || decay_at_scale <= 0.0 || decay_at_scale >= 1.0 {
        return Err(TimeDecayError::InvalidInput(
            "decay_at_scale must be a finite number strictly between 0.0 and 1.0".to_string(),
        ));
    }
    Ok(())
}

fn normalize_string_list(items: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for item in items {
        let trimmed = item.trim().to_string();
        if !trimmed.is_empty() && seen.insert(trimmed.clone()) {
            out.push(trimmed);
        }
    }
    out
}

fn scale_seconds_bits(val: f64) -> u64 {
    let normalized = if val == 0.0 { 0.0 } else { val };
    normalized.to_bits()
}

fn compute_sha256_hex(value: &serde_json::Value) -> Result<String, TimeDecayError> {
    let bytes = serde_json::to_vec(value)?;
    let digest = Sha256::digest(&bytes);
    Ok(hex::encode(digest))
}

fn now_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn open_temp_store() -> (TempDir, TimeDecayStore) {
        let dir = TempDir::new().expect("tempdir");
        let store = TimeDecayStore::open(dir.path()).expect("open store");
        (dir, store)
    }

    fn base_create_req(curve: &str) -> CreateTimeDecayProfileRequest {
        CreateTimeDecayProfileRequest {
            name: "News Freshness".to_string(),
            curve: curve.to_string(),
            scale_seconds: 86_400.0,
            offset_seconds: Some(0.0),
            decay_at_scale: Some(0.5),
            exempt_doc_types: None,
            pinned_doc_ids: None,
            active: Some(true),
        }
    }

    fn assert_close(actual: f64, expected: f64, tol: f64) {
        assert!(
            (actual - expected).abs() <= tol,
            "expected {expected}, got {actual} (diff {})",
            (actual - expected).abs()
        );
    }

    #[test]
    fn crud_lifecycle_and_events() {
        let (_dir, store) = open_temp_store();
        let created = store
            .create_profile("tenant_a", "alice", None, base_create_req("gaussian"))
            .expect("create");
        assert_eq!(created.version, 1);
        assert_eq!(created.curve, "gaussian");

        let listed = store.list_profiles("tenant_a").expect("list");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, created.id);

        let fetched = store.get_profile("tenant_a", &created.id).expect("get");
        assert_eq!(fetched.name, "News Freshness");

        let updated = store
            .update_profile(
                "tenant_a",
                "alice",
                &created.id,
                UpdateTimeDecayProfileRequest {
                    expected_version: 1,
                    name: Some("Breaking News".to_string()),
                    curve: Some("exponential".to_string()),
                    scale_seconds: Some(3600.0),
                    offset_seconds: Some(60.0),
                    decay_at_scale: Some(0.25),
                    exempt_doc_types: Some(vec!["evergreen".to_string()]),
                    pinned_doc_ids: Some(vec!["doc-pin".to_string()]),
                    active: Some(true),
                },
            )
            .expect("update");
        assert_eq!(updated.version, 2);
        assert_eq!(updated.curve, "exponential");
        assert_eq!(updated.name, "Breaking News");

        let events = store.list_events("tenant_a").expect("events");
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].event_type, "time_decay.profile.created");
        assert_eq!(events[1].event_type, "time_decay.profile.updated");
    }

    #[test]
    fn idempotency_replay_and_mismatch_conflict() {
        let (_dir, store) = open_temp_store();
        let first = store
            .create_profile("tenant_a", "alice", Some("idem-1"), base_create_req("gaussian"))
            .expect("first create");
        let replay = store
            .create_profile("tenant_a", "alice", Some("idem-1"), base_create_req("gaussian"))
            .expect("replay create");
        assert_eq!(first.id, replay.id);

        let mut different = base_create_req("linear");
        different.name = "Different".to_string();
        let err = store
            .create_profile("tenant_a", "alice", Some("idem-1"), different)
            .expect_err("mismatch should fail");
        assert!(matches!(err, TimeDecayError::InvalidInput(_)));
    }

    #[test]
    fn optimistic_locking_version_conflict() {
        let (_dir, store) = open_temp_store();
        let created = store
            .create_profile("tenant_a", "alice", None, base_create_req("linear"))
            .expect("create");

        let err = store
            .update_profile(
                "tenant_a",
                "bob",
                &created.id,
                UpdateTimeDecayProfileRequest {
                    expected_version: 99,
                    name: Some("Stale".to_string()),
                    curve: None,
                    scale_seconds: None,
                    offset_seconds: None,
                    decay_at_scale: None,
                    exempt_doc_types: None,
                    pinned_doc_ids: None,
                    active: None,
                },
            )
            .expect_err("conflict");
        assert!(matches!(err, TimeDecayError::VersionConflict { expected: 99, actual: 1 }));
    }

    #[test]
    fn gaussian_exponential_linear_exact_at_scale() {
        let (_dir, store) = open_temp_store();
        let origin = 1_700_000_000i64;
        let scale = 10_000.0;
        let decay = 0.35;

        for curve in ["gaussian", "exponential", "linear"] {
            let profile = store
                .create_profile(
                    "tenant_a",
                    "alice",
                    None,
                    CreateTimeDecayProfileRequest {
                        name: format!("curve-{curve}"),
                        curve: curve.to_string(),
                        scale_seconds: scale,
                        offset_seconds: Some(1_000.0),
                        decay_at_scale: Some(decay),
                        exempt_doc_types: None,
                        pinned_doc_ids: None,
                        active: Some(true),
                    },
                )
                .expect("create profile");

            let resp = store
                .score_candidates(
                    "tenant_a",
                    "alice",
                    &profile.id,
                    ScoreDecayRequest {
                        origin_sec: origin,
                        candidates: vec![
                            DecayCandidateDoc {
                                doc_id: "at_offset".to_string(),
                                base_score: 2.0,
                                published_at_sec: origin - 1_000,
                                doc_type: None,
                            },
                            DecayCandidateDoc {
                                doc_id: "at_scale".to_string(),
                                base_score: 2.0,
                                published_at_sec: origin - 11_000,
                                doc_type: None,
                            },
                        ],
                    },
                )
                .expect("score");

            assert_eq!(resp.curve, curve);
            assert_eq!(resp.results[0].doc_id, "at_offset");
            assert_close(resp.results[0].decay_factor, 1.0, 1e-12);
            assert_close(resp.results[0].final_score, 2.0, 1e-12);

            assert_eq!(resp.results[1].doc_id, "at_scale");
            assert_close(resp.results[1].decay_factor, decay, 1e-12);
            assert_close(resp.results[1].final_score, 2.0 * decay, 1e-12);
        }
    }

    #[test]
    fn linear_clamps_to_zero_beyond_cutoff() {
        let (_dir, store) = open_temp_store();
        let origin = 1_700_000_000i64;
        let profile = store
            .create_profile(
                "tenant_a",
                "alice",
                None,
                CreateTimeDecayProfileRequest {
                    name: "Linear Clamp".to_string(),
                    curve: "linear".to_string(),
                    scale_seconds: 100.0,
                    offset_seconds: Some(0.0),
                    decay_at_scale: Some(0.5),
                    exempt_doc_types: None,
                    pinned_doc_ids: None,
                    active: Some(true),
                },
            )
            .expect("create");

        let resp = store
            .score_candidates(
                "tenant_a",
                "alice",
                &profile.id,
                ScoreDecayRequest {
                    origin_sec: origin,
                    candidates: vec![DecayCandidateDoc {
                        doc_id: "ancient".to_string(),
                        base_score: 10.0,
                        published_at_sec: origin - 500,
                        doc_type: None,
                    }],
                },
            )
            .expect("score");

        assert_close(resp.results[0].decay_factor, 0.0, 1e-12);
        assert_close(resp.results[0].final_score, 0.0, 1e-12);
        assert!(!resp.results[0].decay_exempt);
    }

    #[test]
    fn evergreen_exemption_for_pinned_and_doc_types() {
        let (_dir, store) = open_temp_store();
        let origin = 1_700_000_000i64;
        let profile = store
            .create_profile(
                "tenant_a",
                "alice",
                None,
                CreateTimeDecayProfileRequest {
                    name: "Evergreen".to_string(),
                    curve: "exponential".to_string(),
                    scale_seconds: 100.0,
                    offset_seconds: Some(0.0),
                    decay_at_scale: Some(0.1),
                    exempt_doc_types: Some(vec!["policy".to_string()]),
                    pinned_doc_ids: Some(vec!["hero".to_string()]),
                    active: Some(true),
                },
            )
            .expect("create");

        let resp = store
            .score_candidates(
                "tenant_a",
                "alice",
                &profile.id,
                ScoreDecayRequest {
                    origin_sec: origin,
                    candidates: vec![
                        DecayCandidateDoc {
                            doc_id: "old_news".to_string(),
                            base_score: 1.0,
                            published_at_sec: origin - 1_000,
                            doc_type: Some("article".to_string()),
                        },
                        DecayCandidateDoc {
                            doc_id: "hero".to_string(),
                            base_score: 1.0,
                            published_at_sec: origin - 10_000,
                            doc_type: Some("article".to_string()),
                        },
                        DecayCandidateDoc {
                            doc_id: "handbook".to_string(),
                            base_score: 1.0,
                            published_at_sec: origin - 10_000,
                            doc_type: Some("policy".to_string()),
                        },
                    ],
                },
            )
            .expect("score");

        assert_eq!(resp.results[0].doc_id, "handbook");
        assert!(resp.results[0].decay_exempt);
        assert_close(resp.results[0].decay_factor, 1.0, 1e-12);

        assert_eq!(resp.results[1].doc_id, "hero");
        assert!(resp.results[1].decay_exempt);
        assert_close(resp.results[1].decay_factor, 1.0, 1e-12);

        assert_eq!(resp.results[2].doc_id, "old_news");
        assert!(!resp.results[2].decay_exempt);
        assert!(resp.results[2].decay_factor < 1e-6);
    }

    #[test]
    fn degraded_mode_blocks_scoring_until_cleared() {
        let (_dir, store) = open_temp_store();
        let profile = store
            .create_profile("tenant_a", "alice", None, base_create_req("gaussian"))
            .expect("create");

        assert!(!store.is_degraded("tenant_a").expect("not degraded initially"));
        let state = store.set_degraded("tenant_a", "ops", true).expect("set degraded");
        assert!(state.degraded);
        assert!(store.is_degraded("tenant_a").expect("is degraded"));

        let err = store
            .score_candidates(
                "tenant_a",
                "alice",
                &profile.id,
                ScoreDecayRequest { origin_sec: 1_000, candidates: vec![] },
            )
            .expect_err("should fail while degraded");
        assert!(matches!(err, TimeDecayError::Degraded(_)));

        store.set_degraded("tenant_a", "ops", false).expect("clear degraded");
        let resp = store
            .score_candidates(
                "tenant_a",
                "alice",
                &profile.id,
                ScoreDecayRequest { origin_sec: 1_000, candidates: vec![] },
            )
            .expect("scoring works again");
        assert_eq!(resp.results.len(), 0);
    }

    #[test]
    fn cascading_delete_removes_profile_and_idempotency_key() {
        let (_dir, store) = open_temp_store();
        let created = store
            .create_profile("tenant_a", "alice", Some("idem-del"), base_create_req("gaussian"))
            .expect("create");

        store.delete_profile("tenant_a", "alice", &created.id).expect("delete");

        let err = store.get_profile("tenant_a", &created.id).expect_err("gone");
        assert!(matches!(err, TimeDecayError::NotFound(_)));

        // Re-creating with the same idempotency key succeeds because the old mapping cascaded.
        let recreated = store
            .create_profile("tenant_a", "alice", Some("idem-del"), base_create_req("linear"))
            .expect("recreate");
        assert_ne!(recreated.id, created.id);
        assert_eq!(recreated.curve, "linear");
    }

    #[test]
    fn tenant_isolation_enforced() {
        let (_dir, store) = open_temp_store();
        let a_profile = store
            .create_profile("tenant_a", "alice", Some("shared-key"), base_create_req("gaussian"))
            .expect("create a");
        let b_profile = store
            .create_profile("tenant_b", "bob", Some("shared-key"), base_create_req("linear"))
            .expect("create b");

        assert_ne!(a_profile.id, b_profile.id);
        assert_eq!(store.list_profiles("tenant_a").expect("list a").len(), 1);
        assert_eq!(store.list_profiles("tenant_b").expect("list b").len(), 1);

        let err = store.get_profile("tenant_a", &b_profile.id).expect_err("cross-tenant get");
        assert!(matches!(err, TimeDecayError::NotFound(_)));

        store.set_degraded("tenant_a", "ops", true).expect("degrade a");
        assert!(store.is_degraded("tenant_a").expect("a degraded"));
        assert!(!store.is_degraded("tenant_b").expect("b unaffected"));
    }

    #[test]
    fn validation_rejects_invalid_inputs() {
        let (_dir, store) = open_temp_store();

        let err = store
            .create_profile("tenant_a", "alice", None, base_create_req("hyperbolic"))
            .expect_err("invalid curve");
        assert!(matches!(err, TimeDecayError::InvalidInput(_)));

        let mut bad_scale = base_create_req("gaussian");
        bad_scale.scale_seconds = 0.0;
        assert!(matches!(
            store.create_profile("tenant_a", "alice", None, bad_scale),
            Err(TimeDecayError::InvalidInput(_))
        ));

        let mut bad_decay = base_create_req("gaussian");
        bad_decay.decay_at_scale = Some(1.0);
        assert!(matches!(
            store.create_profile("tenant_a", "alice", None, bad_decay),
            Err(TimeDecayError::InvalidInput(_))
        ));

        let mut bad_decay_low = base_create_req("gaussian");
        bad_decay_low.decay_at_scale = Some(0.0);
        assert!(matches!(
            store.create_profile("tenant_a", "alice", None, bad_decay_low),
            Err(TimeDecayError::InvalidInput(_))
        ));
    }
}
