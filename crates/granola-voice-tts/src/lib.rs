//! Granola `R24-F29` — R02 Multilingual TTS & R10 Voice Command Mode (`contracts.audio.tts.http.v1`).
//!
//! Provides ACID LMDB (`heed`) persistence for voice TTS sessions
//! (`granola_audio_media_sessions_f29`), deterministic streaming chunk planning,
//! Silero-style VAD endpointing, `<220ms` TTFA SLA tracking, manifest SHA-256 digests,
//! optimistic locking, `Idempotency-Key` deduplication, per-tenant `[SES-2]` degraded-mode flags,
//! cascading deletes without resurrection, strict tenant isolation, and an immutable CloudEvents 1.0
//! audit ledger.

use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use heed::types::{SerdeJson, Str};
use heed::{Database, Env, EnvOpenOptions, WithoutTls};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub const FEATURE_ID: &str = "R24-F29";
pub const CONTRACT_ID: &str = "contracts.audio.tts.http.v1";
pub const CLOUDEVENT_TYPE: &str = "com.strataiq.r24.r02_multilingual_tts_r10_voice_command_mode.v1";
pub const TABLE_NAME: &str = "granola_audio_media_sessions_f29";
pub const TTFA_SLA_MS: u64 = 220;

const MAX_LMDB_DBS: u32 = 8;
const LMDB_MAP_SIZE: usize = 64 * 1024 * 1024;
const VALID_CODECS: &[&str] = &["opus", "pcm16"];
const VALID_STATUSES: &[&str] = &["active", "synthesizing", "completed", "paused", "cancelled"];
const MIN_VAD_THRESHOLD: f32 = 0.05;
const MAX_VAD_THRESHOLD: f32 = 0.95;

#[derive(Debug, Error)]
pub enum VoiceTtsError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("voice session not found: {0}")]
    NotFound(String),
    #[error("version conflict: expected {expected}, actual {actual}")]
    VersionConflict { expected: u64, actual: u64 },
    #[error("storage error: {0}")]
    Storage(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateVoiceSessionInput {
    pub locale: String,
    pub codec: String,
    pub sample_rate_hz: u32,
    pub vad_threshold: f32,
    pub text_prompt: String,
    pub ttfa_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateVoiceSessionInput {
    pub expected_version: u64,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub vad_threshold: Option<f32>,
    #[serde(default)]
    pub ttfa_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VadEndpointInput {
    pub frame_energies: Vec<f32>,
    pub silence_frames_required: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VadEndpointResult {
    pub speech_detected: bool,
    pub endpoint_frame_index: Option<usize>,
    pub active_speech_frames: usize,
    pub total_frames: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct VoiceSessionRecord {
    pub id: String,
    pub tenant_id: String,
    pub locale: String,
    pub codec: String,
    pub sample_rate_hz: u32,
    pub vad_threshold: f32,
    pub text_prompt: String,
    pub chunk_count: usize,
    pub ttfa_ms: u64,
    pub sla_met: bool,
    pub manifest_sha256: String,
    pub status: String,
    pub version: u64,
    pub created_by: String,
    pub updated_by: String,
    pub created_at: u64,
    pub updated_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CloudEventEnvelope {
    pub specversion: String,
    pub id: String,
    #[serde(rename = "type")]
    pub event_type: String,
    pub source: String,
    pub subject: String,
    pub time: u64,
    pub datacontenttype: String,
    pub tenant_id: String,
    pub data: serde_json::Value,
}

/// Computes a deterministic streaming chunk plan count for a TTS session.
pub fn compute_chunk_count(text_prompt: &str, codec: &str, sample_rate_hz: u32) -> usize {
    let words = text_prompt.split_whitespace().count().max(1);
    let rate_factor = match sample_rate_hz {
        16_000 => 1,
        24_000 => 2,
        48_000 => 3,
        _ => 1,
    };
    let codec_divisor = if codec == "opus" { 6 } else { 4 };
    (words * rate_factor).div_ceil(codec_divisor).max(1)
}

/// Computes a deterministic SHA-256 hex digest over the voice session synthesis manifest.
pub fn compute_manifest_sha256(
    locale: &str,
    codec: &str,
    sample_rate_hz: u32,
    vad_threshold: f32,
    text_prompt: &str,
    chunk_count: usize,
) -> String {
    let mut hasher = Sha256::new();
    for field in [locale, codec, text_prompt] {
        hasher.update((field.len() as u64).to_be_bytes());
        hasher.update(field.as_bytes());
    }
    hasher.update(sample_rate_hz.to_be_bytes());
    hasher.update(vad_threshold.to_bits().to_be_bytes());
    hasher.update((chunk_count as u64).to_be_bytes());
    hex::encode(hasher.finalize())
}

/// Deterministic Silero-style VAD endpointing over per-frame energy scores.
pub fn evaluate_vad(
    threshold: f32,
    frame_energies: &[f32],
    silence_frames_required: usize,
) -> VadEndpointResult {
    let mut speech_detected = false;
    let mut active_speech_frames = 0usize;
    let mut consecutive_silence = 0usize;
    let mut endpoint_frame_index = None;

    for (idx, &energy) in frame_energies.iter().enumerate() {
        if energy >= threshold {
            speech_detected = true;
            active_speech_frames += 1;
            consecutive_silence = 0;
        } else if speech_detected && endpoint_frame_index.is_none() {
            consecutive_silence += 1;
            if consecutive_silence >= silence_frames_required {
                endpoint_frame_index = Some(idx);
            }
        }
    }

    VadEndpointResult {
        speech_detected,
        endpoint_frame_index,
        active_speech_frames,
        total_frames: frame_energies.len(),
    }
}

pub struct VoiceTtsStore {
    env: Env<WithoutTls>,
    sessions: Database<'static, Str, SerdeJson<VoiceSessionRecord>>,
    idempotency: Database<'static, Str, SerdeJson<String>>,
    events: Database<'static, Str, SerdeJson<CloudEventEnvelope>>,
    degraded: Database<'static, Str, SerdeJson<bool>>,
}

impl VoiceTtsStore {
    pub fn open(path: &Path) -> Result<Self, VoiceTtsError> {
        fs::create_dir_all(path).map_err(|e| VoiceTtsError::Storage(e.to_string()))?;
        let mut options = EnvOpenOptions::new().read_txn_without_tls();
        options.map_size(LMDB_MAP_SIZE).max_dbs(MAX_LMDB_DBS);
        // SAFETY: Environment is owned exclusively by this store instance with WithoutTls enabled.
        let env =
            unsafe { options.open(path) }.map_err(|e| VoiceTtsError::Storage(e.to_string()))?;
        let wtxn = env.write_txn().map_err(|e| VoiceTtsError::Storage(e.to_string()))?;
        let heed::CommitOrAbort::Commit((sessions, idempotency, events, degraded)) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, heed::Error> {
                let sessions = dbo.create_database(wtxn, Some("granola_f29_sessions"))?;
                let idempotency = dbo.create_database(wtxn, Some("granola_f29_idempotency"))?;
                let events = dbo.create_database(wtxn, Some("granola_f29_events"))?;
                let degraded = dbo.create_database(wtxn, Some("granola_f29_degraded"))?;
                Ok(heed::CommitOrAbort::<_, ()>::Commit((sessions, idempotency, events, degraded)))
            })
            .map_err(|e| VoiceTtsError::Storage(format!("lmdb init failed: {e:?}")))?
        else {
            return Err(VoiceTtsError::Storage("lmdb init aborted".to_string()));
        };
        Ok(Self { env, sessions, idempotency, events, degraded })
    }

    fn now_secs() -> u64 {
        SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
    }

    fn tenant_key(tenant_id: &str, id: &str) -> String {
        format!("{tenant_id}\0{id}")
    }

    fn tenant_prefix(tenant_id: &str) -> String {
        format!("{tenant_id}\0")
    }

    fn validate_non_empty(field: &str, value: &str) -> Result<(), VoiceTtsError> {
        if value.trim().is_empty() {
            return Err(VoiceTtsError::Validation(format!("{field} must not be empty")));
        }
        Ok(())
    }

    fn validate_codec(codec: &str) -> Result<(), VoiceTtsError> {
        if !VALID_CODECS.contains(&codec) {
            return Err(VoiceTtsError::Validation(format!(
                "unsupported codec '{codec}'; expected one of: {}",
                VALID_CODECS.join(", ")
            )));
        }
        Ok(())
    }

    fn validate_sample_rate(sample_rate_hz: u32) -> Result<(), VoiceTtsError> {
        match sample_rate_hz {
            16_000 | 24_000 | 48_000 => Ok(()),
            _ => Err(VoiceTtsError::Validation(format!(
                "unsupported sample_rate_hz {sample_rate_hz}; expected 16000, 24000, or 48000"
            ))),
        }
    }

    fn validate_vad_threshold(vad_threshold: f32) -> Result<(), VoiceTtsError> {
        if !vad_threshold.is_finite()
            || !(MIN_VAD_THRESHOLD..=MAX_VAD_THRESHOLD).contains(&vad_threshold)
        {
            return Err(VoiceTtsError::Validation(format!(
                "vad_threshold {vad_threshold} must be within {MIN_VAD_THRESHOLD}..={MAX_VAD_THRESHOLD}"
            )));
        }
        Ok(())
    }

    fn validate_status(status: &str) -> Result<(), VoiceTtsError> {
        if !VALID_STATUSES.contains(&status) {
            return Err(VoiceTtsError::Validation(format!(
                "unsupported status '{status}'; expected one of: {}",
                VALID_STATUSES.join(", ")
            )));
        }
        Ok(())
    }

    fn make_event(
        tenant_id: &str,
        subject_id: &str,
        action: &str,
        actor_id: &str,
        mut data: serde_json::Value,
    ) -> CloudEventEnvelope {
        if let Some(obj) = data.as_object_mut() {
            obj.insert("action".to_string(), serde_json::Value::String(action.to_string()));
            obj.insert("actor_id".to_string(), serde_json::Value::String(actor_id.to_string()));
            obj.insert("feature_id".to_string(), serde_json::Value::String(FEATURE_ID.to_string()));
            obj.insert("contract".to_string(), serde_json::Value::String(CONTRACT_ID.to_string()));
            obj.insert("table".to_string(), serde_json::Value::String(TABLE_NAME.to_string()));
        }
        CloudEventEnvelope {
            specversion: "1.0".to_string(),
            id: Uuid::new_v4().to_string(),
            event_type: CLOUDEVENT_TYPE.to_string(),
            source: format!("urn:granola:{FEATURE_ID}:{CONTRACT_ID}"),
            subject: subject_id.to_string(),
            time: Self::now_secs(),
            datacontenttype: "application/json".to_string(),
            tenant_id: tenant_id.to_string(),
            data,
        }
    }

    pub fn create_session(
        &self,
        tenant_id: &str,
        actor_id: &str,
        input: CreateVoiceSessionInput,
        idempotency_key: Option<&str>,
    ) -> Result<VoiceSessionRecord, VoiceTtsError> {
        Self::validate_non_empty("tenant_id", tenant_id)?;
        Self::validate_non_empty("actor_id", actor_id)?;
        Self::validate_non_empty("locale", &input.locale)?;
        Self::validate_non_empty("text_prompt", &input.text_prompt)?;
        let codec = input.codec.trim().to_ascii_lowercase();
        Self::validate_codec(&codec)?;
        Self::validate_sample_rate(input.sample_rate_hz)?;
        Self::validate_vad_threshold(input.vad_threshold)?;

        let mut wtxn = self.env.write_txn().map_err(|e| VoiceTtsError::Storage(e.to_string()))?;

        if let Some(idem) = idempotency_key.filter(|k| !k.trim().is_empty()) {
            let idem_key = Self::tenant_key(tenant_id, idem);
            if let Some(existing_id) = self
                .idempotency
                .get(&wtxn, &idem_key)
                .map_err(|e| VoiceTtsError::Storage(e.to_string()))?
            {
                let skey = Self::tenant_key(tenant_id, &existing_id);
                if let Some(existing) = self
                    .sessions
                    .get(&wtxn, &skey)
                    .map_err(|e| VoiceTtsError::Storage(e.to_string()))?
                {
                    return Ok(existing);
                }
            }
        }

        let now = Self::now_secs();
        let id = Uuid::new_v4().to_string();
        let locale = input.locale.trim().to_string();
        let text_prompt = input.text_prompt.trim().to_string();
        let chunk_count = compute_chunk_count(&text_prompt, &codec, input.sample_rate_hz);
        let sla_met = input.ttfa_ms < TTFA_SLA_MS;
        let manifest_sha256 = compute_manifest_sha256(
            &locale,
            &codec,
            input.sample_rate_hz,
            input.vad_threshold,
            &text_prompt,
            chunk_count,
        );

        let record = VoiceSessionRecord {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            locale,
            codec,
            sample_rate_hz: input.sample_rate_hz,
            vad_threshold: input.vad_threshold,
            text_prompt,
            chunk_count,
            ttfa_ms: input.ttfa_ms,
            sla_met,
            manifest_sha256: manifest_sha256.clone(),
            status: "active".to_string(),
            version: 1,
            created_by: actor_id.to_string(),
            updated_by: actor_id.to_string(),
            created_at: now,
            updated_at: now,
        };

        let skey = Self::tenant_key(tenant_id, &id);
        self.sessions
            .put(&mut wtxn, &skey, &record)
            .map_err(|e| VoiceTtsError::Storage(e.to_string()))?;

        if let Some(idem) = idempotency_key.filter(|k| !k.trim().is_empty()) {
            let idem_key = Self::tenant_key(tenant_id, idem);
            self.idempotency
                .put(&mut wtxn, &idem_key, &id)
                .map_err(|e| VoiceTtsError::Storage(e.to_string()))?;
        }

        let event = Self::make_event(
            tenant_id,
            &id,
            "voice_session.created",
            actor_id,
            serde_json::json!({
                "locale": record.locale,
                "codec": record.codec,
                "sample_rate_hz": record.sample_rate_hz,
                "chunk_count": record.chunk_count,
                "ttfa_ms": record.ttfa_ms,
                "sla_met": record.sla_met,
                "manifest_sha256": manifest_sha256,
                "version": record.version
            }),
        );
        let ekey = Self::tenant_key(tenant_id, &event.id);
        self.events
            .put(&mut wtxn, &ekey, &event)
            .map_err(|e| VoiceTtsError::Storage(e.to_string()))?;

        wtxn.commit().map_err(|e| VoiceTtsError::Storage(e.to_string()))?;
        Ok(record)
    }

    pub fn get_session(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<VoiceSessionRecord, VoiceTtsError> {
        let rtxn = self.env.read_txn().map_err(|e| VoiceTtsError::Storage(e.to_string()))?;
        let key = Self::tenant_key(tenant_id, id);
        self.sessions
            .get(&rtxn, &key)
            .map_err(|e| VoiceTtsError::Storage(e.to_string()))?
            .ok_or_else(|| VoiceTtsError::NotFound(id.to_string()))
    }

    pub fn list_sessions(&self, tenant_id: &str) -> Result<Vec<VoiceSessionRecord>, VoiceTtsError> {
        let rtxn = self.env.read_txn().map_err(|e| VoiceTtsError::Storage(e.to_string()))?;
        let prefix = Self::tenant_prefix(tenant_id);
        let mut items = Vec::new();
        for entry in self
            .sessions
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| VoiceTtsError::Storage(e.to_string()))?
        {
            let (_, val) = entry.map_err(|e| VoiceTtsError::Storage(e.to_string()))?;
            items.push(val);
        }
        Ok(items)
    }

    pub fn update_session(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        input: UpdateVoiceSessionInput,
    ) -> Result<VoiceSessionRecord, VoiceTtsError> {
        Self::validate_non_empty("tenant_id", tenant_id)?;
        Self::validate_non_empty("actor_id", actor_id)?;
        if let Some(ref status) = input.status {
            Self::validate_status(status)?;
        }
        if let Some(vad_threshold) = input.vad_threshold {
            Self::validate_vad_threshold(vad_threshold)?;
        }

        let mut wtxn = self.env.write_txn().map_err(|e| VoiceTtsError::Storage(e.to_string()))?;
        let key = Self::tenant_key(tenant_id, id);
        let mut existing = self
            .sessions
            .get(&wtxn, &key)
            .map_err(|e| VoiceTtsError::Storage(e.to_string()))?
            .ok_or_else(|| VoiceTtsError::NotFound(id.to_string()))?;

        if existing.version != input.expected_version {
            return Err(VoiceTtsError::VersionConflict {
                expected: input.expected_version,
                actual: existing.version,
            });
        }

        if let Some(status) = input.status {
            existing.status = status;
        }
        if let Some(vad_threshold) = input.vad_threshold {
            existing.vad_threshold = vad_threshold;
        }
        if let Some(ttfa_ms) = input.ttfa_ms {
            existing.ttfa_ms = ttfa_ms;
            existing.sla_met = ttfa_ms < TTFA_SLA_MS;
        }

        existing.manifest_sha256 = compute_manifest_sha256(
            &existing.locale,
            &existing.codec,
            existing.sample_rate_hz,
            existing.vad_threshold,
            &existing.text_prompt,
            existing.chunk_count,
        );
        existing.version += 1;
        existing.updated_by = actor_id.to_string();
        existing.updated_at = Self::now_secs();

        self.sessions
            .put(&mut wtxn, &key, &existing)
            .map_err(|e| VoiceTtsError::Storage(e.to_string()))?;

        let event = Self::make_event(
            tenant_id,
            id,
            "voice_session.updated",
            actor_id,
            serde_json::json!({
                "status": existing.status,
                "vad_threshold": existing.vad_threshold,
                "ttfa_ms": existing.ttfa_ms,
                "sla_met": existing.sla_met,
                "manifest_sha256": existing.manifest_sha256,
                "version": existing.version
            }),
        );
        let ekey = Self::tenant_key(tenant_id, &event.id);
        self.events
            .put(&mut wtxn, &ekey, &event)
            .map_err(|e| VoiceTtsError::Storage(e.to_string()))?;

        wtxn.commit().map_err(|e| VoiceTtsError::Storage(e.to_string()))?;
        Ok(existing)
    }

    pub fn delete_session(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
    ) -> Result<(), VoiceTtsError> {
        Self::validate_non_empty("tenant_id", tenant_id)?;
        Self::validate_non_empty("actor_id", actor_id)?;

        let mut wtxn = self.env.write_txn().map_err(|e| VoiceTtsError::Storage(e.to_string()))?;
        let key = Self::tenant_key(tenant_id, id);
        let existed = self
            .sessions
            .delete(&mut wtxn, &key)
            .map_err(|e| VoiceTtsError::Storage(e.to_string()))?;
        if !existed {
            return Err(VoiceTtsError::NotFound(id.to_string()));
        }

        let prefix = Self::tenant_prefix(tenant_id);
        let mut idem_keys_to_delete = Vec::new();
        {
            for entry in self
                .idempotency
                .prefix_iter(&wtxn, &prefix)
                .map_err(|e| VoiceTtsError::Storage(e.to_string()))?
            {
                let (k, target_id) = entry.map_err(|e| VoiceTtsError::Storage(e.to_string()))?;
                if target_id == id {
                    idem_keys_to_delete.push(k.to_string());
                }
            }
        }
        for idem_key in idem_keys_to_delete {
            self.idempotency
                .delete(&mut wtxn, &idem_key)
                .map_err(|e| VoiceTtsError::Storage(e.to_string()))?;
        }

        let event = Self::make_event(
            tenant_id,
            id,
            "voice_session.deleted",
            actor_id,
            serde_json::json!({
                "deleted_id": id
            }),
        );
        let ekey = Self::tenant_key(tenant_id, &event.id);
        self.events
            .put(&mut wtxn, &ekey, &event)
            .map_err(|e| VoiceTtsError::Storage(e.to_string()))?;

        wtxn.commit().map_err(|e| VoiceTtsError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn evaluate_vad_endpoint(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        input: VadEndpointInput,
    ) -> Result<VadEndpointResult, VoiceTtsError> {
        Self::validate_non_empty("tenant_id", tenant_id)?;
        Self::validate_non_empty("actor_id", actor_id)?;
        if input.silence_frames_required == 0 {
            return Err(VoiceTtsError::Validation(
                "silence_frames_required must be at least 1".to_string(),
            ));
        }

        let mut wtxn = self.env.write_txn().map_err(|e| VoiceTtsError::Storage(e.to_string()))?;
        let key = Self::tenant_key(tenant_id, id);
        let session = self
            .sessions
            .get(&wtxn, &key)
            .map_err(|e| VoiceTtsError::Storage(e.to_string()))?
            .ok_or_else(|| VoiceTtsError::NotFound(id.to_string()))?;

        let result = evaluate_vad(
            session.vad_threshold,
            &input.frame_energies,
            input.silence_frames_required,
        );

        let event = Self::make_event(
            tenant_id,
            id,
            "voice_session.vad_evaluated",
            actor_id,
            serde_json::json!({
                "vad_threshold": session.vad_threshold,
                "speech_detected": result.speech_detected,
                "endpoint_frame_index": result.endpoint_frame_index,
                "active_speech_frames": result.active_speech_frames,
                "total_frames": result.total_frames
            }),
        );
        let ekey = Self::tenant_key(tenant_id, &event.id);
        self.events
            .put(&mut wtxn, &ekey, &event)
            .map_err(|e| VoiceTtsError::Storage(e.to_string()))?;

        wtxn.commit().map_err(|e| VoiceTtsError::Storage(e.to_string()))?;
        Ok(result)
    }

    pub fn set_degraded(
        &self,
        tenant_id: &str,
        actor_id: &str,
        degraded: bool,
    ) -> Result<bool, VoiceTtsError> {
        Self::validate_non_empty("tenant_id", tenant_id)?;
        Self::validate_non_empty("actor_id", actor_id)?;

        let mut wtxn = self.env.write_txn().map_err(|e| VoiceTtsError::Storage(e.to_string()))?;
        self.degraded
            .put(&mut wtxn, tenant_id, &degraded)
            .map_err(|e| VoiceTtsError::Storage(e.to_string()))?;

        let event = Self::make_event(
            tenant_id,
            tenant_id,
            "voice_session.degraded_mode_changed",
            actor_id,
            serde_json::json!({
                "degraded": degraded
            }),
        );
        let ekey = Self::tenant_key(tenant_id, &event.id);
        self.events
            .put(&mut wtxn, &ekey, &event)
            .map_err(|e| VoiceTtsError::Storage(e.to_string()))?;

        wtxn.commit().map_err(|e| VoiceTtsError::Storage(e.to_string()))?;
        Ok(degraded)
    }

    pub fn is_degraded(&self, tenant_id: &str) -> Result<bool, VoiceTtsError> {
        let rtxn = self.env.read_txn().map_err(|e| VoiceTtsError::Storage(e.to_string()))?;
        Ok(self
            .degraded
            .get(&rtxn, tenant_id)
            .map_err(|e| VoiceTtsError::Storage(e.to_string()))?
            .unwrap_or(false))
    }

    pub fn list_events(&self, tenant_id: &str) -> Result<Vec<CloudEventEnvelope>, VoiceTtsError> {
        let rtxn = self.env.read_txn().map_err(|e| VoiceTtsError::Storage(e.to_string()))?;
        let prefix = Self::tenant_prefix(tenant_id);
        let mut items = Vec::new();
        for entry in self
            .events
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| VoiceTtsError::Storage(e.to_string()))?
        {
            let (_, val) = entry.map_err(|e| VoiceTtsError::Storage(e.to_string()))?;
            items.push(val);
        }
        Ok(items)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn sample_input() -> CreateVoiceSessionInput {
        CreateVoiceSessionInput {
            locale: "en-US".to_string(),
            codec: "opus".to_string(),
            sample_rate_hz: 24_000,
            vad_threshold: 0.45,
            text_prompt: "Welcome to Granola multilingual voice command mode.".to_string(),
            ttfa_ms: 140,
        }
    }

    #[test]
    fn crud_lifecycle() {
        let dir = tempdir().unwrap();
        let store = VoiceTtsStore::open(dir.path()).unwrap();

        let created = store.create_session("tenant-a", "user-1", sample_input(), None).unwrap();
        assert_eq!(created.tenant_id, "tenant-a");
        assert_eq!(created.codec, "opus");
        assert_eq!(created.sample_rate_hz, 24_000);
        assert_eq!(created.status, "active");
        assert_eq!(created.version, 1);
        assert!(created.sla_met);
        assert!(created.chunk_count >= 1);
        assert_eq!(created.manifest_sha256.len(), 64);

        let fetched = store.get_session("tenant-a", &created.id).unwrap();
        assert_eq!(fetched, created);

        let listed = store.list_sessions("tenant-a").unwrap();
        assert_eq!(listed.len(), 1);

        let updated = store
            .update_session(
                "tenant-a",
                "user-2",
                &created.id,
                UpdateVoiceSessionInput {
                    expected_version: 1,
                    status: Some("synthesizing".to_string()),
                    vad_threshold: Some(0.6),
                    ttfa_ms: Some(180),
                },
            )
            .unwrap();
        assert_eq!(updated.version, 2);
        assert_eq!(updated.status, "synthesizing");
        assert!((updated.vad_threshold - 0.6).abs() < f32::EPSILON);
        assert_eq!(updated.ttfa_ms, 180);
        assert!(updated.sla_met);
        assert_ne!(updated.manifest_sha256, created.manifest_sha256);

        store.delete_session("tenant-a", "user-2", &created.id).unwrap();
        assert!(matches!(
            store.get_session("tenant-a", &created.id),
            Err(VoiceTtsError::NotFound(_))
        ));
    }

    #[test]
    fn restart_persistence() {
        let dir = tempdir().unwrap();
        let created_id;
        let expected_sha;
        {
            let store = VoiceTtsStore::open(dir.path()).unwrap();
            let rec = store.create_session("tenant-p", "actor-1", sample_input(), None).unwrap();
            created_id = rec.id;
            expected_sha = rec.manifest_sha256;
        }
        let reopened = VoiceTtsStore::open(dir.path()).unwrap();
        let loaded = reopened.get_session("tenant-p", &created_id).unwrap();
        assert_eq!(loaded.manifest_sha256, expected_sha);
        assert_eq!(reopened.list_events("tenant-p").unwrap().len(), 1);
    }

    #[test]
    fn vad_endpointing_detection() {
        let dir = tempdir().unwrap();
        let store = VoiceTtsStore::open(dir.path()).unwrap();
        let rec = store.create_session("tenant-v", "actor-1", sample_input(), None).unwrap();

        let res = store
            .evaluate_vad_endpoint(
                "tenant-v",
                "actor-1",
                &rec.id,
                VadEndpointInput {
                    frame_energies: vec![0.1, 0.2, 0.6, 0.8, 0.5, 0.2, 0.1, 0.05, 0.02],
                    silence_frames_required: 3,
                },
            )
            .unwrap();
        assert!(res.speech_detected);
        assert_eq!(res.active_speech_frames, 3);
        assert_eq!(res.endpoint_frame_index, Some(7));
        assert_eq!(res.total_frames, 9);

        let events = store.list_events("tenant-v").unwrap();
        assert!(events.iter().any(|e| e.data.get("action").and_then(|v| v.as_str())
            == Some("voice_session.vad_evaluated")));
    }

    #[test]
    fn vad_no_speech_detected() {
        let dir = tempdir().unwrap();
        let store = VoiceTtsStore::open(dir.path()).unwrap();
        let rec = store.create_session("tenant-v2", "actor-1", sample_input(), None).unwrap();

        let res = store
            .evaluate_vad_endpoint(
                "tenant-v2",
                "actor-1",
                &rec.id,
                VadEndpointInput {
                    frame_energies: vec![0.05, 0.1, 0.2, 0.3],
                    silence_frames_required: 2,
                },
            )
            .unwrap();
        assert!(!res.speech_detected);
        assert_eq!(res.active_speech_frames, 0);
        assert_eq!(res.endpoint_frame_index, None);
    }

    #[test]
    fn ttfa_sla_boundary() {
        let dir = tempdir().unwrap();
        let store = VoiceTtsStore::open(dir.path()).unwrap();

        let mut fast = sample_input();
        fast.ttfa_ms = 219;
        let fast_rec = store.create_session("tenant-s", "actor-1", fast, None).unwrap();
        assert!(fast_rec.sla_met);

        let mut boundary = sample_input();
        boundary.ttfa_ms = 220;
        let boundary_rec = store.create_session("tenant-s", "actor-1", boundary, None).unwrap();
        assert!(!boundary_rec.sla_met);

        let updated = store
            .update_session(
                "tenant-s",
                "actor-1",
                &boundary_rec.id,
                UpdateVoiceSessionInput {
                    expected_version: 1,
                    status: None,
                    vad_threshold: None,
                    ttfa_ms: Some(150),
                },
            )
            .unwrap();
        assert!(updated.sla_met);
    }

    #[test]
    fn codec_sample_rate_and_vad_validation() {
        let dir = tempdir().unwrap();
        let store = VoiceTtsStore::open(dir.path()).unwrap();

        let mut bad_codec = sample_input();
        bad_codec.codec = "mp3".to_string();
        assert!(matches!(
            store.create_session("tenant-val", "actor-1", bad_codec, None),
            Err(VoiceTtsError::Validation(_))
        ));

        let mut bad_rate = sample_input();
        bad_rate.sample_rate_hz = 44_100;
        assert!(matches!(
            store.create_session("tenant-val", "actor-1", bad_rate, None),
            Err(VoiceTtsError::Validation(_))
        ));

        let mut low_vad = sample_input();
        low_vad.vad_threshold = 0.01;
        assert!(matches!(
            store.create_session("tenant-val", "actor-1", low_vad, None),
            Err(VoiceTtsError::Validation(_))
        ));

        let mut high_vad = sample_input();
        high_vad.vad_threshold = 0.99;
        assert!(matches!(
            store.create_session("tenant-val", "actor-1", high_vad, None),
            Err(VoiceTtsError::Validation(_))
        ));

        let mut pcm16 = sample_input();
        pcm16.codec = "pcm16".to_string();
        pcm16.sample_rate_hz = 48_000;
        assert!(store.create_session("tenant-val", "actor-1", pcm16, None).is_ok());
    }

    #[test]
    fn idor_tenant_isolation() {
        let dir = tempdir().unwrap();
        let store = VoiceTtsStore::open(dir.path()).unwrap();
        let rec = store.create_session("tenant-alpha", "user-a", sample_input(), None).unwrap();

        assert!(matches!(
            store.get_session("tenant-beta", &rec.id),
            Err(VoiceTtsError::NotFound(_))
        ));
        assert!(store.list_sessions("tenant-beta").unwrap().is_empty());
        assert!(matches!(
            store.update_session(
                "tenant-beta",
                "user-b",
                &rec.id,
                UpdateVoiceSessionInput {
                    expected_version: 1,
                    status: Some("paused".to_string()),
                    vad_threshold: None,
                    ttfa_ms: None,
                },
            ),
            Err(VoiceTtsError::NotFound(_))
        ));
        assert!(matches!(
            store.delete_session("tenant-beta", "user-b", &rec.id),
            Err(VoiceTtsError::NotFound(_))
        ));
        assert!(store.list_events("tenant-beta").unwrap().is_empty());
    }

    #[test]
    fn optimistic_locking_version_conflict() {
        let dir = tempdir().unwrap();
        let store = VoiceTtsStore::open(dir.path()).unwrap();
        let rec = store.create_session("tenant-opt", "actor-1", sample_input(), None).unwrap();

        let _v2 = store
            .update_session(
                "tenant-opt",
                "actor-1",
                &rec.id,
                UpdateVoiceSessionInput {
                    expected_version: 1,
                    status: Some("paused".to_string()),
                    vad_threshold: None,
                    ttfa_ms: None,
                },
            )
            .unwrap();

        let conflict = store.update_session(
            "tenant-opt",
            "actor-2",
            &rec.id,
            UpdateVoiceSessionInput {
                expected_version: 1,
                status: Some("completed".to_string()),
                vad_threshold: None,
                ttfa_ms: None,
            },
        );
        assert!(matches!(conflict, Err(VoiceTtsError::VersionConflict { expected: 1, actual: 2 })));
    }

    #[test]
    fn idempotency_key_replay() {
        let dir = tempdir().unwrap();
        let store = VoiceTtsStore::open(dir.path()).unwrap();

        let first = store
            .create_session("tenant-idem", "actor-1", sample_input(), Some("req-abc-123"))
            .unwrap();
        let replay = store
            .create_session("tenant-idem", "actor-1", sample_input(), Some("req-abc-123"))
            .unwrap();

        assert_eq!(first.id, replay.id);
        assert_eq!(store.list_sessions("tenant-idem").unwrap().len(), 1);
        assert_eq!(store.list_events("tenant-idem").unwrap().len(), 1);
    }

    #[test]
    fn degraded_mode_toggle_per_tenant() {
        let dir = tempdir().unwrap();
        let store = VoiceTtsStore::open(dir.path()).unwrap();

        assert!(!store.is_degraded("tenant-d1").unwrap());
        assert!(!store.is_degraded("tenant-d2").unwrap());

        assert!(store.set_degraded("tenant-d1", "ops-1", true).unwrap());
        assert!(store.is_degraded("tenant-d1").unwrap());
        assert!(!store.is_degraded("tenant-d2").unwrap());

        assert!(!store.set_degraded("tenant-d1", "ops-1", false).unwrap());
        assert!(!store.is_degraded("tenant-d1").unwrap());
    }

    #[test]
    fn cascading_delete_no_resurrection_and_event_survival() {
        let dir = tempdir().unwrap();
        let store = VoiceTtsStore::open(dir.path()).unwrap();

        let first = store
            .create_session("tenant-del", "actor-1", sample_input(), Some("idem-del-1"))
            .unwrap();
        store.delete_session("tenant-del", "actor-1", &first.id).unwrap();

        assert!(matches!(
            store.get_session("tenant-del", &first.id),
            Err(VoiceTtsError::NotFound(_))
        ));

        let recreated = store
            .create_session("tenant-del", "actor-1", sample_input(), Some("idem-del-1"))
            .unwrap();
        assert_ne!(recreated.id, first.id);

        let events = store.list_events("tenant-del").unwrap();
        assert_eq!(events.len(), 3);
        assert!(events.iter().all(|e| e.specversion == "1.0" && e.event_type == CLOUDEVENT_TYPE));
        assert!(events.iter().any(|e| e.subject == first.id
            && e.data.get("action").and_then(|v| v.as_str()) == Some("voice_session.deleted")));
    }
}
