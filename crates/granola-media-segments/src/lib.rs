//! R24-F76: Multi-Vector Audio/Video Timestamp Segment Index
//!
//! ACID LMDB (`heed`) store for timestamped audio/video media assets and ASR transcript
//! segments (`start_ms`, `end_ms`) supporting exact-second jump search with R22 media ACL
//! filtering, fuzzy phonetic BM25-style boosting, idempotency, optimistic locking,
//! per-tenant degraded mode, cascading delete, and CloudEvents 1.0 audit envelopes.

use std::collections::HashSet;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use heed::{types::Str, CommitOrAbort, Database, Env, EnvOpenOptions, WithoutTls};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

const SCHEMA_VERSION_KEY: &str = "schema_version";
const SCHEMA_VERSION_VAL: &str = "v1";

#[derive(Debug, Error)]
pub enum MediaSegmentsError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("access forbidden: {0}")]
    Forbidden(String),
    #[error("media asset not found: {0}")]
    NotFound(String),
    #[error("optimistic lock conflict: expected version {expected}, actual {actual}")]
    VersionConflict { expected: u64, actual: u64 },
    #[error("tenant {0} is in degraded mode")]
    DegradedMode(String),
    #[error("storage error: {0}")]
    Storage(String),
    #[error("serialization error: {0}")]
    Serialization(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MediaSegment {
    pub segment_id: String,
    pub start_ms: u64,
    pub end_ms: u64,
    pub speaker: Option<String>,
    pub transcript: String,
    pub topic: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MediaAsset {
    pub id: String,
    pub tenant_id: String,
    pub title: String,
    pub media_type: String,
    pub duration_ms: u64,
    pub allowed_principals: Vec<String>,
    pub segments: Vec<MediaSegment>,
    pub manifest_sha256: String,
    pub version: u64,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateMediaAssetRequest {
    pub title: String,
    pub media_type: String,
    pub duration_ms: u64,
    #[serde(default)]
    pub allowed_principals: Vec<String>,
    pub segments: Vec<MediaSegment>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateMediaAssetRequest {
    pub expected_version: u64,
    pub title: Option<String>,
    pub allowed_principals: Option<Vec<String>>,
    pub segments: Option<Vec<MediaSegment>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JumpSearchRequest {
    pub query: String,
    #[serde(default = "default_limit")]
    pub limit: usize,
}

fn default_limit() -> usize {
    10
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SegmentMatch {
    pub asset_id: String,
    pub title: String,
    pub segment_id: String,
    pub start_ms: u64,
    pub end_ms: u64,
    pub jump_seconds: u64,
    pub speaker: Option<String>,
    pub transcript: String,
    pub score: f64,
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

pub struct MediaSegmentsStore {
    env: Env<WithoutTls>,
    assets: Database<'static, Str, Str>,
    idempotency: Database<'static, Str, Str>,
    degraded: Database<'static, Str, Str>,
    events: Database<'static, Str, Str>,
    meta: Database<'static, Str, Str>,
}

impl MediaSegmentsStore {
    pub fn open(path: &Path) -> Result<Self, MediaSegmentsError> {
        std::fs::create_dir_all(path).map_err(|e| MediaSegmentsError::Storage(e.to_string()))?;
        let env = unsafe {
            EnvOpenOptions::new()
                .read_txn_without_tls()
                .map_size(64 * 1024 * 1024)
                .max_dbs(16)
                .open(path)
                .map_err(|e| MediaSegmentsError::Storage(e.to_string()))?
        };
        let wtxn = env.write_txn().map_err(|e| MediaSegmentsError::Storage(e.to_string()))?;
        let CommitOrAbort::Commit((assets, idempotency, degraded, events, meta)) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, heed::Error> {
                let assets = dbo.create_database::<Str, Str>(wtxn, Some("granola_f76_assets"))?;
                let idempotency =
                    dbo.create_database::<Str, Str>(wtxn, Some("granola_f76_idempotency"))?;
                let degraded =
                    dbo.create_database::<Str, Str>(wtxn, Some("granola_f76_degraded"))?;
                let events = dbo.create_database::<Str, Str>(wtxn, Some("granola_f76_events"))?;
                let meta = dbo.create_database::<Str, Str>(wtxn, Some("granola_f76_meta"))?;
                Ok(CommitOrAbort::<_, ()>::Commit((assets, idempotency, degraded, events, meta)))
            })
            .map_err(|e| MediaSegmentsError::Storage(format!("lmdb init failed: {e:?}")))?
        else {
            return Err(MediaSegmentsError::Storage("aborted db init".into()));
        };
        let mut wtxn = env.write_txn().map_err(|e| MediaSegmentsError::Storage(e.to_string()))?;
        meta.put(&mut wtxn, SCHEMA_VERSION_KEY, SCHEMA_VERSION_VAL)
            .map_err(|e| MediaSegmentsError::Storage(e.to_string()))?;
        wtxn.commit().map_err(|e| MediaSegmentsError::Storage(e.to_string()))?;
        Ok(Self { env, assets, idempotency, degraded, events, meta })
    }

    pub fn schema_version(&self) -> Result<String, MediaSegmentsError> {
        let rtxn = self.env.read_txn().map_err(|e| MediaSegmentsError::Storage(e.to_string()))?;
        Ok(self
            .meta
            .get(&rtxn, SCHEMA_VERSION_KEY)
            .map_err(|e| MediaSegmentsError::Storage(e.to_string()))?
            .unwrap_or("unknown")
            .to_string())
    }

    pub fn create_asset(
        &self,
        tenant_id: &str,
        actor: &str,
        idempotency_key: Option<&str>,
        req: CreateMediaAssetRequest,
    ) -> Result<(MediaAsset, bool), MediaSegmentsError> {
        validate_tenant(tenant_id)?;
        validate_asset_fields(&req.title, &req.media_type, req.duration_ms, &req.segments)?;

        let mut wtxn =
            self.env.write_txn().map_err(|e| MediaSegmentsError::Storage(e.to_string()))?;
        if let Some(key) = idempotency_key.filter(|k| !k.trim().is_empty()) {
            let ikey = format!("{tenant_id}::create::{key}");
            if let Some(existing_id) = self
                .idempotency
                .get(&wtxn, &ikey)
                .map_err(|e| MediaSegmentsError::Storage(e.to_string()))?
            {
                let akey = format!("{tenant_id}::{existing_id}");
                if let Some(raw) = self
                    .assets
                    .get(&wtxn, &akey)
                    .map_err(|e| MediaSegmentsError::Storage(e.to_string()))?
                {
                    let asset: MediaAsset = serde_json::from_str(raw)
                        .map_err(|e| MediaSegmentsError::Serialization(e.to_string()))?;
                    return Ok((asset, true));
                }
            }
        }

        let id = format!("media-{}", Uuid::new_v4());
        let now = now_ms();
        let manifest_sha256 = compute_manifest_sha256(&req.segments)?;
        let asset = MediaAsset {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            title: req.title.trim().to_string(),
            media_type: req.media_type.trim().to_lowercase(),
            duration_ms: req.duration_ms,
            allowed_principals: req.allowed_principals,
            segments: req.segments,
            manifest_sha256,
            version: 1,
            created_at_ms: now,
            updated_at_ms: now,
        };
        let akey = format!("{tenant_id}::{id}");
        let payload = serde_json::to_string(&asset)
            .map_err(|e| MediaSegmentsError::Serialization(e.to_string()))?;
        self.assets
            .put(&mut wtxn, &akey, &payload)
            .map_err(|e| MediaSegmentsError::Storage(e.to_string()))?;
        if let Some(key) = idempotency_key.filter(|k| !k.trim().is_empty()) {
            let ikey = format!("{tenant_id}::create::{key}");
            self.idempotency
                .put(&mut wtxn, &ikey, &id)
                .map_err(|e| MediaSegmentsError::Storage(e.to_string()))?;
        }
        self.emit_event(
            &mut wtxn,
            tenant_id,
            "granola.media_segments.asset.created",
            &id,
            serde_json::json!({
                "actor": actor,
                "title": asset.title,
                "segment_count": asset.segments.len(),
                "manifest_sha256": asset.manifest_sha256,
            }),
        )?;
        wtxn.commit().map_err(|e| MediaSegmentsError::Storage(e.to_string()))?;
        Ok((asset, false))
    }

    pub fn list_assets(&self, tenant_id: &str) -> Result<Vec<MediaAsset>, MediaSegmentsError> {
        validate_tenant(tenant_id)?;
        let rtxn = self.env.read_txn().map_err(|e| MediaSegmentsError::Storage(e.to_string()))?;
        let prefix = format!("{tenant_id}::");
        let mut out = Vec::new();
        let iter = self
            .assets
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| MediaSegmentsError::Storage(e.to_string()))?;
        for item in iter {
            let (_, val) = item.map_err(|e| MediaSegmentsError::Storage(e.to_string()))?;
            let asset: MediaAsset = serde_json::from_str(val)
                .map_err(|e| MediaSegmentsError::Serialization(e.to_string()))?;
            out.push(asset);
        }
        out.sort_by(|a, b| a.created_at_ms.cmp(&b.created_at_ms).then(a.id.cmp(&b.id)));
        Ok(out)
    }

    pub fn get_asset(&self, tenant_id: &str, id: &str) -> Result<MediaAsset, MediaSegmentsError> {
        validate_tenant(tenant_id)?;
        let rtxn = self.env.read_txn().map_err(|e| MediaSegmentsError::Storage(e.to_string()))?;
        let akey = format!("{tenant_id}::{id}");
        let raw = self
            .assets
            .get(&rtxn, &akey)
            .map_err(|e| MediaSegmentsError::Storage(e.to_string()))?
            .ok_or_else(|| MediaSegmentsError::NotFound(id.to_string()))?;
        serde_json::from_str(raw).map_err(|e| MediaSegmentsError::Serialization(e.to_string()))
    }

    pub fn update_asset(
        &self,
        tenant_id: &str,
        actor: &str,
        id: &str,
        req: UpdateMediaAssetRequest,
    ) -> Result<MediaAsset, MediaSegmentsError> {
        validate_tenant(tenant_id)?;
        let mut wtxn =
            self.env.write_txn().map_err(|e| MediaSegmentsError::Storage(e.to_string()))?;
        let akey = format!("{tenant_id}::{id}");
        let raw = self
            .assets
            .get(&wtxn, &akey)
            .map_err(|e| MediaSegmentsError::Storage(e.to_string()))?
            .ok_or_else(|| MediaSegmentsError::NotFound(id.to_string()))?;
        let mut asset: MediaAsset = serde_json::from_str(raw)
            .map_err(|e| MediaSegmentsError::Serialization(e.to_string()))?;
        if asset.version != req.expected_version {
            return Err(MediaSegmentsError::VersionConflict {
                expected: req.expected_version,
                actual: asset.version,
            });
        }
        if let Some(title) = req.title {
            asset.title = title.trim().to_string();
        }
        if let Some(principals) = req.allowed_principals {
            asset.allowed_principals = principals;
        }
        if let Some(segments) = req.segments {
            asset.segments = segments;
        }
        validate_asset_fields(&asset.title, &asset.media_type, asset.duration_ms, &asset.segments)?;
        asset.manifest_sha256 = compute_manifest_sha256(&asset.segments)?;
        asset.version += 1;
        asset.updated_at_ms = now_ms();
        let payload = serde_json::to_string(&asset)
            .map_err(|e| MediaSegmentsError::Serialization(e.to_string()))?;
        self.assets
            .put(&mut wtxn, &akey, &payload)
            .map_err(|e| MediaSegmentsError::Storage(e.to_string()))?;
        self.emit_event(
            &mut wtxn,
            tenant_id,
            "granola.media_segments.asset.updated",
            id,
            serde_json::json!({ "actor": actor, "version": asset.version }),
        )?;
        wtxn.commit().map_err(|e| MediaSegmentsError::Storage(e.to_string()))?;
        Ok(asset)
    }

    pub fn delete_asset(
        &self,
        tenant_id: &str,
        actor: &str,
        id: &str,
    ) -> Result<bool, MediaSegmentsError> {
        validate_tenant(tenant_id)?;
        let mut wtxn =
            self.env.write_txn().map_err(|e| MediaSegmentsError::Storage(e.to_string()))?;
        let akey = format!("{tenant_id}::{id}");
        if !self
            .assets
            .delete(&mut wtxn, &akey)
            .map_err(|e| MediaSegmentsError::Storage(e.to_string()))?
        {
            return Err(MediaSegmentsError::NotFound(id.to_string()));
        }
        let idem_prefix = format!("{tenant_id}::");
        let keys: Vec<String> = {
            let iter = self
                .idempotency
                .prefix_iter(&wtxn, &idem_prefix)
                .map_err(|e| MediaSegmentsError::Storage(e.to_string()))?;
            let mut out = Vec::new();
            for item in iter {
                let (k, v) = item.map_err(|e| MediaSegmentsError::Storage(e.to_string()))?;
                if v == id {
                    out.push(k.to_string());
                }
            }
            out
        };
        for k in keys {
            self.idempotency
                .delete(&mut wtxn, &k)
                .map_err(|e| MediaSegmentsError::Storage(e.to_string()))?;
        }
        self.emit_event(
            &mut wtxn,
            tenant_id,
            "granola.media_segments.asset.deleted",
            id,
            serde_json::json!({ "actor": actor }),
        )?;
        wtxn.commit().map_err(|e| MediaSegmentsError::Storage(e.to_string()))?;
        Ok(true)
    }

    pub fn search_jump_segments(
        &self,
        tenant_id: &str,
        actor: &str,
        req: JumpSearchRequest,
    ) -> Result<Vec<SegmentMatch>, MediaSegmentsError> {
        validate_tenant(tenant_id)?;
        if req.query.trim().is_empty() {
            return Err(MediaSegmentsError::Validation("query is required".into()));
        }
        if self.is_degraded(tenant_id)? {
            return Err(MediaSegmentsError::DegradedMode(tenant_id.to_string()));
        }
        let q_tokens: Vec<String> = tokenize(&req.query);
        let q_phonetic: HashSet<String> = q_tokens.iter().map(|t| phonetic_key(t)).collect();
        let assets = self.list_assets(tenant_id)?;
        let mut matches = Vec::new();
        for asset in assets {
            if !asset.allowed_principals.is_empty()
                && !asset.allowed_principals.iter().any(|p| p == actor)
            {
                continue;
            }
            for seg in asset.segments {
                let seg_tokens =
                    tokenize(&format!("{} {}", seg.transcript, seg.topic.as_deref().unwrap_or("")));
                let seg_set: HashSet<&str> = seg_tokens.iter().map(String::as_str).collect();
                let seg_phonetic: HashSet<String> =
                    seg_tokens.iter().map(|t| phonetic_key(t)).collect();
                let mut score = 0.0;
                for qt in &q_tokens {
                    if seg_set.contains(qt.as_str()) {
                        score += 2.0;
                    }
                }
                for qp in &q_phonetic {
                    if seg_phonetic.contains(qp) {
                        score += 0.75;
                    }
                }
                if score > 0.0 {
                    matches.push(SegmentMatch {
                        asset_id: asset.id.clone(),
                        title: asset.title.clone(),
                        segment_id: seg.segment_id,
                        start_ms: seg.start_ms,
                        end_ms: seg.end_ms,
                        jump_seconds: seg.start_ms / 1000,
                        speaker: seg.speaker,
                        transcript: seg.transcript,
                        score,
                    });
                }
            }
        }
        matches.sort_by(|a, b| b.score.total_cmp(&a.score).then(a.start_ms.cmp(&b.start_ms)));
        matches.truncate(req.limit.max(1));
        Ok(matches)
    }

    pub fn set_degraded_mode(
        &self,
        tenant_id: &str,
        actor: &str,
        enabled: bool,
    ) -> Result<bool, MediaSegmentsError> {
        validate_tenant(tenant_id)?;
        let mut wtxn =
            self.env.write_txn().map_err(|e| MediaSegmentsError::Storage(e.to_string()))?;
        if enabled {
            self.degraded
                .put(&mut wtxn, tenant_id, "true")
                .map_err(|e| MediaSegmentsError::Storage(e.to_string()))?;
        } else {
            self.degraded
                .delete(&mut wtxn, tenant_id)
                .map_err(|e| MediaSegmentsError::Storage(e.to_string()))?;
        }
        self.emit_event(
            &mut wtxn,
            tenant_id,
            "granola.media_segments.degraded_mode.changed",
            tenant_id,
            serde_json::json!({ "actor": actor, "enabled": enabled }),
        )?;
        wtxn.commit().map_err(|e| MediaSegmentsError::Storage(e.to_string()))?;
        Ok(enabled)
    }

    pub fn is_degraded(&self, tenant_id: &str) -> Result<bool, MediaSegmentsError> {
        validate_tenant(tenant_id)?;
        let rtxn = self.env.read_txn().map_err(|e| MediaSegmentsError::Storage(e.to_string()))?;
        Ok(self
            .degraded
            .get(&rtxn, tenant_id)
            .map_err(|e| MediaSegmentsError::Storage(e.to_string()))?
            .is_some())
    }

    pub fn list_events(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<CloudEventRecord>, MediaSegmentsError> {
        validate_tenant(tenant_id)?;
        let rtxn = self.env.read_txn().map_err(|e| MediaSegmentsError::Storage(e.to_string()))?;
        let prefix = format!("{tenant_id}::");
        let mut out = Vec::new();
        let iter = self
            .events
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| MediaSegmentsError::Storage(e.to_string()))?;
        for item in iter {
            let (_, val) = item.map_err(|e| MediaSegmentsError::Storage(e.to_string()))?;
            let ev: CloudEventRecord = serde_json::from_str(val)
                .map_err(|e| MediaSegmentsError::Serialization(e.to_string()))?;
            out.push(ev);
        }
        out.sort_by(|a, b| a.time_ms.cmp(&b.time_ms).then(a.id.cmp(&b.id)));
        Ok(out)
    }

    fn emit_event(
        &self,
        wtxn: &mut heed::RwTxn<'_>,
        tenant_id: &str,
        event_type: &str,
        subject: &str,
        data: serde_json::Value,
    ) -> Result<(), MediaSegmentsError> {
        let now = now_ms();
        let id = Uuid::new_v4().to_string();
        let ev = CloudEventRecord {
            specversion: "1.0".to_string(),
            id: id.clone(),
            source: "granola://media-segments".to_string(),
            event_type: event_type.to_string(),
            subject: subject.to_string(),
            tenant_id: tenant_id.to_string(),
            time_ms: now,
            data,
        };
        let key = format!("{tenant_id}::{now:020}::{id}");
        let payload = serde_json::to_string(&ev)
            .map_err(|e| MediaSegmentsError::Serialization(e.to_string()))?;
        self.events
            .put(wtxn, &key, &payload)
            .map_err(|e| MediaSegmentsError::Storage(e.to_string()))?;
        Ok(())
    }
}

fn validate_tenant(tenant_id: &str) -> Result<(), MediaSegmentsError> {
    if tenant_id.trim().is_empty() {
        return Err(MediaSegmentsError::Validation("tenant_id is required".into()));
    }
    Ok(())
}

fn validate_asset_fields(
    title: &str,
    media_type: &str,
    duration_ms: u64,
    segments: &[MediaSegment],
) -> Result<(), MediaSegmentsError> {
    if title.trim().is_empty() {
        return Err(MediaSegmentsError::Validation("title is required".into()));
    }
    if !matches!(media_type.trim().to_lowercase().as_str(), "audio" | "video") {
        return Err(MediaSegmentsError::Validation("media_type must be 'audio' or 'video'".into()));
    }
    if duration_ms == 0 {
        return Err(MediaSegmentsError::Validation("duration_ms must be > 0".into()));
    }
    if segments.is_empty() {
        return Err(MediaSegmentsError::Validation("at least one segment is required".into()));
    }
    for s in segments {
        if s.segment_id.trim().is_empty() || s.transcript.trim().is_empty() {
            return Err(MediaSegmentsError::Validation(
                "segment_id and transcript are required".into(),
            ));
        }
        if s.end_ms <= s.start_ms || s.end_ms > duration_ms {
            return Err(MediaSegmentsError::Validation(format!(
                "invalid segment time bounds for {}",
                s.segment_id
            )));
        }
    }
    Ok(())
}

fn tokenize(text: &str) -> Vec<String> {
    text.split(|c: char| !c.is_alphanumeric())
        .filter(|s| !s.is_empty())
        .map(str::to_lowercase)
        .collect()
}

fn phonetic_key(token: &str) -> String {
    let mut chars = token.chars();
    let Some(first) = chars.next() else {
        return String::new();
    };
    let mut key = String::from(first);
    for c in chars {
        if !matches!(c, 'a' | 'e' | 'i' | 'o' | 'u' | 'h' | 'w' | 'y') && key.len() < 4 {
            key.push(c);
        }
    }
    key
}

fn compute_manifest_sha256(segments: &[MediaSegment]) -> Result<String, MediaSegmentsError> {
    let bytes = serde_json::to_vec(segments)
        .map_err(|e| MediaSegmentsError::Serialization(e.to_string()))?;
    let mut h = Sha256::new();
    h.update(&bytes);
    Ok(hex::encode(h.finalize()))
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn sample_req() -> CreateMediaAssetRequest {
        CreateMediaAssetRequest {
            title: "Q4 Architecture Review".into(),
            media_type: "video".into(),
            duration_ms: 180_000,
            allowed_principals: vec!["alice".into()],
            segments: vec![
                MediaSegment {
                    segment_id: "s1".into(),
                    start_ms: 12_000,
                    end_ms: 35_000,
                    speaker: Some("Alice".into()),
                    transcript: "We migrated the vector index to binary quantization".into(),
                    topic: Some("quantization".into()),
                },
                MediaSegment {
                    segment_id: "s2".into(),
                    start_ms: 65_000,
                    end_ms: 95_000,
                    speaker: Some("Bob".into()),
                    transcript: "Raft replication reduced failover latency".into(),
                    topic: Some("ha".into()),
                },
            ],
        }
    }

    #[test]
    fn crud_idempotency_and_optimistic_locking() {
        let dir = tempdir().unwrap();
        let store = MediaSegmentsStore::open(dir.path()).unwrap();
        assert_eq!(store.schema_version().unwrap(), "v1");

        let (asset, replayed) =
            store.create_asset("t1", "alice", Some("idem-m1"), sample_req()).unwrap();
        assert!(!replayed);
        assert_eq!(asset.version, 1);

        let (dup, replayed2) =
            store.create_asset("t1", "alice", Some("idem-m1"), sample_req()).unwrap();
        assert!(replayed2);
        assert_eq!(dup.id, asset.id);

        assert!(matches!(
            store
                .update_asset(
                    "t1",
                    "alice",
                    &asset.id,
                    UpdateMediaAssetRequest {
                        expected_version: 9,
                        title: Some("Bad".into()),
                        allowed_principals: None,
                        segments: None,
                    }
                )
                .unwrap_err(),
            MediaSegmentsError::VersionConflict { .. }
        ));

        let updated = store
            .update_asset(
                "t1",
                "alice",
                &asset.id,
                UpdateMediaAssetRequest {
                    expected_version: 1,
                    title: Some("Q4 Review v2".into()),
                    allowed_principals: None,
                    segments: None,
                },
            )
            .unwrap();
        assert_eq!(updated.version, 2);
    }

    #[test]
    fn jump_search_respects_acl_and_phonetic_boost() {
        let dir = tempdir().unwrap();
        let store = MediaSegmentsStore::open(dir.path()).unwrap();
        store.create_asset("t1", "alice", None, sample_req()).unwrap();

        let alice_hits = store
            .search_jump_segments(
                "t1",
                "alice",
                JumpSearchRequest { query: "binary quantization".into(), limit: 5 },
            )
            .unwrap();
        assert_eq!(alice_hits.len(), 1);
        assert_eq!(alice_hits[0].jump_seconds, 12);

        let bob_hits = store
            .search_jump_segments(
                "t1",
                "bob",
                JumpSearchRequest { query: "binary quantization".into(), limit: 5 },
            )
            .unwrap();
        assert!(bob_hits.is_empty());
    }

    #[test]
    fn tenant_isolation_degraded_mode_and_cascading_delete() {
        let dir = tempdir().unwrap();
        let store = MediaSegmentsStore::open(dir.path()).unwrap();
        let (asset, _) = store.create_asset("t1", "alice", Some("k1"), sample_req()).unwrap();
        assert!(store.list_assets("t2").unwrap().is_empty());

        store.set_degraded_mode("t1", "ops", true).unwrap();
        assert!(matches!(
            store
                .search_jump_segments(
                    "t1",
                    "alice",
                    JumpSearchRequest { query: "raft".into(), limit: 5 }
                )
                .unwrap_err(),
            MediaSegmentsError::DegradedMode(_)
        ));
        store.set_degraded_mode("t1", "ops", false).unwrap();

        assert!(store.delete_asset("t1", "alice", &asset.id).unwrap());
        let (recreated, replayed) =
            store.create_asset("t1", "alice", Some("k1"), sample_req()).unwrap();
        assert!(!replayed);
        assert_ne!(recreated.id, asset.id);
    }

    #[test]
    fn rejects_invalid_segment_bounds() {
        let dir = tempdir().unwrap();
        let store = MediaSegmentsStore::open(dir.path()).unwrap();
        let mut bad = sample_req();
        bad.segments[0].end_ms = 999_999;
        assert!(matches!(
            store.create_asset("t1", "alice", None, bad).unwrap_err(),
            MediaSegmentsError::Validation(_)
        ));
    }
}
