//! Granola `R24-F34` — Offline-First Responsive PWA & Push Alerts (`internal.core.v1`).
//!
//! Provides ACID LMDB (`heed`) persistence for tenant-scoped PWA sync cursors with
//! `indexeddb`/`opfs` storage engine validation, HTTPS-only Web Push endpoints,
//! Lighthouse PWA score SLA tracking (`>= 95`), idempotent offline mutation queue flushing
//! with monotonic checkpoint sequencing, HMAC-SHA256 signed push alert envelopes,
//! `Idempotency-Key` deduplication, optimistic locking, cascading deletes without
//! resurrection, per-tenant degraded-mode state, and an immutable CloudEvents 1.0 audit ledger.

use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use heed::types::{SerdeJson, Str};
use heed::{Database, Env, EnvOpenOptions, WithoutTls};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub const FEATURE_ID: &str = "R24-F34";
pub const CONTRACT_ID: &str = "internal.core.v1";
pub const CLOUDEVENT_TYPE: &str = "com.strataiq.r24.offline_first_responsive_pwa_push_alerts.v1";
pub const TABLE_NAME: &str = "granola_mobile_sync_cursors_f34";

const MAX_LMDB_DBS: u32 = 8;
const LMDB_MAP_SIZE: usize = 64 * 1024 * 1024;
const LIGHTHOUSE_SLA_THRESHOLD: u8 = 95;
const ALLOWED_STORAGE_ENGINES: &[&str] = &["indexeddb", "opfs"];
const ALLOWED_OP_TYPES: &[&str] = &["upsert", "delete", "patch"];

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Error)]
pub enum PwaSyncError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("sync cursor not found: {0}")]
    NotFound(String),
    #[error("version conflict: expected {expected}, actual {actual}")]
    VersionConflict { expected: u64, actual: u64 },
    #[error("storage error: {0}")]
    Storage(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OfflineMutation {
    pub op_id: String,
    pub entity_key: String,
    pub op_type: String,
    pub client_seq: u64,
    pub payload_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CreateSyncCursorInput {
    pub device_id: String,
    pub storage_engine: String,
    pub push_endpoint: String,
    pub lighthouse_pwa_score: u8,
    pub pending_mutations: Vec<OfflineMutation>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateSyncCursorInput {
    pub expected_version: u64,
    pub lighthouse_pwa_score: Option<u8>,
    pub status: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FlushQueueInput {
    pub expected_version: u64,
    pub mutations: Vec<OfflineMutation>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FlushQueueResult {
    pub cursor_id: String,
    pub applied_count: usize,
    pub deduplicated_count: usize,
    pub new_checkpoint_seq: u64,
    pub push_alert_hmac: String,
    pub new_version: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PwaSyncCursorRecord {
    pub id: String,
    pub tenant_id: String,
    pub device_id: String,
    pub storage_engine: String,
    pub push_endpoint: String,
    pub lighthouse_pwa_score: u8,
    pub sla_met: bool,
    pub checkpoint_seq: u64,
    pub applied_op_ids: Vec<String>,
    pub queue_sha256: String,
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
    pub source: String,
    #[serde(rename = "type")]
    pub event_type: String,
    pub subject: String,
    pub time: String,
    pub datacontenttype: String,
    pub tenant_id: String,
    pub actor_id: String,
    pub contract_id: String,
    pub action: String,
    pub data: serde_json::Value,
}

pub struct PwaSyncStore {
    env: Env<WithoutTls>,
    cursors: Database<'static, Str, SerdeJson<PwaSyncCursorRecord>>,
    idempotency: Database<'static, Str, SerdeJson<String>>,
    events: Database<'static, Str, SerdeJson<CloudEventEnvelope>>,
    degraded: Database<'static, Str, SerdeJson<bool>>,
}

impl PwaSyncStore {
    pub fn open(path: &Path) -> Result<Self, PwaSyncError> {
        fs::create_dir_all(path).map_err(|e| PwaSyncError::Storage(e.to_string()))?;
        let mut options = EnvOpenOptions::new().read_txn_without_tls();
        options.map_size(LMDB_MAP_SIZE).max_dbs(MAX_LMDB_DBS);
        // SAFETY: Environment is owned exclusively by this store instance with WithoutTls enabled.
        let env =
            unsafe { options.open(path) }.map_err(|e| PwaSyncError::Storage(e.to_string()))?;
        let wtxn = env.write_txn().map_err(|e| PwaSyncError::Storage(e.to_string()))?;
        let heed::CommitOrAbort::Commit((cursors, idempotency, events, degraded)) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, heed::Error> {
                let cursors = dbo.create_database(wtxn, Some("granola_f34_cursors"))?;
                let idempotency = dbo.create_database(wtxn, Some("granola_f34_idempotency"))?;
                let events = dbo.create_database(wtxn, Some("granola_f34_events"))?;
                let degraded = dbo.create_database(wtxn, Some("granola_f34_degraded"))?;
                Ok(heed::CommitOrAbort::<_, ()>::Commit((cursors, idempotency, events, degraded)))
            })
            .map_err(|e| PwaSyncError::Storage(format!("lmdb init failed: {e:?}")))?
        else {
            return Err(PwaSyncError::Storage("lmdb init aborted".to_string()));
        };
        Ok(Self { env, cursors, idempotency, events, degraded })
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

    fn validate_identifier(field: &str, value: &str) -> Result<(), PwaSyncError> {
        if value.trim().is_empty() {
            return Err(PwaSyncError::Validation(format!("{field} must not be empty")));
        }
        if value.contains('\0') {
            return Err(PwaSyncError::Validation(format!("{field} must not contain null bytes")));
        }
        Ok(())
    }

    fn validate_storage_engine(engine: &str) -> Result<(), PwaSyncError> {
        if !ALLOWED_STORAGE_ENGINES.contains(&engine) {
            return Err(PwaSyncError::Validation(format!(
                "storage_engine must be one of {ALLOWED_STORAGE_ENGINES:?}, got {engine}"
            )));
        }
        Ok(())
    }

    fn validate_push_endpoint(endpoint: &str) -> Result<(), PwaSyncError> {
        if !endpoint.starts_with("https://") || endpoint.len() <= "https://".len() {
            return Err(PwaSyncError::Validation(
                "push_endpoint must be a non-empty https:// URL".to_string(),
            ));
        }
        if endpoint.contains('\0') {
            return Err(PwaSyncError::Validation(
                "push_endpoint must not contain null bytes".to_string(),
            ));
        }
        Ok(())
    }

    fn validate_lighthouse_score(score: u8) -> Result<(), PwaSyncError> {
        if score > 100 {
            return Err(PwaSyncError::Validation(format!(
                "lighthouse_pwa_score must be within 0..=100, got {score}"
            )));
        }
        Ok(())
    }

    fn validate_mutation(mutation: &OfflineMutation, index: usize) -> Result<(), PwaSyncError> {
        Self::validate_identifier(&format!("mutations[{index}].op_id"), &mutation.op_id)?;
        Self::validate_identifier(&format!("mutations[{index}].entity_key"), &mutation.entity_key)?;
        if !ALLOWED_OP_TYPES.contains(&mutation.op_type.as_str()) {
            return Err(PwaSyncError::Validation(format!(
                "mutations[{index}].op_type must be one of {ALLOWED_OP_TYPES:?}, got {}",
                mutation.op_type
            )));
        }
        if mutation.payload_sha256.len() != 64
            || !mutation.payload_sha256.chars().all(|c| c.is_ascii_hexdigit())
        {
            return Err(PwaSyncError::Validation(format!(
                "mutations[{index}].payload_sha256 must be a 64-char hex SHA-256 digest"
            )));
        }
        Ok(())
    }

    fn compute_queue_sha256(
        device_id: &str,
        checkpoint_seq: u64,
        applied_op_ids: &[String],
    ) -> String {
        let mut hasher = Sha256::new();
        hasher.update(device_id.as_bytes());
        hasher.update(b"|");
        hasher.update(checkpoint_seq.to_be_bytes());
        for op_id in applied_op_ids {
            hasher.update(b"|");
            hasher.update(op_id.as_bytes());
        }
        hex::encode(hasher.finalize())
    }

    fn compute_push_alert_hmac(
        signing_secret: &[u8],
        record: &PwaSyncCursorRecord,
        applied_count: usize,
        deduplicated_count: usize,
    ) -> Result<String, PwaSyncError> {
        if signing_secret.is_empty() {
            return Err(PwaSyncError::Validation("signing_secret must not be empty".to_string()));
        }
        let mut mac = HmacSha256::new_from_slice(signing_secret)
            .map_err(|e| PwaSyncError::Validation(format!("invalid hmac key: {e}")))?;
        let payload = format!(
            "{}|{}|{}|{}|{}|{}|{}",
            record.tenant_id,
            record.id,
            record.checkpoint_seq,
            applied_count,
            deduplicated_count,
            record.queue_sha256,
            record.version
        );
        mac.update(payload.as_bytes());
        Ok(hex::encode(mac.finalize().into_bytes()))
    }

    fn build_event(
        tenant_id: &str,
        actor_id: &str,
        subject: &str,
        action: &str,
        now: u64,
        data: serde_json::Value,
    ) -> CloudEventEnvelope {
        CloudEventEnvelope {
            specversion: "1.0".to_string(),
            id: Uuid::new_v4().to_string(),
            source: format!("granola/{FEATURE_ID}/{TABLE_NAME}"),
            event_type: CLOUDEVENT_TYPE.to_string(),
            subject: subject.to_string(),
            time: now.to_string(),
            datacontenttype: "application/json".to_string(),
            tenant_id: tenant_id.to_string(),
            actor_id: actor_id.to_string(),
            contract_id: CONTRACT_ID.to_string(),
            action: action.to_string(),
            data,
        }
    }

    pub fn create_cursor(
        &self,
        tenant_id: &str,
        actor_id: &str,
        idempotency_key: Option<&str>,
        input: CreateSyncCursorInput,
    ) -> Result<(PwaSyncCursorRecord, bool), PwaSyncError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("actor_id", actor_id)?;
        Self::validate_identifier("device_id", &input.device_id)?;
        Self::validate_storage_engine(&input.storage_engine)?;
        Self::validate_push_endpoint(&input.push_endpoint)?;
        Self::validate_lighthouse_score(input.lighthouse_pwa_score)?;
        for (idx, mutation) in input.pending_mutations.iter().enumerate() {
            Self::validate_mutation(mutation, idx)?;
        }
        if let Some(key) = idempotency_key {
            Self::validate_identifier("idempotency_key", key)?;
        }

        let mut wtxn = self.env.write_txn().map_err(|e| PwaSyncError::Storage(e.to_string()))?;

        if let Some(idem_key) = idempotency_key {
            let scoped_idem = Self::tenant_key(tenant_id, idem_key);
            if let Some(existing_id) = self
                .idempotency
                .get(&wtxn, &scoped_idem)
                .map_err(|e| PwaSyncError::Storage(e.to_string()))?
            {
                let cursor_key = Self::tenant_key(tenant_id, &existing_id);
                if let Some(existing) = self
                    .cursors
                    .get(&wtxn, &cursor_key)
                    .map_err(|e| PwaSyncError::Storage(e.to_string()))?
                {
                    return Ok((existing, true));
                }
            }
        }

        let mut seen_ops = HashSet::new();
        let mut applied_op_ids = Vec::new();
        let mut checkpoint_seq = 0u64;
        for mutation in &input.pending_mutations {
            if seen_ops.insert(mutation.op_id.clone()) {
                applied_op_ids.push(mutation.op_id.clone());
                checkpoint_seq = checkpoint_seq.max(mutation.client_seq);
            }
        }

        let id = Uuid::new_v4().to_string();
        let now = Self::now_secs();
        let sla_met = input.lighthouse_pwa_score >= LIGHTHOUSE_SLA_THRESHOLD;
        let queue_sha256 =
            Self::compute_queue_sha256(&input.device_id, checkpoint_seq, &applied_op_ids);

        let record = PwaSyncCursorRecord {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            device_id: input.device_id,
            storage_engine: input.storage_engine,
            push_endpoint: input.push_endpoint,
            lighthouse_pwa_score: input.lighthouse_pwa_score,
            sla_met,
            checkpoint_seq,
            applied_op_ids,
            queue_sha256,
            status: "active".to_string(),
            version: 1,
            created_by: actor_id.to_string(),
            updated_by: actor_id.to_string(),
            created_at: now,
            updated_at: now,
        };

        let storage_key = Self::tenant_key(tenant_id, &id);
        self.cursors
            .put(&mut wtxn, &storage_key, &record)
            .map_err(|e| PwaSyncError::Storage(e.to_string()))?;

        if let Some(idem_key) = idempotency_key {
            let scoped_idem = Self::tenant_key(tenant_id, idem_key);
            self.idempotency
                .put(&mut wtxn, &scoped_idem, &id)
                .map_err(|e| PwaSyncError::Storage(e.to_string()))?;
        }

        let event = Self::build_event(
            tenant_id,
            actor_id,
            &id,
            "cursor.created",
            now,
            serde_json::json!({
                "cursor_id": record.id,
                "device_id": record.device_id,
                "storage_engine": record.storage_engine,
                "lighthouse_pwa_score": record.lighthouse_pwa_score,
                "sla_met": record.sla_met,
                "checkpoint_seq": record.checkpoint_seq,
                "queue_sha256": record.queue_sha256,
                "status": record.status,
                "version": record.version,
                "table": TABLE_NAME,
            }),
        );
        let event_key = Self::tenant_key(tenant_id, &event.id);
        self.events
            .put(&mut wtxn, &event_key, &event)
            .map_err(|e| PwaSyncError::Storage(e.to_string()))?;

        wtxn.commit().map_err(|e| PwaSyncError::Storage(e.to_string()))?;
        Ok((record, false))
    }

    pub fn get_cursor(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<PwaSyncCursorRecord, PwaSyncError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("id", id)?;

        let rtxn = self.env.read_txn().map_err(|e| PwaSyncError::Storage(e.to_string()))?;
        let key = Self::tenant_key(tenant_id, id);
        self.cursors
            .get(&rtxn, &key)
            .map_err(|e| PwaSyncError::Storage(e.to_string()))?
            .ok_or_else(|| PwaSyncError::NotFound(id.to_string()))
    }

    pub fn list_cursors(&self, tenant_id: &str) -> Result<Vec<PwaSyncCursorRecord>, PwaSyncError> {
        Self::validate_identifier("tenant_id", tenant_id)?;

        let rtxn = self.env.read_txn().map_err(|e| PwaSyncError::Storage(e.to_string()))?;
        let prefix = Self::tenant_prefix(tenant_id);
        let mut results = Vec::new();
        for item in self
            .cursors
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| PwaSyncError::Storage(e.to_string()))?
        {
            let (_, record) = item.map_err(|e| PwaSyncError::Storage(e.to_string()))?;
            results.push(record);
        }
        Ok(results)
    }

    pub fn update_cursor(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        input: UpdateSyncCursorInput,
    ) -> Result<PwaSyncCursorRecord, PwaSyncError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("actor_id", actor_id)?;
        Self::validate_identifier("id", id)?;
        if let Some(score) = input.lighthouse_pwa_score {
            Self::validate_lighthouse_score(score)?;
        }
        if let Some(ref status) = input.status {
            Self::validate_identifier("status", status)?;
        }

        let mut wtxn = self.env.write_txn().map_err(|e| PwaSyncError::Storage(e.to_string()))?;
        let key = Self::tenant_key(tenant_id, id);
        let mut record = self
            .cursors
            .get(&wtxn, &key)
            .map_err(|e| PwaSyncError::Storage(e.to_string()))?
            .ok_or_else(|| PwaSyncError::NotFound(id.to_string()))?;

        if record.version != input.expected_version {
            return Err(PwaSyncError::VersionConflict {
                expected: input.expected_version,
                actual: record.version,
            });
        }

        if let Some(score) = input.lighthouse_pwa_score {
            record.lighthouse_pwa_score = score;
            record.sla_met = score >= LIGHTHOUSE_SLA_THRESHOLD;
        }
        if let Some(status) = input.status {
            record.status = status;
        }

        let now = Self::now_secs();
        record.version += 1;
        record.updated_at = now;
        record.updated_by = actor_id.to_string();

        self.cursors
            .put(&mut wtxn, &key, &record)
            .map_err(|e| PwaSyncError::Storage(e.to_string()))?;

        let event = Self::build_event(
            tenant_id,
            actor_id,
            id,
            "cursor.updated",
            now,
            serde_json::json!({
                "cursor_id": record.id,
                "lighthouse_pwa_score": record.lighthouse_pwa_score,
                "sla_met": record.sla_met,
                "status": record.status,
                "version": record.version,
                "table": TABLE_NAME,
            }),
        );
        let event_key = Self::tenant_key(tenant_id, &event.id);
        self.events
            .put(&mut wtxn, &event_key, &event)
            .map_err(|e| PwaSyncError::Storage(e.to_string()))?;

        wtxn.commit().map_err(|e| PwaSyncError::Storage(e.to_string()))?;
        Ok(record)
    }

    pub fn delete_cursor(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
    ) -> Result<(), PwaSyncError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("actor_id", actor_id)?;
        Self::validate_identifier("id", id)?;

        let mut wtxn = self.env.write_txn().map_err(|e| PwaSyncError::Storage(e.to_string()))?;
        let key = Self::tenant_key(tenant_id, id);
        let existing = self
            .cursors
            .get(&wtxn, &key)
            .map_err(|e| PwaSyncError::Storage(e.to_string()))?
            .ok_or_else(|| PwaSyncError::NotFound(id.to_string()))?;

        self.cursors.delete(&mut wtxn, &key).map_err(|e| PwaSyncError::Storage(e.to_string()))?;

        let prefix = Self::tenant_prefix(tenant_id);
        let mut stale_idem_keys = Vec::new();
        for item in self
            .idempotency
            .prefix_iter(&wtxn, &prefix)
            .map_err(|e| PwaSyncError::Storage(e.to_string()))?
        {
            let (idem_key, target_id) = item.map_err(|e| PwaSyncError::Storage(e.to_string()))?;
            if target_id == id {
                stale_idem_keys.push(idem_key.to_string());
            }
        }
        for stale_key in stale_idem_keys {
            self.idempotency
                .delete(&mut wtxn, &stale_key)
                .map_err(|e| PwaSyncError::Storage(e.to_string()))?;
        }

        let now = Self::now_secs();
        let event = Self::build_event(
            tenant_id,
            actor_id,
            id,
            "cursor.deleted",
            now,
            serde_json::json!({
                "cursor_id": existing.id,
                "device_id": existing.device_id,
                "version": existing.version,
                "table": TABLE_NAME,
            }),
        );
        let event_key = Self::tenant_key(tenant_id, &event.id);
        self.events
            .put(&mut wtxn, &event_key, &event)
            .map_err(|e| PwaSyncError::Storage(e.to_string()))?;

        wtxn.commit().map_err(|e| PwaSyncError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn flush_offline_queue(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        signing_secret: &[u8],
        input: FlushQueueInput,
    ) -> Result<FlushQueueResult, PwaSyncError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("actor_id", actor_id)?;
        Self::validate_identifier("id", id)?;
        if signing_secret.is_empty() {
            return Err(PwaSyncError::Validation("signing_secret must not be empty".to_string()));
        }
        for (idx, mutation) in input.mutations.iter().enumerate() {
            Self::validate_mutation(mutation, idx)?;
        }

        let mut wtxn = self.env.write_txn().map_err(|e| PwaSyncError::Storage(e.to_string()))?;
        let key = Self::tenant_key(tenant_id, id);
        let mut record = self
            .cursors
            .get(&wtxn, &key)
            .map_err(|e| PwaSyncError::Storage(e.to_string()))?
            .ok_or_else(|| PwaSyncError::NotFound(id.to_string()))?;

        if record.version != input.expected_version {
            return Err(PwaSyncError::VersionConflict {
                expected: input.expected_version,
                actual: record.version,
            });
        }

        let mut seen_ops: HashSet<String> = record.applied_op_ids.iter().cloned().collect();
        let mut applied_count = 0usize;
        let mut deduplicated_count = 0usize;
        let mut new_checkpoint_seq = record.checkpoint_seq;

        for mutation in &input.mutations {
            if seen_ops.insert(mutation.op_id.clone()) {
                record.applied_op_ids.push(mutation.op_id.clone());
                new_checkpoint_seq = new_checkpoint_seq.max(mutation.client_seq);
                applied_count += 1;
            } else {
                deduplicated_count += 1;
            }
        }

        record.checkpoint_seq = new_checkpoint_seq;
        record.queue_sha256 = Self::compute_queue_sha256(
            &record.device_id,
            record.checkpoint_seq,
            &record.applied_op_ids,
        );

        let now = Self::now_secs();
        record.version += 1;
        record.updated_at = now;
        record.updated_by = actor_id.to_string();

        let push_alert_hmac = Self::compute_push_alert_hmac(
            signing_secret,
            &record,
            applied_count,
            deduplicated_count,
        )?;

        self.cursors
            .put(&mut wtxn, &key, &record)
            .map_err(|e| PwaSyncError::Storage(e.to_string()))?;

        let event = Self::build_event(
            tenant_id,
            actor_id,
            id,
            "queue.flushed",
            now,
            serde_json::json!({
                "cursor_id": record.id,
                "applied_count": applied_count,
                "deduplicated_count": deduplicated_count,
                "new_checkpoint_seq": record.checkpoint_seq,
                "queue_sha256": record.queue_sha256,
                "push_alert_hmac": push_alert_hmac,
                "version": record.version,
                "table": TABLE_NAME,
            }),
        );
        let event_key = Self::tenant_key(tenant_id, &event.id);
        self.events
            .put(&mut wtxn, &event_key, &event)
            .map_err(|e| PwaSyncError::Storage(e.to_string()))?;

        wtxn.commit().map_err(|e| PwaSyncError::Storage(e.to_string()))?;

        Ok(FlushQueueResult {
            cursor_id: record.id,
            applied_count,
            deduplicated_count,
            new_checkpoint_seq: record.checkpoint_seq,
            push_alert_hmac,
            new_version: record.version,
        })
    }

    pub fn set_degraded_mode(
        &self,
        tenant_id: &str,
        actor_id: &str,
        enabled: bool,
    ) -> Result<bool, PwaSyncError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("actor_id", actor_id)?;

        let mut wtxn = self.env.write_txn().map_err(|e| PwaSyncError::Storage(e.to_string()))?;
        let key = Self::tenant_key(tenant_id, "mode");
        self.degraded
            .put(&mut wtxn, &key, &enabled)
            .map_err(|e| PwaSyncError::Storage(e.to_string()))?;

        let now = Self::now_secs();
        let event = Self::build_event(
            tenant_id,
            actor_id,
            tenant_id,
            "tenant.degraded_mode_changed",
            now,
            serde_json::json!({
                "degraded": enabled,
                "table": TABLE_NAME,
            }),
        );
        let event_key = Self::tenant_key(tenant_id, &event.id);
        self.events
            .put(&mut wtxn, &event_key, &event)
            .map_err(|e| PwaSyncError::Storage(e.to_string()))?;

        wtxn.commit().map_err(|e| PwaSyncError::Storage(e.to_string()))?;
        Ok(enabled)
    }

    pub fn is_degraded(&self, tenant_id: &str) -> Result<bool, PwaSyncError> {
        Self::validate_identifier("tenant_id", tenant_id)?;

        let rtxn = self.env.read_txn().map_err(|e| PwaSyncError::Storage(e.to_string()))?;
        let key = Self::tenant_key(tenant_id, "mode");
        Ok(self
            .degraded
            .get(&rtxn, &key)
            .map_err(|e| PwaSyncError::Storage(e.to_string()))?
            .unwrap_or(false))
    }

    pub fn list_events(&self, tenant_id: &str) -> Result<Vec<CloudEventEnvelope>, PwaSyncError> {
        Self::validate_identifier("tenant_id", tenant_id)?;

        let rtxn = self.env.read_txn().map_err(|e| PwaSyncError::Storage(e.to_string()))?;
        let prefix = Self::tenant_prefix(tenant_id);
        let mut results = Vec::new();
        for item in self
            .events
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| PwaSyncError::Storage(e.to_string()))?
        {
            let (_, event) = item.map_err(|e| PwaSyncError::Storage(e.to_string()))?;
            results.push(event);
        }
        Ok(results)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn sha256_hex(input: &str) -> String {
        hex::encode(Sha256::digest(input.as_bytes()))
    }

    fn sample_mutation(op_id: &str, op_type: &str, client_seq: u64) -> OfflineMutation {
        OfflineMutation {
            op_id: op_id.to_string(),
            entity_key: format!("note:{op_id}"),
            op_type: op_type.to_string(),
            client_seq,
            payload_sha256: sha256_hex(op_id),
        }
    }

    fn sample_input(storage_engine: &str, score: u8) -> CreateSyncCursorInput {
        CreateSyncCursorInput {
            device_id: "ios-safari-18".to_string(),
            storage_engine: storage_engine.to_string(),
            push_endpoint: "https://web.push.apple.com/QAbc123".to_string(),
            lighthouse_pwa_score: score,
            pending_mutations: vec![sample_mutation("op-1", "upsert", 10)],
        }
    }

    #[test]
    fn crud_lifecycle_works() {
        let dir = tempdir().expect("tempdir");
        let store = PwaSyncStore::open(dir.path()).expect("open");

        let (created, replayed) = store
            .create_cursor("tenant-a", "actor-1", None, sample_input("indexeddb", 97))
            .expect("create");
        assert!(!replayed);
        assert_eq!(created.version, 1);
        assert_eq!(created.storage_engine, "indexeddb");
        assert!(created.sla_met);
        assert_eq!(created.checkpoint_seq, 10);
        assert_eq!(created.applied_op_ids, vec!["op-1".to_string()]);
        assert_eq!(created.queue_sha256.len(), 64);

        let fetched = store.get_cursor("tenant-a", &created.id).expect("get");
        assert_eq!(fetched, created);

        let listed = store.list_cursors("tenant-a").expect("list");
        assert_eq!(listed.len(), 1);

        let updated = store
            .update_cursor(
                "tenant-a",
                "actor-2",
                &created.id,
                UpdateSyncCursorInput {
                    expected_version: 1,
                    lighthouse_pwa_score: Some(92),
                    status: Some("paused".to_string()),
                },
            )
            .expect("update");
        assert_eq!(updated.version, 2);
        assert_eq!(updated.lighthouse_pwa_score, 92);
        assert!(!updated.sla_met);
        assert_eq!(updated.status, "paused");
        assert_eq!(updated.updated_by, "actor-2");

        store.delete_cursor("tenant-a", "actor-2", &created.id).expect("delete");
        assert!(matches!(
            store.get_cursor("tenant-a", &created.id),
            Err(PwaSyncError::NotFound(_))
        ));
    }

    #[test]
    fn storage_engine_validation_accepts_indexeddb_and_opfs_only() {
        let dir = tempdir().expect("tempdir");
        let store = PwaSyncStore::open(dir.path()).expect("open");

        let (c1, _) = store
            .create_cursor("t1", "a1", None, sample_input("indexeddb", 95))
            .expect("indexeddb");
        assert_eq!(c1.storage_engine, "indexeddb");

        let (c2, _) =
            store.create_cursor("t1", "a1", None, sample_input("opfs", 96)).expect("opfs");
        assert_eq!(c2.storage_engine, "opfs");

        assert!(matches!(
            store.create_cursor("t1", "a1", None, sample_input("localstorage", 95)),
            Err(PwaSyncError::Validation(_))
        ));
    }

    #[test]
    fn non_https_push_endpoint_is_rejected() {
        let dir = tempdir().expect("tempdir");
        let store = PwaSyncStore::open(dir.path()).expect("open");

        let mut http_input = sample_input("opfs", 98);
        http_input.push_endpoint = "http://push.example.com/sub".to_string();
        assert!(matches!(
            store.create_cursor("t1", "a1", None, http_input),
            Err(PwaSyncError::Validation(_))
        ));

        let mut empty_host = sample_input("opfs", 98);
        empty_host.push_endpoint = "https://".to_string();
        assert!(matches!(
            store.create_cursor("t1", "a1", None, empty_host),
            Err(PwaSyncError::Validation(_))
        ));
    }

    #[test]
    fn lighthouse_pwa_score_sla_and_bounds() {
        let dir = tempdir().expect("tempdir");
        let store = PwaSyncStore::open(dir.path()).expect("open");

        let (sla_pass, _) =
            store.create_cursor("t1", "a1", None, sample_input("opfs", 95)).expect("score 95");
        assert!(sla_pass.sla_met);

        let (sla_fail, _) =
            store.create_cursor("t1", "a1", None, sample_input("opfs", 94)).expect("score 94");
        assert!(!sla_fail.sla_met);

        assert!(matches!(
            store.create_cursor("t1", "a1", None, sample_input("opfs", 101)),
            Err(PwaSyncError::Validation(_))
        ));
    }

    #[test]
    fn flush_offline_queue_deduplicates_advances_seq_and_signs_hmac() {
        let dir = tempdir().expect("tempdir");
        let store = PwaSyncStore::open(dir.path()).expect("open");
        let secret = b"super-secret-vapid-signing-key";

        let (cursor, _) =
            store.create_cursor("t1", "a1", None, sample_input("opfs", 99)).expect("create");
        assert_eq!(cursor.checkpoint_seq, 10);

        let result = store
            .flush_offline_queue(
                "t1",
                "a1",
                &cursor.id,
                secret,
                FlushQueueInput {
                    expected_version: 1,
                    mutations: vec![
                        sample_mutation("op-1", "upsert", 5), // duplicate of initial op-1
                        sample_mutation("op-2", "patch", 12),
                        sample_mutation("op-2", "patch", 15), // duplicate within batch
                        sample_mutation("op-3", "delete", 7), // lower seq: checkpoint stays monotonic
                    ],
                },
            )
            .expect("flush");

        assert_eq!(result.cursor_id, cursor.id);
        assert_eq!(result.applied_count, 2);
        assert_eq!(result.deduplicated_count, 2);
        assert_eq!(result.new_checkpoint_seq, 12);
        assert_eq!(result.new_version, 2);
        assert_eq!(result.push_alert_hmac.len(), 64);

        let after = store.get_cursor("t1", &cursor.id).expect("get after flush");
        assert_eq!(after.applied_op_ids, vec!["op-1", "op-2", "op-3"]);
        assert_eq!(after.checkpoint_seq, 12);

        let expected_hmac = PwaSyncStore::compute_push_alert_hmac(
            secret,
            &after,
            result.applied_count,
            result.deduplicated_count,
        )
        .expect("expected hmac");
        assert_eq!(result.push_alert_hmac, expected_hmac);
    }

    #[test]
    fn flush_rejects_invalid_op_type_and_empty_secret() {
        let dir = tempdir().expect("tempdir");
        let store = PwaSyncStore::open(dir.path()).expect("open");

        let (cursor, _) =
            store.create_cursor("t1", "a1", None, sample_input("indexeddb", 95)).expect("create");

        assert!(matches!(
            store.flush_offline_queue(
                "t1",
                "a1",
                &cursor.id,
                b"",
                FlushQueueInput { expected_version: 1, mutations: vec![] },
            ),
            Err(PwaSyncError::Validation(_))
        ));

        assert!(matches!(
            store.flush_offline_queue(
                "t1",
                "a1",
                &cursor.id,
                b"secret",
                FlushQueueInput {
                    expected_version: 1,
                    mutations: vec![sample_mutation("op-bad", "truncate", 20)],
                },
            ),
            Err(PwaSyncError::Validation(_))
        ));
    }

    #[test]
    fn idempotency_key_replays_without_duplicate_records() {
        let dir = tempdir().expect("tempdir");
        let store = PwaSyncStore::open(dir.path()).expect("open");

        let (first, replayed_first) = store
            .create_cursor("t1", "a1", Some("idem-1"), sample_input("indexeddb", 98))
            .expect("first");
        let (second, replayed_second) = store
            .create_cursor("t1", "a1", Some("idem-1"), sample_input("opfs", 80))
            .expect("second");

        assert!(!replayed_first);
        assert!(replayed_second);
        assert_eq!(first, second);
        assert_eq!(store.list_cursors("t1").expect("list").len(), 1);
    }

    #[test]
    fn optimistic_locking_returns_version_conflict() {
        let dir = tempdir().expect("tempdir");
        let store = PwaSyncStore::open(dir.path()).expect("open");

        let (cursor, _) =
            store.create_cursor("t1", "a1", None, sample_input("opfs", 96)).expect("create");

        let err_update = store
            .update_cursor(
                "t1",
                "a1",
                &cursor.id,
                UpdateSyncCursorInput {
                    expected_version: 9,
                    lighthouse_pwa_score: Some(100),
                    status: None,
                },
            )
            .expect_err("update conflict");
        assert!(matches!(err_update, PwaSyncError::VersionConflict { expected: 9, actual: 1 }));

        let err_flush = store
            .flush_offline_queue(
                "t1",
                "a1",
                &cursor.id,
                b"secret",
                FlushQueueInput {
                    expected_version: 2,
                    mutations: vec![sample_mutation("op-2", "upsert", 20)],
                },
            )
            .expect_err("flush conflict");
        assert!(matches!(err_flush, PwaSyncError::VersionConflict { expected: 2, actual: 1 }));
    }

    #[test]
    fn cross_tenant_isolation_is_enforced() {
        let dir = tempdir().expect("tempdir");
        let store = PwaSyncStore::open(dir.path()).expect("open");

        let (cursor_a, _) = store
            .create_cursor("tenant-a", "actor-a", None, sample_input("opfs", 97))
            .expect("create a");

        assert!(matches!(
            store.get_cursor("tenant-b", &cursor_a.id),
            Err(PwaSyncError::NotFound(_))
        ));
        assert!(store.list_cursors("tenant-b").expect("list b").is_empty());
        assert!(store.list_events("tenant-b").expect("events b").is_empty());
        assert!(matches!(
            store.delete_cursor("tenant-b", "actor-b", &cursor_a.id),
            Err(PwaSyncError::NotFound(_))
        ));
    }

    #[test]
    fn cascading_delete_clears_idempotency_and_preserves_events() {
        let dir = tempdir().expect("tempdir");
        let store = PwaSyncStore::open(dir.path()).expect("open");

        let (first, replayed) = store
            .create_cursor("t1", "a1", Some("idem-del"), sample_input("indexeddb", 95))
            .expect("create");
        assert!(!replayed);

        store.delete_cursor("t1", "a1", &first.id).expect("delete");
        assert!(matches!(store.get_cursor("t1", &first.id), Err(PwaSyncError::NotFound(_))));

        // Re-using the same idempotency key creates a fresh record instead of resurrecting.
        let (recreated, replayed_after) = store
            .create_cursor("t1", "a1", Some("idem-del"), sample_input("opfs", 99))
            .expect("recreate");
        assert!(!replayed_after);
        assert_ne!(recreated.id, first.id);

        let events = store.list_events("t1").expect("events");
        assert_eq!(events.len(), 3);
        let actions: HashSet<&str> = events.iter().map(|e| e.action.as_str()).collect();
        assert!(actions.contains("cursor.created"));
        assert!(actions.contains("cursor.deleted"));
    }

    #[test]
    fn per_tenant_degraded_mode_and_restart_persistence() {
        let dir = tempdir().expect("tempdir");
        let cursor_id;
        {
            let store = PwaSyncStore::open(dir.path()).expect("open 1");
            assert!(!store.is_degraded("tenant-a").expect("default a"));
            assert!(!store.is_degraded("tenant-b").expect("default b"));

            let (created, _) = store
                .create_cursor("tenant-a", "actor-1", None, sample_input("opfs", 98))
                .expect("create");
            cursor_id = created.id;

            let enabled =
                store.set_degraded_mode("tenant-a", "actor-1", true).expect("enable degraded");
            assert!(enabled);
            assert!(store.is_degraded("tenant-a").expect("is degraded a"));
            assert!(!store.is_degraded("tenant-b").expect("is degraded b"));
        }

        let reopened = PwaSyncStore::open(dir.path()).expect("open 2");
        assert!(reopened.is_degraded("tenant-a").expect("reopened degraded a"));
        assert!(!reopened.is_degraded("tenant-b").expect("reopened degraded b"));
        assert_eq!(reopened.get_cursor("tenant-a", &cursor_id).expect("reopened get").version, 1);
        assert_eq!(reopened.list_events("tenant-a").expect("events").len(), 2);
    }
}
