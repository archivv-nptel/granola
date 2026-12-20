//! Granola `R24-F39` — Standalone Desktop Application (`contracts.desktop.shell.v1`).
//!
//! ACID LMDB (`heed 0.23.0`) persistence for tenant-scoped desktop device registrations,
//! platform & OS keychain validation, TLS-pinning SLA tracking, air-gapped mode,
//! delta sync reconciliation with stale-sequence conflict detection, deterministic
//! SHA-256 state digests, HMAC-SHA256 sync attestations, `Idempotency-Key` deduplication,
//! optimistic locking (`expected_version` -> 409 Conflict), cascading deletes without
//! resurrection, per-tenant degraded mode, and an immutable CloudEvents 1.0 audit ledger.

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

pub const FEATURE_ID: &str = "R24-F39";
pub const CONTRACT_ID: &str = "contracts.desktop.shell.v1";
pub const CLOUDEVENT_TYPE: &str = "com.strataiq.r24.standalone_desktop_application.v1";
pub const TABLE_NAME: &str = "granola_desktop_sync_state_f39";

const MAX_LMDB_DBS: u32 = 8;
const LMDB_MAP_SIZE: usize = 64 * 1024 * 1024;
const VALID_OS_PLATFORMS: &[&str] = &["macos", "windows", "linux"];
const VALID_KEYCHAIN_BACKENDS: &[&str] =
    &["apple_keychain", "windows_credential_manager", "libsecret"];

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Error)]
pub enum DesktopAppError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("desktop device not found: {0}")]
    NotFound(String),
    #[error("version conflict: expected {expected}, actual {actual}")]
    VersionConflict { expected: u64, actual: u64 },
    #[error("storage error: {0}")]
    Storage(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeltaOp {
    pub op_id: String,
    pub doc_path: String,
    pub seq: u64,
    pub content_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CreateDesktopDeviceInput {
    pub device_id: String,
    pub os_platform: String,
    pub keychain_backend: String,
    pub air_gapped_mode: bool,
    pub tls_pinned: bool,
    pub watched_folders: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateDesktopDeviceInput {
    pub expected_version: u64,
    pub air_gapped_mode: Option<bool>,
    pub status: Option<String>,
    pub watched_folders: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeltaSyncInput {
    pub expected_version: u64,
    pub ops: Vec<DeltaOp>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeltaSyncResult {
    pub record_id: String,
    pub applied_ops: usize,
    pub conflicted_ops: Vec<String>,
    pub new_last_seq: u64,
    pub sync_attestation_hmac: String,
    pub new_version: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DesktopSyncRecord {
    pub id: String,
    pub tenant_id: String,
    pub device_id: String,
    pub os_platform: String,
    pub keychain_backend: String,
    pub air_gapped_mode: bool,
    pub tls_pinned: bool,
    pub sla_met: bool,
    pub watched_folders: Vec<String>,
    pub last_seq: u64,
    pub applied_op_ids: Vec<String>,
    pub state_sha256: String,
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

pub struct DesktopAppStore {
    env: Env<WithoutTls>,
    devices: Database<'static, Str, SerdeJson<DesktopSyncRecord>>,
    idempotency: Database<'static, Str, SerdeJson<String>>,
    events: Database<'static, Str, SerdeJson<CloudEventEnvelope>>,
    degraded: Database<'static, Str, SerdeJson<bool>>,
}

impl DesktopAppStore {
    pub fn open(path: &Path) -> Result<Self, DesktopAppError> {
        fs::create_dir_all(path).map_err(|e| DesktopAppError::Storage(e.to_string()))?;
        let mut options = EnvOpenOptions::new().read_txn_without_tls();
        options.map_size(LMDB_MAP_SIZE).max_dbs(MAX_LMDB_DBS);
        // SAFETY: Environment is owned exclusively by this store instance with WithoutTls enabled.
        let env =
            unsafe { options.open(path) }.map_err(|e| DesktopAppError::Storage(e.to_string()))?;
        let wtxn = env.write_txn().map_err(|e| DesktopAppError::Storage(e.to_string()))?;
        let heed::CommitOrAbort::Commit((devices, idempotency, events, degraded)) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, heed::Error> {
                let devices = dbo.create_database(wtxn, Some("granola_f39_devices"))?;
                let idempotency = dbo.create_database(wtxn, Some("granola_f39_idempotency"))?;
                let events = dbo.create_database(wtxn, Some("granola_f39_events"))?;
                let degraded = dbo.create_database(wtxn, Some("granola_f39_degraded"))?;
                Ok(heed::CommitOrAbort::<_, ()>::Commit((devices, idempotency, events, degraded)))
            })
            .map_err(|e| DesktopAppError::Storage(format!("lmdb init failed: {e:?}")))?
        else {
            return Err(DesktopAppError::Storage("lmdb init aborted".to_string()));
        };
        Ok(Self { env, devices, idempotency, events, degraded })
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

    fn validate_identifier(field: &str, value: &str) -> Result<(), DesktopAppError> {
        if value.trim().is_empty() {
            return Err(DesktopAppError::Validation(format!("{field} must not be empty")));
        }
        if value.contains('\0') {
            return Err(DesktopAppError::Validation(format!(
                "{field} must not contain null bytes"
            )));
        }
        Ok(())
    }

    fn validate_os_platform(os_platform: &str) -> Result<(), DesktopAppError> {
        if !VALID_OS_PLATFORMS.contains(&os_platform) {
            return Err(DesktopAppError::Validation(format!(
                "invalid os_platform '{os_platform}': expected one of {VALID_OS_PLATFORMS:?}"
            )));
        }
        Ok(())
    }

    fn validate_keychain_backend(backend: &str) -> Result<(), DesktopAppError> {
        if !VALID_KEYCHAIN_BACKENDS.contains(&backend) {
            return Err(DesktopAppError::Validation(format!(
                "invalid keychain_backend '{backend}': expected one of {VALID_KEYCHAIN_BACKENDS:?}"
            )));
        }
        Ok(())
    }

    fn validate_watched_folders(folders: &[String]) -> Result<(), DesktopAppError> {
        for folder in folders {
            Self::validate_identifier("watched_folder", folder)?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn compute_state_sha256(
        device_id: &str,
        os_platform: &str,
        keychain_backend: &str,
        air_gapped_mode: bool,
        tls_pinned: bool,
        watched_folders: &[String],
        last_seq: u64,
        applied_op_ids: &[String],
    ) -> String {
        let mut hasher = Sha256::new();
        hasher.update(device_id.as_bytes());
        hasher.update(b"|");
        hasher.update(os_platform.as_bytes());
        hasher.update(b"|");
        hasher.update(keychain_backend.as_bytes());
        hasher.update(b"|");
        hasher.update([u8::from(air_gapped_mode)]);
        hasher.update(b"|");
        hasher.update([u8::from(tls_pinned)]);
        hasher.update(b"|");
        hasher.update(last_seq.to_be_bytes());
        for folder in watched_folders {
            hasher.update(b"|F:");
            hasher.update(folder.as_bytes());
        }
        for op_id in applied_op_ids {
            hasher.update(b"|O:");
            hasher.update(op_id.as_bytes());
        }
        hex::encode(hasher.finalize())
    }

    fn sign_attestation(signing_secret: &[u8], payload: &str) -> Result<String, DesktopAppError> {
        if signing_secret.is_empty() {
            return Err(DesktopAppError::Validation(
                "signing_secret must not be empty".to_string(),
            ));
        }
        let mut mac = HmacSha256::new_from_slice(signing_secret)
            .map_err(|e| DesktopAppError::Validation(format!("hmac init failed: {e}")))?;
        mac.update(payload.as_bytes());
        Ok(hex::encode(mac.finalize().into_bytes()))
    }

    fn build_event(
        tenant_id: &str,
        actor_id: &str,
        subject: &str,
        action: &str,
        data: serde_json::Value,
    ) -> CloudEventEnvelope {
        CloudEventEnvelope {
            specversion: "1.0".to_string(),
            id: Uuid::new_v4().to_string(),
            source: format!("/granola/{FEATURE_ID}"),
            event_type: CLOUDEVENT_TYPE.to_string(),
            subject: subject.to_string(),
            time: format!("{}", Self::now_secs()),
            datacontenttype: "application/json".to_string(),
            tenant_id: tenant_id.to_string(),
            actor_id: actor_id.to_string(),
            contract_id: CONTRACT_ID.to_string(),
            action: action.to_string(),
            data,
        }
    }

    fn append_event(
        &self,
        wtxn: &mut heed::RwTxn<'_>,
        event: &CloudEventEnvelope,
    ) -> Result<(), DesktopAppError> {
        let key = format!("{}\0{:020}\0{}", event.tenant_id, Self::now_secs(), event.id);
        self.events.put(wtxn, &key, event).map_err(|e| DesktopAppError::Storage(e.to_string()))
    }

    pub fn register_device(
        &self,
        tenant_id: &str,
        actor_id: &str,
        idempotency_key: Option<&str>,
        input: CreateDesktopDeviceInput,
    ) -> Result<(DesktopSyncRecord, bool), DesktopAppError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("actor_id", actor_id)?;
        Self::validate_identifier("device_id", &input.device_id)?;
        Self::validate_os_platform(&input.os_platform)?;
        Self::validate_keychain_backend(&input.keychain_backend)?;
        Self::validate_watched_folders(&input.watched_folders)?;

        let mut wtxn = self.env.write_txn().map_err(|e| DesktopAppError::Storage(e.to_string()))?;

        if let Some(idem) = idempotency_key {
            Self::validate_identifier("idempotency_key", idem)?;
            let ikey = Self::tenant_key(tenant_id, idem);
            if let Some(existing_id) = self
                .idempotency
                .get(&wtxn, &ikey)
                .map_err(|e| DesktopAppError::Storage(e.to_string()))?
            {
                let dkey = Self::tenant_key(tenant_id, &existing_id);
                if let Some(existing) = self
                    .devices
                    .get(&wtxn, &dkey)
                    .map_err(|e| DesktopAppError::Storage(e.to_string()))?
                {
                    return Ok((existing, true));
                }
            }
        }

        let now = Self::now_secs();
        let id = Uuid::new_v4().to_string();
        let state_sha256 = Self::compute_state_sha256(
            &input.device_id,
            &input.os_platform,
            &input.keychain_backend,
            input.air_gapped_mode,
            input.tls_pinned,
            &input.watched_folders,
            0,
            &[],
        );

        let record = DesktopSyncRecord {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            device_id: input.device_id,
            os_platform: input.os_platform,
            keychain_backend: input.keychain_backend,
            air_gapped_mode: input.air_gapped_mode,
            tls_pinned: input.tls_pinned,
            sla_met: input.tls_pinned,
            watched_folders: input.watched_folders,
            last_seq: 0,
            applied_op_ids: Vec::new(),
            state_sha256,
            status: "active".to_string(),
            version: 1,
            created_by: actor_id.to_string(),
            updated_by: actor_id.to_string(),
            created_at: now,
            updated_at: now,
        };

        let dkey = Self::tenant_key(tenant_id, &id);
        self.devices
            .put(&mut wtxn, &dkey, &record)
            .map_err(|e| DesktopAppError::Storage(e.to_string()))?;

        if let Some(idem) = idempotency_key {
            let ikey = Self::tenant_key(tenant_id, idem);
            self.idempotency
                .put(&mut wtxn, &ikey, &id)
                .map_err(|e| DesktopAppError::Storage(e.to_string()))?;
        }

        let ev = Self::build_event(
            tenant_id,
            actor_id,
            &id,
            "desktop_device.registered",
            serde_json::json!({
                "device_id": record.device_id,
                "os_platform": record.os_platform,
                "keychain_backend": record.keychain_backend,
                "air_gapped_mode": record.air_gapped_mode,
                "tls_pinned": record.tls_pinned,
                "sla_met": record.sla_met,
                "state_sha256": record.state_sha256,
            }),
        );
        self.append_event(&mut wtxn, &ev)?;
        wtxn.commit().map_err(|e| DesktopAppError::Storage(e.to_string()))?;
        Ok((record, false))
    }

    pub fn get_device(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<DesktopSyncRecord, DesktopAppError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("id", id)?;
        let rtxn = self.env.read_txn().map_err(|e| DesktopAppError::Storage(e.to_string()))?;
        let dkey = Self::tenant_key(tenant_id, id);
        self.devices
            .get(&rtxn, &dkey)
            .map_err(|e| DesktopAppError::Storage(e.to_string()))?
            .ok_or_else(|| DesktopAppError::NotFound(id.to_string()))
    }

    pub fn list_devices(&self, tenant_id: &str) -> Result<Vec<DesktopSyncRecord>, DesktopAppError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        let rtxn = self.env.read_txn().map_err(|e| DesktopAppError::Storage(e.to_string()))?;
        let prefix = Self::tenant_prefix(tenant_id);
        let mut out = Vec::new();
        let iter = self
            .devices
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| DesktopAppError::Storage(e.to_string()))?;
        for item in iter {
            let (_, val) = item.map_err(|e| DesktopAppError::Storage(e.to_string()))?;
            out.push(val);
        }
        Ok(out)
    }

    pub fn update_device(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        input: UpdateDesktopDeviceInput,
    ) -> Result<DesktopSyncRecord, DesktopAppError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("actor_id", actor_id)?;
        Self::validate_identifier("id", id)?;

        let mut wtxn = self.env.write_txn().map_err(|e| DesktopAppError::Storage(e.to_string()))?;
        let dkey = Self::tenant_key(tenant_id, id);
        let mut record = self
            .devices
            .get(&wtxn, &dkey)
            .map_err(|e| DesktopAppError::Storage(e.to_string()))?
            .ok_or_else(|| DesktopAppError::NotFound(id.to_string()))?;

        if record.version != input.expected_version {
            return Err(DesktopAppError::VersionConflict {
                expected: input.expected_version,
                actual: record.version,
            });
        }

        if let Some(air_gapped) = input.air_gapped_mode {
            record.air_gapped_mode = air_gapped;
        }
        if let Some(status) = input.status {
            if !matches!(status.as_str(), "active" | "paused" | "syncing" | "offline" | "revoked") {
                return Err(DesktopAppError::Validation(format!(
                    "invalid desktop device status: {status}"
                )));
            }
            record.status = status;
        }
        if let Some(folders) = input.watched_folders {
            Self::validate_watched_folders(&folders)?;
            record.watched_folders = folders;
        }

        record.state_sha256 = Self::compute_state_sha256(
            &record.device_id,
            &record.os_platform,
            &record.keychain_backend,
            record.air_gapped_mode,
            record.tls_pinned,
            &record.watched_folders,
            record.last_seq,
            &record.applied_op_ids,
        );
        record.version += 1;
        record.updated_by = actor_id.to_string();
        record.updated_at = Self::now_secs();

        self.devices
            .put(&mut wtxn, &dkey, &record)
            .map_err(|e| DesktopAppError::Storage(e.to_string()))?;

        let ev = Self::build_event(
            tenant_id,
            actor_id,
            id,
            "desktop_device.updated",
            serde_json::json!({
                "status": record.status,
                "air_gapped_mode": record.air_gapped_mode,
                "version": record.version,
                "state_sha256": record.state_sha256,
            }),
        );
        self.append_event(&mut wtxn, &ev)?;
        wtxn.commit().map_err(|e| DesktopAppError::Storage(e.to_string()))?;
        Ok(record)
    }

    pub fn delete_device(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
    ) -> Result<(), DesktopAppError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("actor_id", actor_id)?;
        Self::validate_identifier("id", id)?;

        let mut wtxn = self.env.write_txn().map_err(|e| DesktopAppError::Storage(e.to_string()))?;
        let dkey = Self::tenant_key(tenant_id, id);
        let existed = self
            .devices
            .delete(&mut wtxn, &dkey)
            .map_err(|e| DesktopAppError::Storage(e.to_string()))?;
        if !existed {
            return Err(DesktopAppError::NotFound(id.to_string()));
        }

        // Cascade delete idempotency pointers to prevent resurrection.
        let prefix = Self::tenant_prefix(tenant_id);
        let keys_to_remove: Vec<String> = {
            let iter = self
                .idempotency
                .prefix_iter(&wtxn, &prefix)
                .map_err(|e| DesktopAppError::Storage(e.to_string()))?;
            let mut found = Vec::new();
            for item in iter {
                let (k, v) = item.map_err(|e| DesktopAppError::Storage(e.to_string()))?;
                if v == id {
                    found.push(k.to_string());
                }
            }
            found
        };
        for k in keys_to_remove {
            self.idempotency
                .delete(&mut wtxn, &k)
                .map_err(|e| DesktopAppError::Storage(e.to_string()))?;
        }

        let ev = Self::build_event(
            tenant_id,
            actor_id,
            id,
            "desktop_device.deleted",
            serde_json::json!({ "deleted_id": id }),
        );
        self.append_event(&mut wtxn, &ev)?;
        wtxn.commit().map_err(|e| DesktopAppError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn reconcile_delta_sync(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        signing_secret: &[u8],
        input: DeltaSyncInput,
    ) -> Result<DeltaSyncResult, DesktopAppError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("actor_id", actor_id)?;
        Self::validate_identifier("id", id)?;

        if signing_secret.is_empty() {
            return Err(DesktopAppError::Validation(
                "signing_secret must not be empty".to_string(),
            ));
        }
        if input.ops.is_empty() {
            return Err(DesktopAppError::Validation(
                "delta sync ops must not be empty".to_string(),
            ));
        }
        for op in &input.ops {
            Self::validate_identifier("op.op_id", &op.op_id)?;
            Self::validate_identifier("op.doc_path", &op.doc_path)?;
            Self::validate_identifier("op.content_sha256", &op.content_sha256)?;
        }

        let mut wtxn = self.env.write_txn().map_err(|e| DesktopAppError::Storage(e.to_string()))?;
        let dkey = Self::tenant_key(tenant_id, id);
        let mut record = self
            .devices
            .get(&wtxn, &dkey)
            .map_err(|e| DesktopAppError::Storage(e.to_string()))?
            .ok_or_else(|| DesktopAppError::NotFound(id.to_string()))?;

        if record.version != input.expected_version {
            return Err(DesktopAppError::VersionConflict {
                expected: input.expected_version,
                actual: record.version,
            });
        }

        let mut applied_ops = 0usize;
        let mut conflicted_ops = Vec::new();
        let mut current_last_seq = record.last_seq;

        for op in input.ops {
            if op.seq <= current_last_seq {
                conflicted_ops.push(op.op_id);
                continue;
            }
            current_last_seq = op.seq;
            if !record.applied_op_ids.contains(&op.op_id) {
                record.applied_op_ids.push(op.op_id);
            }
            applied_ops += 1;
        }

        record.last_seq = current_last_seq;
        record.state_sha256 = Self::compute_state_sha256(
            &record.device_id,
            &record.os_platform,
            &record.keychain_backend,
            record.air_gapped_mode,
            record.tls_pinned,
            &record.watched_folders,
            record.last_seq,
            &record.applied_op_ids,
        );
        record.version += 1;
        record.updated_by = actor_id.to_string();
        record.updated_at = Self::now_secs();

        let payload = format!(
            "{}|{}|{}|{}|{}|{}",
            tenant_id,
            id,
            applied_ops,
            conflicted_ops.join(","),
            current_last_seq,
            record.state_sha256
        );
        let sync_attestation_hmac = Self::sign_attestation(signing_secret, &payload)?;

        self.devices
            .put(&mut wtxn, &dkey, &record)
            .map_err(|e| DesktopAppError::Storage(e.to_string()))?;

        let ev = Self::build_event(
            tenant_id,
            actor_id,
            id,
            "desktop_device.delta_synced",
            serde_json::json!({
                "applied_ops": applied_ops,
                "conflicted_ops": conflicted_ops,
                "new_last_seq": current_last_seq,
                "state_sha256": record.state_sha256,
                "version": record.version,
            }),
        );
        self.append_event(&mut wtxn, &ev)?;
        wtxn.commit().map_err(|e| DesktopAppError::Storage(e.to_string()))?;

        Ok(DeltaSyncResult {
            record_id: id.to_string(),
            applied_ops,
            conflicted_ops,
            new_last_seq: current_last_seq,
            sync_attestation_hmac,
            new_version: record.version,
        })
    }

    pub fn set_degraded_mode(
        &self,
        tenant_id: &str,
        actor_id: &str,
        enabled: bool,
    ) -> Result<bool, DesktopAppError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("actor_id", actor_id)?;
        let mut wtxn = self.env.write_txn().map_err(|e| DesktopAppError::Storage(e.to_string()))?;
        self.degraded
            .put(&mut wtxn, tenant_id, &enabled)
            .map_err(|e| DesktopAppError::Storage(e.to_string()))?;
        let ev = Self::build_event(
            tenant_id,
            actor_id,
            tenant_id,
            "tenant.degraded_mode_updated",
            serde_json::json!({ "degraded": enabled }),
        );
        self.append_event(&mut wtxn, &ev)?;
        wtxn.commit().map_err(|e| DesktopAppError::Storage(e.to_string()))?;
        Ok(enabled)
    }

    pub fn is_degraded(&self, tenant_id: &str) -> Result<bool, DesktopAppError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        let rtxn = self.env.read_txn().map_err(|e| DesktopAppError::Storage(e.to_string()))?;
        Ok(self
            .degraded
            .get(&rtxn, tenant_id)
            .map_err(|e| DesktopAppError::Storage(e.to_string()))?
            .unwrap_or(false))
    }

    pub fn list_events(&self, tenant_id: &str) -> Result<Vec<CloudEventEnvelope>, DesktopAppError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        let rtxn = self.env.read_txn().map_err(|e| DesktopAppError::Storage(e.to_string()))?;
        let prefix = Self::tenant_prefix(tenant_id);
        let mut out = Vec::new();
        let iter = self
            .events
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| DesktopAppError::Storage(e.to_string()))?;
        for item in iter {
            let (_, ev) = item.map_err(|e| DesktopAppError::Storage(e.to_string()))?;
            out.push(ev);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn sample_input(os_platform: &str, keychain_backend: &str) -> CreateDesktopDeviceInput {
        CreateDesktopDeviceInput {
            device_id: "mbp-16-m4".to_string(),
            os_platform: os_platform.to_string(),
            keychain_backend: keychain_backend.to_string(),
            air_gapped_mode: false,
            tls_pinned: true,
            watched_folders: vec!["/Users/alice/Notes".to_string()],
        }
    }

    fn sample_op(op_id: &str, seq: u64) -> DeltaOp {
        DeltaOp {
            op_id: op_id.to_string(),
            doc_path: format!("/notes/{op_id}.md"),
            seq,
            content_sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                .to_string(),
        }
    }

    #[test]
    fn constants_match_feature_spec() {
        assert_eq!(FEATURE_ID, "R24-F39");
        assert_eq!(CONTRACT_ID, "contracts.desktop.shell.v1");
        assert_eq!(CLOUDEVENT_TYPE, "com.strataiq.r24.standalone_desktop_application.v1");
        assert_eq!(TABLE_NAME, "granola_desktop_sync_state_f39");
    }

    #[test]
    fn register_get_list_update_device_crud() {
        let dir = tempdir().expect("tempdir");
        let store = DesktopAppStore::open(dir.path()).expect("open");

        let (rec, replayed) = store
            .register_device("t1", "alice", None, sample_input("macos", "apple_keychain"))
            .expect("register");
        assert!(!replayed);
        assert_eq!(rec.version, 1);
        assert_eq!(rec.status, "active");
        assert!(rec.tls_pinned);
        assert!(rec.sla_met);
        assert_eq!(rec.last_seq, 0);
        assert!(!rec.state_sha256.is_empty());

        let fetched = store.get_device("t1", &rec.id).expect("get");
        assert_eq!(fetched, rec);

        let all = store.list_devices("t1").expect("list");
        assert_eq!(all.len(), 1);

        let updated = store
            .update_device(
                "t1",
                "bob",
                &rec.id,
                UpdateDesktopDeviceInput {
                    expected_version: 1,
                    air_gapped_mode: Some(true),
                    status: Some("paused".to_string()),
                    watched_folders: Some(vec!["/Users/alice/Vault".to_string()]),
                },
            )
            .expect("update");
        assert_eq!(updated.version, 2);
        assert!(updated.air_gapped_mode);
        assert_eq!(updated.status, "paused");
        assert_eq!(updated.watched_folders, vec!["/Users/alice/Vault".to_string()]);
        assert_eq!(updated.updated_by, "bob");
        assert_ne!(updated.state_sha256, rec.state_sha256);
    }

    #[test]
    fn rejects_invalid_os_platform() {
        let dir = tempdir().expect("tempdir");
        let store = DesktopAppStore::open(dir.path()).expect("open");

        let err = store
            .register_device("t1", "alice", None, sample_input("freebsd", "libsecret"))
            .expect_err("invalid os");
        assert!(matches!(err, DesktopAppError::Validation(_)));
    }

    #[test]
    fn rejects_invalid_keychain_backend() {
        let dir = tempdir().expect("tempdir");
        let store = DesktopAppStore::open(dir.path()).expect("open");

        let err = store
            .register_device("t1", "alice", None, sample_input("linux", "plaintext_file"))
            .expect_err("invalid keychain");
        assert!(matches!(err, DesktopAppError::Validation(_)));
    }

    #[test]
    fn rejects_empty_watched_folder_and_null_bytes() {
        let dir = tempdir().expect("tempdir");
        let store = DesktopAppStore::open(dir.path()).expect("open");

        let mut bad = sample_input("windows", "windows_credential_manager");
        bad.watched_folders = vec!["   ".to_string()];
        let err = store.register_device("t1", "alice", None, bad).expect_err("empty folder");
        assert!(matches!(err, DesktopAppError::Validation(_)));

        let mut bad_null = sample_input("linux", "libsecret");
        bad_null.device_id = "bad\0id".to_string();
        let err = store.register_device("t1", "alice", None, bad_null).expect_err("null byte");
        assert!(matches!(err, DesktopAppError::Validation(_)));
    }

    #[test]
    fn delta_sync_applies_newer_ops_flags_stale_conflicts_and_signs_hmac() {
        let dir = tempdir().expect("tempdir");
        let store = DesktopAppStore::open(dir.path()).expect("open");
        let secret = b"desktop-sync-hmac-secret";

        let (rec, _) = store
            .register_device("t1", "alice", None, sample_input("macos", "apple_keychain"))
            .expect("register");

        let res1 = store
            .reconcile_delta_sync(
                "t1",
                "alice",
                &rec.id,
                secret,
                DeltaSyncInput {
                    expected_version: 1,
                    ops: vec![sample_op("op-1", 1), sample_op("op-2", 3), sample_op("op-stale", 2)],
                },
            )
            .expect("first sync");
        assert_eq!(res1.record_id, rec.id);
        assert_eq!(res1.applied_ops, 2);
        assert_eq!(res1.conflicted_ops, vec!["op-stale".to_string()]);
        assert_eq!(res1.new_last_seq, 3);
        assert_eq!(res1.new_version, 2);
        assert_eq!(res1.sync_attestation_hmac.len(), 64);

        let after1 = store.get_device("t1", &rec.id).expect("get after first sync");
        assert_eq!(after1.last_seq, 3);
        assert_eq!(after1.applied_op_ids, vec!["op-1".to_string(), "op-2".to_string()]);

        let res2 = store
            .reconcile_delta_sync(
                "t1",
                "alice",
                &rec.id,
                secret,
                DeltaSyncInput {
                    expected_version: 2,
                    ops: vec![sample_op("op-dup", 3), sample_op("op-4", 4)],
                },
            )
            .expect("second sync");
        assert_eq!(res2.applied_ops, 1);
        assert_eq!(res2.conflicted_ops, vec!["op-dup".to_string()]);
        assert_eq!(res2.new_last_seq, 4);
        assert_eq!(res2.new_version, 3);
        assert_ne!(res2.sync_attestation_hmac, res1.sync_attestation_hmac);
    }

    #[test]
    fn delta_sync_validates_empty_ops_and_empty_secret() {
        let dir = tempdir().expect("tempdir");
        let store = DesktopAppStore::open(dir.path()).expect("open");

        let (rec, _) = store
            .register_device("t1", "alice", None, sample_input("linux", "libsecret"))
            .expect("register");

        let err_ops = store
            .reconcile_delta_sync(
                "t1",
                "alice",
                &rec.id,
                b"secret",
                DeltaSyncInput { expected_version: 1, ops: vec![] },
            )
            .expect_err("empty ops");
        assert!(matches!(err_ops, DesktopAppError::Validation(_)));

        let err_secret = store
            .reconcile_delta_sync(
                "t1",
                "alice",
                &rec.id,
                b"",
                DeltaSyncInput { expected_version: 1, ops: vec![sample_op("op-1", 1)] },
            )
            .expect_err("empty secret");
        assert!(matches!(err_secret, DesktopAppError::Validation(_)));
    }

    #[test]
    fn air_gapped_mode_and_tls_pinned_sla_tracking() {
        let dir = tempdir().expect("tempdir");
        let store = DesktopAppStore::open(dir.path()).expect("open");

        let input = CreateDesktopDeviceInput {
            device_id: "win-airgap-01".to_string(),
            os_platform: "windows".to_string(),
            keychain_backend: "windows_credential_manager".to_string(),
            air_gapped_mode: true,
            tls_pinned: false,
            watched_folders: vec!["C:\\Docs".to_string()],
        };
        let (rec, _) = store.register_device("t1", "alice", None, input).expect("register");
        assert!(rec.air_gapped_mode);
        assert!(!rec.tls_pinned);
        assert!(!rec.sla_met);
    }

    #[test]
    fn idempotency_deduplicates_register_device() {
        let dir = tempdir().expect("tempdir");
        let store = DesktopAppStore::open(dir.path()).expect("open");

        let (r1, replayed1) = store
            .register_device("t1", "alice", Some("idem-1"), sample_input("macos", "apple_keychain"))
            .expect("first register");
        let (r2, replayed2) = store
            .register_device("t1", "alice", Some("idem-1"), sample_input("macos", "apple_keychain"))
            .expect("second register");

        assert!(!replayed1);
        assert!(replayed2);
        assert_eq!(r1.id, r2.id);
        assert_eq!(store.list_devices("t1").expect("list").len(), 1);
    }

    #[test]
    fn optimistic_lock_conflict_on_update_and_delta_sync() {
        let dir = tempdir().expect("tempdir");
        let store = DesktopAppStore::open(dir.path()).expect("open");

        let (rec, _) = store
            .register_device("t1", "alice", None, sample_input("linux", "libsecret"))
            .expect("register");

        let err_update = store
            .update_device(
                "t1",
                "alice",
                &rec.id,
                UpdateDesktopDeviceInput {
                    expected_version: 99,
                    air_gapped_mode: Some(true),
                    status: None,
                    watched_folders: None,
                },
            )
            .expect_err("version conflict update");
        assert!(matches!(err_update, DesktopAppError::VersionConflict { expected: 99, actual: 1 }));

        let err_sync = store
            .reconcile_delta_sync(
                "t1",
                "alice",
                &rec.id,
                b"secret",
                DeltaSyncInput { expected_version: 5, ops: vec![sample_op("op-1", 1)] },
            )
            .expect_err("version conflict sync");
        assert!(matches!(err_sync, DesktopAppError::VersionConflict { expected: 5, actual: 1 }));
    }

    #[test]
    fn cross_tenant_isolation_for_devices_and_events() {
        let dir = tempdir().expect("tempdir");
        let store = DesktopAppStore::open(dir.path()).expect("open");

        let (r1, _) = store
            .register_device("tenant-a", "alice", None, sample_input("macos", "apple_keychain"))
            .expect("register a");
        let (_r2, _) = store
            .register_device("tenant-b", "bob", None, sample_input("linux", "libsecret"))
            .expect("register b");

        let err = store.get_device("tenant-b", &r1.id).expect_err("cross-tenant get");
        assert!(matches!(err, DesktopAppError::NotFound(_)));
        assert_eq!(store.list_devices("tenant-a").expect("list a").len(), 1);
        assert_eq!(store.list_devices("tenant-b").expect("list b").len(), 1);
        assert_eq!(store.list_events("tenant-a").expect("events a").len(), 1);
        assert_eq!(store.list_events("tenant-b").expect("events b").len(), 1);
    }

    #[test]
    fn cascading_delete_prevents_resurrection_and_preserves_events() {
        let dir = tempdir().expect("tempdir");
        let store = DesktopAppStore::open(dir.path()).expect("open");

        let (r1, _) = store
            .register_device(
                "t1",
                "alice",
                Some("idem-del"),
                sample_input("macos", "apple_keychain"),
            )
            .expect("register");
        store.delete_device("t1", "alice", &r1.id).expect("delete");

        assert!(matches!(
            store.get_device("t1", &r1.id).expect_err("deleted get"),
            DesktopAppError::NotFound(_)
        ));

        let (r2, replayed) = store
            .register_device(
                "t1",
                "alice",
                Some("idem-del"),
                sample_input("macos", "apple_keychain"),
            )
            .expect("re-register with same key");
        assert!(!replayed);
        assert_ne!(r1.id, r2.id);

        let events = store.list_events("t1").expect("events");
        let actions: Vec<&str> = events.iter().map(|e| e.action.as_str()).collect();
        assert!(actions.contains(&"desktop_device.registered"));
        assert!(actions.contains(&"desktop_device.deleted"));
        assert_eq!(events.len(), 3);
    }

    #[test]
    fn per_tenant_degraded_mode_isolation() {
        let dir = tempdir().expect("tempdir");
        let store = DesktopAppStore::open(dir.path()).expect("open");

        assert!(!store.is_degraded("t1").expect("default t1"));
        assert!(!store.is_degraded("t2").expect("default t2"));

        assert!(store.set_degraded_mode("t1", "ops", true).expect("enable t1"));
        assert!(store.is_degraded("t1").expect("t1 degraded"));
        assert!(!store.is_degraded("t2").expect("t2 unaffected"));

        assert!(!store.set_degraded_mode("t1", "ops", false).expect("disable t1"));
        assert!(!store.is_degraded("t1").expect("t1 recovered"));
        assert_eq!(store.list_events("t1").expect("events t1").len(), 2);
    }
}
