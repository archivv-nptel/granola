//! R24-F73: Incremental Snapshots & Point-in-Time Recovery.
//!
//! Tenant-scoped ACID LMDB-backed store for backup policies, incremental
//! snapshot chains with Kahn DAG cycle validation, SHA-256 manifest digests,
//! PITR restore planning with RTO SLA checks, degraded-mode controls, and
//! CloudEvents 1.0 audit emission.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use heed::{types::Str, CommitOrAbort, Database, Env, EnvOpenOptions, WithoutTls};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

const DB_POLICIES: &str = "policies";
const DB_SNAPSHOTS: &str = "snapshots";
const DB_IDEMPOTENCY: &str = "idempotency";
const DB_DEGRADED: &str = "degraded";
const DB_EVENTS: &str = "events";
const DB_META: &str = "meta";

const META_SCHEMA_VERSION_KEY: &str = "schema_version";
const SCHEMA_VERSION: &str = "v1";
const CLOUD_EVENT_SOURCE: &str = "granola-pitr-snapshots";
const BYTES_PER_MBIT: u64 = 125_000;

#[derive(Debug, Error)]
pub enum PitrError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("cycle detected: {0}")]
    CycleDetected(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("version conflict: expected {expected}, actual {actual}")]
    VersionConflict { expected: u64, actual: u64 },
    #[error("degraded mode: {0}")]
    DegradedMode(String),
    #[error("storage error: {0}")]
    Storage(String),
    #[error("serialization error: {0}")]
    Serialization(String),
}

impl From<heed::Error> for PitrError {
    fn from(err: heed::Error) -> Self {
        Self::Storage(err.to_string())
    }
}

impl From<serde_json::Error> for PitrError {
    fn from(err: serde_json::Error) -> Self {
        Self::Serialization(err.to_string())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupPolicy {
    pub id: String,
    pub tenant_id: String,
    pub name: String,
    pub storage_target: String,
    pub rpo_seconds: u64,
    pub rto_seconds: u64,
    pub upload_throttle_mbps: u32,
    pub encryption_key_id: String,
    pub retention_days: u32,
    pub version: u64,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateBackupPolicyRequest {
    pub name: String,
    pub storage_target: String,
    pub rpo_seconds: u64,
    pub rto_seconds: u64,
    pub upload_throttle_mbps: u32,
    pub encryption_key_id: String,
    pub retention_days: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpdateBackupPolicyRequest {
    pub expected_version: u64,
    pub name: Option<String>,
    pub storage_target: Option<String>,
    pub rpo_seconds: Option<u64>,
    pub rto_seconds: Option<u64>,
    pub upload_throttle_mbps: Option<u32>,
    pub encryption_key_id: Option<String>,
    pub retention_days: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotRecord {
    pub id: String,
    pub tenant_id: String,
    pub policy_id: String,
    pub parent_snapshot_id: Option<String>,
    pub lsn: u64,
    pub size_bytes: u64,
    pub changed_pages: u64,
    pub sha256_manifest: String,
    pub encrypted: bool,
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateSnapshotRequest {
    pub policy_id: String,
    pub parent_snapshot_id: Option<String>,
    pub lsn: u64,
    pub size_bytes: u64,
    pub changed_pages: u64,
    pub page_digests: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestorePlanRequest {
    pub policy_id: String,
    pub target_lsn: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestorePlan {
    pub policy_id: String,
    pub target_lsn: u64,
    pub replay_chain: Vec<SnapshotRecord>,
    pub total_restore_bytes: u64,
    pub estimated_rto_seconds: u64,
    pub within_rto_sla: bool,
    pub integrity_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CloudEventRecord {
    pub specversion: String,
    pub id: String,
    pub source: String,
    pub event_type: String,
    pub tenant_id: String,
    pub subject: String,
    pub time_ms: u64,
    pub data: serde_json::Value,
}

pub struct PitrSnapshotStore {
    env: Env<WithoutTls>,
    policies: Database<'static, Str, Str>,
    snapshots: Database<'static, Str, Str>,
    idempotency: Database<'static, Str, Str>,
    degraded: Database<'static, Str, Str>,
    events: Database<'static, Str, Str>,
    #[allow(dead_code)]
    meta: Database<'static, Str, Str>,
}

impl PitrSnapshotStore {
    pub fn open(path: &Path) -> Result<Self, PitrError> {
        std::fs::create_dir_all(path)
            .map_err(|err| PitrError::Storage(format!("create dir failed: {err}")))?;

        let env = unsafe {
            EnvOpenOptions::new()
                .read_txn_without_tls()
                .map_size(64 * 1024 * 1024)
                .max_dbs(8)
                .open(path)?
        };

        let wtxn = env.write_txn()?;
        let CommitOrAbort::Commit((policies, snapshots, idempotency, degraded, events, meta)) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, heed::Error> {
                let policies = dbo.create_database(wtxn, Some(DB_POLICIES))?;
                let snapshots = dbo.create_database(wtxn, Some(DB_SNAPSHOTS))?;
                let idempotency = dbo.create_database(wtxn, Some(DB_IDEMPOTENCY))?;
                let degraded = dbo.create_database(wtxn, Some(DB_DEGRADED))?;
                let events = dbo.create_database(wtxn, Some(DB_EVENTS))?;
                let meta = dbo.create_database(wtxn, Some(DB_META))?;
                Ok(CommitOrAbort::<_, ()>::Commit((
                    policies,
                    snapshots,
                    idempotency,
                    degraded,
                    events,
                    meta,
                )))
            })?
        else {
            return Err(PitrError::Storage("aborted db init".into()));
        };

        let mut meta_txn = env.write_txn()?;
        match meta.get(&meta_txn, META_SCHEMA_VERSION_KEY)? {
            Some(existing) if existing != SCHEMA_VERSION => {
                return Err(PitrError::Storage(format!(
                    "unsupported schema version '{existing}', expected '{SCHEMA_VERSION}'"
                )));
            }
            Some(_) => {}
            None => {
                meta.put(&mut meta_txn, META_SCHEMA_VERSION_KEY, SCHEMA_VERSION)?;
            }
        }
        meta_txn.commit()?;

        Ok(Self { env, policies, snapshots, idempotency, degraded, events, meta })
    }

    pub fn create_policy(
        &self,
        tenant_id: &str,
        actor: &str,
        idempotency_key: Option<&str>,
        req: CreateBackupPolicyRequest,
    ) -> Result<(BackupPolicy, bool), PitrError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("actor", actor)?;
        validate_non_empty("name", &req.name)?;
        validate_storage_target(&req.storage_target)?;
        validate_positive_u64("rpo_seconds", req.rpo_seconds)?;
        validate_positive_u64("rto_seconds", req.rto_seconds)?;
        validate_positive_u32("upload_throttle_mbps", req.upload_throttle_mbps)?;
        validate_non_empty("encryption_key_id", &req.encryption_key_id)?;
        validate_positive_u32("retention_days", req.retention_days)?;

        let mut wtxn = self.env.write_txn()?;

        if let Some(idem_key) = idempotency_key {
            validate_non_empty("idempotency_key", idem_key)?;
            let idem_composite = composite_key(tenant_id, idem_key);
            if let Some(existing_id) = self.idempotency.get(&wtxn, &idem_composite)? {
                let policy_key = composite_key(tenant_id, existing_id);
                if let Some(raw) = self.policies.get(&wtxn, &policy_key)? {
                    let existing: BackupPolicy = serde_json::from_str(raw)?;
                    return Ok((existing, false));
                }
            }
        }

        let now = now_ms();
        let id = Uuid::new_v4().to_string();
        let policy = BackupPolicy {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            name: req.name,
            storage_target: req.storage_target,
            rpo_seconds: req.rpo_seconds,
            rto_seconds: req.rto_seconds,
            upload_throttle_mbps: req.upload_throttle_mbps,
            encryption_key_id: req.encryption_key_id,
            retention_days: req.retention_days,
            version: 1,
            created_at_ms: now,
            updated_at_ms: now,
        };

        let policy_key = composite_key(tenant_id, &id);
        let serialized = serde_json::to_string(&policy)?;
        self.policies.put(&mut wtxn, &policy_key, &serialized)?;

        if let Some(idem_key) = idempotency_key {
            let idem_composite = composite_key(tenant_id, idem_key);
            self.idempotency.put(&mut wtxn, &idem_composite, &id)?;
        }

        self.put_event(
            &mut wtxn,
            tenant_id,
            "granola.pitr.policy.created",
            &id,
            now,
            serde_json::json!({
                "actor": actor,
                "policy_id": id,
                "storage_target": policy.storage_target,
                "version": policy.version,
            }),
        )?;

        wtxn.commit()?;
        Ok((policy, true))
    }

    pub fn list_policies(&self, tenant_id: &str) -> Result<Vec<BackupPolicy>, PitrError> {
        validate_non_empty("tenant_id", tenant_id)?;
        let prefix = tenant_prefix(tenant_id);
        let rtxn = self.env.read_txn()?;
        let mut out = Vec::new();
        for item in self.policies.prefix_iter(&rtxn, &prefix)? {
            let (_key, val) = item?;
            let policy: BackupPolicy = serde_json::from_str(val)?;
            out.push(policy);
        }
        out.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(out)
    }

    pub fn get_policy(&self, tenant_id: &str, id: &str) -> Result<BackupPolicy, PitrError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("id", id)?;
        let key = composite_key(tenant_id, id);
        let rtxn = self.env.read_txn()?;
        let Some(raw) = self.policies.get(&rtxn, &key)? else {
            return Err(PitrError::NotFound(format!(
                "backup policy '{id}' not found for tenant '{tenant_id}'"
            )));
        };
        Ok(serde_json::from_str(raw)?)
    }

    pub fn update_policy(
        &self,
        tenant_id: &str,
        actor: &str,
        id: &str,
        req: UpdateBackupPolicyRequest,
    ) -> Result<BackupPolicy, PitrError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("actor", actor)?;
        validate_non_empty("id", id)?;

        if let Some(ref name) = req.name {
            validate_non_empty("name", name)?;
        }
        if let Some(ref storage_target) = req.storage_target {
            validate_storage_target(storage_target)?;
        }
        if let Some(rpo_seconds) = req.rpo_seconds {
            validate_positive_u64("rpo_seconds", rpo_seconds)?;
        }
        if let Some(rto_seconds) = req.rto_seconds {
            validate_positive_u64("rto_seconds", rto_seconds)?;
        }
        if let Some(upload_throttle_mbps) = req.upload_throttle_mbps {
            validate_positive_u32("upload_throttle_mbps", upload_throttle_mbps)?;
        }
        if let Some(ref encryption_key_id) = req.encryption_key_id {
            validate_non_empty("encryption_key_id", encryption_key_id)?;
        }
        if let Some(retention_days) = req.retention_days {
            validate_positive_u32("retention_days", retention_days)?;
        }

        let key = composite_key(tenant_id, id);
        let mut wtxn = self.env.write_txn()?;

        let Some(raw) = self.policies.get(&wtxn, &key)? else {
            return Err(PitrError::NotFound(format!(
                "backup policy '{id}' not found for tenant '{tenant_id}'"
            )));
        };

        let mut policy: BackupPolicy = serde_json::from_str(raw)?;
        if policy.version != req.expected_version {
            return Err(PitrError::VersionConflict {
                expected: req.expected_version,
                actual: policy.version,
            });
        }

        if let Some(name) = req.name {
            policy.name = name;
        }
        if let Some(storage_target) = req.storage_target {
            policy.storage_target = storage_target;
        }
        if let Some(rpo_seconds) = req.rpo_seconds {
            policy.rpo_seconds = rpo_seconds;
        }
        if let Some(rto_seconds) = req.rto_seconds {
            policy.rto_seconds = rto_seconds;
        }
        if let Some(upload_throttle_mbps) = req.upload_throttle_mbps {
            policy.upload_throttle_mbps = upload_throttle_mbps;
        }
        if let Some(encryption_key_id) = req.encryption_key_id {
            policy.encryption_key_id = encryption_key_id;
        }
        if let Some(retention_days) = req.retention_days {
            policy.retention_days = retention_days;
        }

        let now = now_ms();
        policy.version += 1;
        policy.updated_at_ms = now;

        let serialized = serde_json::to_string(&policy)?;
        self.policies.put(&mut wtxn, &key, &serialized)?;

        self.put_event(
            &mut wtxn,
            tenant_id,
            "granola.pitr.policy.updated",
            id,
            now,
            serde_json::json!({
                "actor": actor,
                "policy_id": id,
                "version": policy.version,
            }),
        )?;

        wtxn.commit()?;
        Ok(policy)
    }

    pub fn delete_policy(&self, tenant_id: &str, actor: &str, id: &str) -> Result<bool, PitrError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("actor", actor)?;
        validate_non_empty("id", id)?;

        let key = composite_key(tenant_id, id);
        let mut wtxn = self.env.write_txn()?;

        if self.policies.get(&wtxn, &key)?.is_none() {
            return Ok(false);
        }

        self.policies.delete(&mut wtxn, &key)?;

        let prefix = tenant_prefix(tenant_id);
        let mut snapshot_keys_to_delete = Vec::new();
        for item in self.snapshots.prefix_iter(&wtxn, &prefix)? {
            let (k, v) = item?;
            let snap: SnapshotRecord = serde_json::from_str(v)?;
            if snap.policy_id == id {
                snapshot_keys_to_delete.push(k.to_string());
            }
        }
        let deleted_snapshots = snapshot_keys_to_delete.len();
        for k in snapshot_keys_to_delete {
            self.snapshots.delete(&mut wtxn, &k)?;
        }

        let mut idem_keys_to_delete = Vec::new();
        for item in self.idempotency.prefix_iter(&wtxn, &prefix)? {
            let (k, v) = item?;
            if v == id {
                idem_keys_to_delete.push(k.to_string());
            }
        }
        for k in idem_keys_to_delete {
            self.idempotency.delete(&mut wtxn, &k)?;
        }

        let now = now_ms();
        self.put_event(
            &mut wtxn,
            tenant_id,
            "granola.pitr.policy.deleted",
            id,
            now,
            serde_json::json!({
                "actor": actor,
                "policy_id": id,
                "deleted_snapshots": deleted_snapshots,
            }),
        )?;

        wtxn.commit()?;
        Ok(true)
    }

    pub fn record_snapshot(
        &self,
        tenant_id: &str,
        actor: &str,
        req: CreateSnapshotRequest,
    ) -> Result<SnapshotRecord, PitrError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("actor", actor)?;
        validate_non_empty("policy_id", &req.policy_id)?;
        if let Some(ref parent_id) = req.parent_snapshot_id {
            validate_non_empty("parent_snapshot_id", parent_id)?;
        }

        let mut wtxn = self.env.write_txn()?;

        if is_degraded_in_txn(&self.degraded, &wtxn, tenant_id)? {
            return Err(PitrError::DegradedMode(format!(
                "PITR snapshot store is in degraded mode for tenant '{tenant_id}'"
            )));
        }

        let policy_key = composite_key(tenant_id, &req.policy_id);
        let Some(raw_policy) = self.policies.get(&wtxn, &policy_key)? else {
            return Err(PitrError::NotFound(format!(
                "backup policy '{}' not found for tenant '{tenant_id}'",
                req.policy_id
            )));
        };
        let policy: BackupPolicy = serde_json::from_str(raw_policy)?;

        let mut existing_snapshots =
            self.load_policy_snapshots_in_txn(&wtxn, tenant_id, &req.policy_id)?;

        if let Some(ref parent_id) = req.parent_snapshot_id {
            let Some(parent) = existing_snapshots.iter().find(|s| &s.id == parent_id) else {
                return Err(PitrError::NotFound(format!(
                    "parent snapshot '{parent_id}' not found for policy '{}'",
                    req.policy_id
                )));
            };
            if parent.lsn >= req.lsn {
                return Err(PitrError::Validation(format!(
                    "snapshot lsn ({}) must be strictly greater than parent snapshot lsn ({})",
                    req.lsn, parent.lsn
                )));
            }
        }

        let id = Uuid::new_v4().to_string();
        let sha256_manifest = compute_snapshot_manifest(&req.policy_id, req.lsn, &req.page_digests);
        let now = now_ms();

        let record = SnapshotRecord {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            policy_id: req.policy_id,
            parent_snapshot_id: req.parent_snapshot_id,
            lsn: req.lsn,
            size_bytes: req.size_bytes,
            changed_pages: req.changed_pages,
            sha256_manifest,
            encrypted: !policy.encryption_key_id.trim().is_empty(),
            created_at_ms: now,
        };

        existing_snapshots.push(record.clone());
        validate_snapshot_dag(&existing_snapshots)?;

        let snap_key = composite_key(tenant_id, &id);
        let serialized = serde_json::to_string(&record)?;
        self.snapshots.put(&mut wtxn, &snap_key, &serialized)?;

        self.put_event(
            &mut wtxn,
            tenant_id,
            "granola.pitr.snapshot.recorded",
            &id,
            now,
            serde_json::json!({
                "actor": actor,
                "snapshot_id": id,
                "policy_id": record.policy_id,
                "parent_snapshot_id": record.parent_snapshot_id,
                "lsn": record.lsn,
                "sha256_manifest": record.sha256_manifest,
            }),
        )?;

        wtxn.commit()?;
        Ok(record)
    }

    pub fn list_snapshots(
        &self,
        tenant_id: &str,
        policy_id: &str,
    ) -> Result<Vec<SnapshotRecord>, PitrError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("policy_id", policy_id)?;
        let rtxn = self.env.read_txn()?;
        let mut out = self.load_policy_snapshots_in_txn(&rtxn, tenant_id, policy_id)?;
        out.sort_by(|a, b| a.lsn.cmp(&b.lsn).then_with(|| a.id.cmp(&b.id)));
        Ok(out)
    }

    pub fn plan_pitr_restore(
        &self,
        tenant_id: &str,
        actor: &str,
        req: RestorePlanRequest,
    ) -> Result<RestorePlan, PitrError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("actor", actor)?;
        validate_non_empty("policy_id", &req.policy_id)?;

        let mut wtxn = self.env.write_txn()?;

        let policy_key = composite_key(tenant_id, &req.policy_id);
        let Some(raw_policy) = self.policies.get(&wtxn, &policy_key)? else {
            return Err(PitrError::NotFound(format!(
                "backup policy '{}' not found for tenant '{tenant_id}'",
                req.policy_id
            )));
        };
        let policy: BackupPolicy = serde_json::from_str(raw_policy)?;

        let snapshots = self.load_policy_snapshots_in_txn(&wtxn, tenant_id, &req.policy_id)?;
        let Some(target) = snapshots.iter().filter(|s| s.lsn <= req.target_lsn).max_by(|a, b| {
            a.lsn
                .cmp(&b.lsn)
                .then_with(|| a.created_at_ms.cmp(&b.created_at_ms))
                .then_with(|| a.id.cmp(&b.id))
        }) else {
            return Err(PitrError::NotFound(format!(
                "no snapshot found at or before lsn {} for policy '{}'",
                req.target_lsn, req.policy_id
            )));
        };

        let by_id: HashMap<&str, &SnapshotRecord> =
            snapshots.iter().map(|s| (s.id.as_str(), s)).collect();

        let mut replay_chain = Vec::new();
        let mut visited = HashSet::new();
        let mut current_opt = Some(target);

        while let Some(current) = current_opt {
            if !visited.insert(current.id.as_str()) {
                return Err(PitrError::CycleDetected(format!(
                    "cycle detected while tracing restore chain at snapshot '{}'",
                    current.id
                )));
            }
            replay_chain.push(current.clone());
            current_opt = match current.parent_snapshot_id {
                Some(ref parent_id) => {
                    let Some(parent) = by_id.get(parent_id.as_str()).copied() else {
                        return Err(PitrError::NotFound(format!(
                            "missing parent snapshot '{parent_id}' referenced by '{}'",
                            current.id
                        )));
                    };
                    Some(parent)
                }
                None => None,
            };
        }

        replay_chain.reverse();

        let total_restore_bytes =
            replay_chain.iter().fold(0u64, |acc, s| acc.saturating_add(s.size_bytes));
        let bytes_per_second =
            u64::from(policy.upload_throttle_mbps).saturating_mul(BYTES_PER_MBIT);
        let estimated_rto_seconds = if bytes_per_second == 0 {
            u64::MAX
        } else {
            total_restore_bytes.div_ceil(bytes_per_second)
        };
        let within_rto_sla = estimated_rto_seconds <= policy.rto_seconds;
        let integrity_sha256 =
            compute_restore_plan_integrity(&req.policy_id, req.target_lsn, &replay_chain);

        let now = now_ms();
        self.put_event(
            &mut wtxn,
            tenant_id,
            "granola.pitr.restore.planned",
            &req.policy_id,
            now,
            serde_json::json!({
                "actor": actor,
                "policy_id": req.policy_id,
                "target_lsn": req.target_lsn,
                "chain_len": replay_chain.len(),
                "total_restore_bytes": total_restore_bytes,
                "estimated_rto_seconds": estimated_rto_seconds,
                "within_rto_sla": within_rto_sla,
                "integrity_sha256": integrity_sha256,
            }),
        )?;

        wtxn.commit()?;

        Ok(RestorePlan {
            policy_id: req.policy_id,
            target_lsn: req.target_lsn,
            replay_chain,
            total_restore_bytes,
            estimated_rto_seconds,
            within_rto_sla,
            integrity_sha256,
        })
    }

    pub fn set_degraded_mode(
        &self,
        tenant_id: &str,
        actor: &str,
        enabled: bool,
    ) -> Result<bool, PitrError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("actor", actor)?;

        let mut wtxn = self.env.write_txn()?;
        let val = if enabled { "true" } else { "false" };
        self.degraded.put(&mut wtxn, tenant_id, val)?;

        let now = now_ms();
        self.put_event(
            &mut wtxn,
            tenant_id,
            "granola.pitr.degraded.updated",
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

    pub fn is_degraded(&self, tenant_id: &str) -> Result<bool, PitrError> {
        validate_non_empty("tenant_id", tenant_id)?;
        let rtxn = self.env.read_txn()?;
        is_degraded_in_txn(&self.degraded, &rtxn, tenant_id)
    }

    pub fn list_events(&self, tenant_id: &str) -> Result<Vec<CloudEventRecord>, PitrError> {
        validate_non_empty("tenant_id", tenant_id)?;
        let prefix = tenant_prefix(tenant_id);
        let rtxn = self.env.read_txn()?;
        let mut out = Vec::new();
        for item in self.events.prefix_iter(&rtxn, &prefix)? {
            let (_key, val) = item?;
            let event: CloudEventRecord = serde_json::from_str(val)?;
            out.push(event);
        }
        Ok(out)
    }

    fn load_policy_snapshots_in_txn(
        &self,
        txn: &heed::RoTxn<'_>,
        tenant_id: &str,
        policy_id: &str,
    ) -> Result<Vec<SnapshotRecord>, PitrError> {
        let prefix = tenant_prefix(tenant_id);
        let mut out = Vec::new();
        for item in self.snapshots.prefix_iter(txn, &prefix)? {
            let (_k, v) = item?;
            let snap: SnapshotRecord = serde_json::from_str(v)?;
            if snap.policy_id == policy_id {
                out.push(snap);
            }
        }
        Ok(out)
    }

    fn put_event(
        &self,
        wtxn: &mut heed::RwTxn<'_>,
        tenant_id: &str,
        event_type: &str,
        subject: &str,
        time_ms: u64,
        data: serde_json::Value,
    ) -> Result<(), PitrError> {
        let id = Uuid::new_v4().to_string();
        let event = CloudEventRecord {
            specversion: "1.0".to_string(),
            id: id.clone(),
            source: CLOUD_EVENT_SOURCE.to_string(),
            event_type: event_type.to_string(),
            tenant_id: tenant_id.to_string(),
            subject: subject.to_string(),
            time_ms,
            data,
        };
        let key = format!("{tenant_id}::{time_ms:020}::{id}");
        let serialized = serde_json::to_string(&event)?;
        self.events.put(wtxn, &key, &serialized)?;
        Ok(())
    }
}

fn validate_snapshot_dag(snapshots: &[SnapshotRecord]) -> Result<(), PitrError> {
    let mut in_degree: HashMap<&str, usize> = HashMap::with_capacity(snapshots.len());
    let mut adj: HashMap<&str, Vec<&str>> = HashMap::with_capacity(snapshots.len());

    for snap in snapshots {
        in_degree.entry(snap.id.as_str()).or_insert(0);
    }

    for snap in snapshots {
        if let Some(ref parent_id) = snap.parent_snapshot_id {
            if in_degree.contains_key(parent_id.as_str()) {
                adj.entry(parent_id.as_str()).or_default().push(snap.id.as_str());
                *in_degree.entry(snap.id.as_str()).or_insert(0) += 1;
            }
        }
    }

    let mut queue: VecDeque<&str> = in_degree
        .iter()
        .filter_map(|(&node, &deg)| if deg == 0 { Some(node) } else { None })
        .collect();

    let mut visited = 0usize;
    while let Some(node) = queue.pop_front() {
        visited += 1;
        if let Some(children) = adj.get(node) {
            for &child in children {
                if let Some(deg) = in_degree.get_mut(child) {
                    *deg -= 1;
                    if *deg == 0 {
                        queue.push_back(child);
                    }
                }
            }
        }
    }

    if visited != snapshots.len() {
        return Err(PitrError::CycleDetected("snapshot parent graph contains a cycle".into()));
    }

    Ok(())
}

fn is_degraded_in_txn(
    db: &Database<'static, Str, Str>,
    rtxn: &heed::RoTxn<'_>,
    tenant_id: &str,
) -> Result<bool, PitrError> {
    Ok(matches!(db.get(rtxn, tenant_id)?, Some("true")))
}

fn composite_key(tenant_id: &str, id: &str) -> String {
    format!("{tenant_id}::{id}")
}

fn tenant_prefix(tenant_id: &str) -> String {
    format!("{tenant_id}::")
}

fn validate_non_empty(field: &str, value: &str) -> Result<(), PitrError> {
    if value.trim().is_empty() {
        return Err(PitrError::Validation(format!("{field} must not be empty")));
    }
    Ok(())
}

fn validate_storage_target(target: &str) -> Result<(), PitrError> {
    let trimmed = target.trim();
    if trimmed.is_empty() || (!trimmed.starts_with("s3://") && !trimmed.starts_with("gs://")) {
        return Err(PitrError::Validation(
            "storage_target must start with 's3://' or 'gs://'".into(),
        ));
    }
    Ok(())
}

fn validate_positive_u64(field: &str, value: u64) -> Result<(), PitrError> {
    if value == 0 {
        return Err(PitrError::Validation(format!("{field} must be greater than 0")));
    }
    Ok(())
}

fn validate_positive_u32(field: &str, value: u32) -> Result<(), PitrError> {
    if value == 0 {
        return Err(PitrError::Validation(format!("{field} must be greater than 0")));
    }
    Ok(())
}

fn compute_snapshot_manifest(policy_id: &str, lsn: u64, page_digests: &[String]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(policy_id.as_bytes());
    hasher.update([0u8]);
    hasher.update(lsn.to_be_bytes());
    for digest in page_digests {
        hasher.update([0u8]);
        hasher.update(digest.as_bytes());
    }
    hex::encode(hasher.finalize())
}

fn compute_restore_plan_integrity(
    policy_id: &str,
    target_lsn: u64,
    replay_chain: &[SnapshotRecord],
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(policy_id.as_bytes());
    hasher.update([0u8]);
    hasher.update(target_lsn.to_be_bytes());
    for snap in replay_chain {
        hasher.update([0u8]);
        hasher.update(snap.id.as_bytes());
        hasher.update([0u8]);
        hasher.update(snap.sha256_manifest.as_bytes());
    }
    hex::encode(hasher.finalize())
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn sample_policy_req(name: &str) -> CreateBackupPolicyRequest {
        CreateBackupPolicyRequest {
            name: name.to_string(),
            storage_target: "s3://granola-backups/prod".to_string(),
            rpo_seconds: 300,
            rto_seconds: 600,
            upload_throttle_mbps: 100,
            encryption_key_id: "kms://key-1".to_string(),
            retention_days: 30,
        }
    }

    #[test]
    fn test_policy_crud_and_events() {
        let dir = tempdir().unwrap();
        let store = PitrSnapshotStore::open(dir.path()).unwrap();

        let (created, is_new) =
            store.create_policy("t1", "alice", None, sample_policy_req("primary")).unwrap();
        assert!(is_new);
        assert_eq!(created.version, 1);

        let fetched = store.get_policy("t1", &created.id).unwrap();
        assert_eq!(fetched.id, created.id);
        assert_eq!(fetched.name, "primary");

        let listed = store.list_policies("t1").unwrap();
        assert_eq!(listed.len(), 1);

        let updated = store
            .update_policy(
                "t1",
                "alice",
                &created.id,
                UpdateBackupPolicyRequest {
                    expected_version: 1,
                    name: Some("primary-v2".to_string()),
                    storage_target: Some("gs://granola-backups/prod".to_string()),
                    rto_seconds: Some(300),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(updated.version, 2);
        assert_eq!(updated.name, "primary-v2");
        assert_eq!(updated.storage_target, "gs://granola-backups/prod");

        let deleted = store.delete_policy("t1", "alice", &created.id).unwrap();
        assert!(deleted);
        assert!(matches!(store.get_policy("t1", &created.id), Err(PitrError::NotFound(_))));
        assert!(!store.delete_policy("t1", "alice", &created.id).unwrap());

        let events = store.list_events("t1").unwrap();
        assert_eq!(events.len(), 3);
        assert!(events.iter().all(|e| e.specversion == "1.0"));
    }

    #[test]
    fn test_create_policy_idempotency_and_no_resurrection() {
        let dir = tempdir().unwrap();
        let store = PitrSnapshotStore::open(dir.path()).unwrap();

        let (first, created_first) =
            store.create_policy("t1", "alice", Some("idem-1"), sample_policy_req("p1")).unwrap();
        assert!(created_first);

        let (second, created_second) = store
            .create_policy("t1", "alice", Some("idem-1"), sample_policy_req("p1-dup"))
            .unwrap();
        assert!(!created_second);
        assert_eq!(first.id, second.id);
        assert_eq!(store.list_policies("t1").unwrap().len(), 1);

        assert!(store.delete_policy("t1", "alice", &first.id).unwrap());

        let (third, created_third) = store
            .create_policy("t1", "alice", Some("idem-1"), sample_policy_req("p1-new"))
            .unwrap();
        assert!(created_third);
        assert_ne!(first.id, third.id);
    }

    #[test]
    fn test_update_policy_version_conflict() {
        let dir = tempdir().unwrap();
        let store = PitrSnapshotStore::open(dir.path()).unwrap();

        let (policy, _) =
            store.create_policy("t1", "alice", None, sample_policy_req("p1")).unwrap();

        let err = store
            .update_policy(
                "t1",
                "alice",
                &policy.id,
                UpdateBackupPolicyRequest {
                    expected_version: 99,
                    name: Some("bad".to_string()),
                    ..Default::default()
                },
            )
            .unwrap_err();

        assert!(matches!(err, PitrError::VersionConflict { expected: 99, actual: 1 }));
    }

    #[test]
    fn test_policy_validation_rejects_invalid_inputs() {
        let dir = tempdir().unwrap();
        let store = PitrSnapshotStore::open(dir.path()).unwrap();

        let mut bad_target = sample_policy_req("bad-target");
        bad_target.storage_target = "http://not-object-store/bucket".to_string();
        assert!(matches!(
            store.create_policy("t1", "alice", None, bad_target),
            Err(PitrError::Validation(_))
        ));

        let mut bad_rpo = sample_policy_req("bad-rpo");
        bad_rpo.rpo_seconds = 0;
        assert!(matches!(
            store.create_policy("t1", "alice", None, bad_rpo),
            Err(PitrError::Validation(_))
        ));

        let mut bad_key = sample_policy_req("bad-key");
        bad_key.encryption_key_id = "   ".to_string();
        assert!(matches!(
            store.create_policy("t1", "alice", None, bad_key),
            Err(PitrError::Validation(_))
        ));
    }

    #[test]
    fn test_tenant_isolation() {
        let dir = tempdir().unwrap();
        let store = PitrSnapshotStore::open(dir.path()).unwrap();

        let (p1, _) =
            store.create_policy("tenant-a", "alice", None, sample_policy_req("a")).unwrap();
        let (p2, _) = store.create_policy("tenant-b", "bob", None, sample_policy_req("b")).unwrap();

        assert_eq!(store.list_policies("tenant-a").unwrap().len(), 1);
        assert_eq!(store.list_policies("tenant-b").unwrap().len(), 1);
        assert!(matches!(store.get_policy("tenant-b", &p1.id), Err(PitrError::NotFound(_))));
        assert!(matches!(store.get_policy("tenant-a", &p2.id), Err(PitrError::NotFound(_))));
    }

    #[test]
    fn test_degraded_mode_blocks_snapshots() {
        let dir = tempdir().unwrap();
        let store = PitrSnapshotStore::open(dir.path()).unwrap();

        let (policy, _) =
            store.create_policy("t1", "alice", None, sample_policy_req("p1")).unwrap();
        assert!(!store.is_degraded("t1").unwrap());

        assert!(store.set_degraded_mode("t1", "ops", true).unwrap());
        assert!(store.is_degraded("t1").unwrap());

        let err = store
            .record_snapshot(
                "t1",
                "backup-bot",
                CreateSnapshotRequest {
                    policy_id: policy.id.clone(),
                    parent_snapshot_id: None,
                    lsn: 100,
                    size_bytes: 1_000_000,
                    changed_pages: 10,
                    page_digests: vec!["aaa".to_string()],
                },
            )
            .unwrap_err();
        assert!(matches!(err, PitrError::DegradedMode(_)));

        assert!(!store.set_degraded_mode("t1", "ops", false).unwrap());
        let snap = store
            .record_snapshot(
                "t1",
                "backup-bot",
                CreateSnapshotRequest {
                    policy_id: policy.id,
                    parent_snapshot_id: None,
                    lsn: 100,
                    size_bytes: 1_000_000,
                    changed_pages: 10,
                    page_digests: vec!["aaa".to_string()],
                },
            )
            .unwrap();
        assert_eq!(snap.lsn, 100);
    }

    #[test]
    fn test_cascading_delete_removes_child_snapshots() {
        let dir = tempdir().unwrap();
        let store = PitrSnapshotStore::open(dir.path()).unwrap();

        let (p1, _) = store.create_policy("t1", "alice", None, sample_policy_req("p1")).unwrap();
        let (p2, _) = store.create_policy("t1", "alice", None, sample_policy_req("p2")).unwrap();

        let s1 = store
            .record_snapshot(
                "t1",
                "bot",
                CreateSnapshotRequest {
                    policy_id: p1.id.clone(),
                    parent_snapshot_id: None,
                    lsn: 10,
                    size_bytes: 1000,
                    changed_pages: 2,
                    page_digests: vec!["d1".to_string()],
                },
            )
            .unwrap();
        store
            .record_snapshot(
                "t1",
                "bot",
                CreateSnapshotRequest {
                    policy_id: p1.id.clone(),
                    parent_snapshot_id: Some(s1.id),
                    lsn: 20,
                    size_bytes: 500,
                    changed_pages: 1,
                    page_digests: vec!["d2".to_string()],
                },
            )
            .unwrap();
        store
            .record_snapshot(
                "t1",
                "bot",
                CreateSnapshotRequest {
                    policy_id: p2.id.clone(),
                    parent_snapshot_id: None,
                    lsn: 15,
                    size_bytes: 700,
                    changed_pages: 1,
                    page_digests: vec!["d3".to_string()],
                },
            )
            .unwrap();

        assert!(store.delete_policy("t1", "alice", &p1.id).unwrap());
        assert!(store.list_snapshots("t1", &p1.id).unwrap().is_empty());
        assert_eq!(store.list_snapshots("t1", &p2.id).unwrap().len(), 1);
    }

    #[test]
    fn test_incremental_snapshot_chain_and_pitr_restore_plan() {
        let dir = tempdir().unwrap();
        let store = PitrSnapshotStore::open(dir.path()).unwrap();

        let mut req = sample_policy_req("pitr-policy");
        req.upload_throttle_mbps = 10; // 1.25 MB/s
        req.rto_seconds = 10;
        let (policy, _) = store.create_policy("t1", "alice", None, req).unwrap();

        let base = store
            .record_snapshot(
                "t1",
                "bot",
                CreateSnapshotRequest {
                    policy_id: policy.id.clone(),
                    parent_snapshot_id: None,
                    lsn: 100,
                    size_bytes: 2_500_000,
                    changed_pages: 100,
                    page_digests: vec!["p1".to_string(), "p2".to_string()],
                },
            )
            .unwrap();
        assert!(base.encrypted);

        let inc1 = store
            .record_snapshot(
                "t1",
                "bot",
                CreateSnapshotRequest {
                    policy_id: policy.id.clone(),
                    parent_snapshot_id: Some(base.id.clone()),
                    lsn: 200,
                    size_bytes: 1_250_000,
                    changed_pages: 25,
                    page_digests: vec!["p3".to_string()],
                },
            )
            .unwrap();

        let _inc2 = store
            .record_snapshot(
                "t1",
                "bot",
                CreateSnapshotRequest {
                    policy_id: policy.id.clone(),
                    parent_snapshot_id: Some(inc1.id.clone()),
                    lsn: 300,
                    size_bytes: 1_250_000,
                    changed_pages: 15,
                    page_digests: vec!["p4".to_string()],
                },
            )
            .unwrap();

        let plan = store
            .plan_pitr_restore(
                "t1",
                "ops",
                RestorePlanRequest { policy_id: policy.id.clone(), target_lsn: 250 },
            )
            .unwrap();

        assert_eq!(plan.replay_chain.len(), 2);
        assert_eq!(plan.replay_chain[0].id, base.id);
        assert_eq!(plan.replay_chain[1].id, inc1.id);
        assert_eq!(plan.total_restore_bytes, 3_750_000);
        assert_eq!(plan.estimated_rto_seconds, 3);
        assert!(plan.within_rto_sla);
        assert_eq!(plan.integrity_sha256.len(), 64);
    }

    #[test]
    fn test_invalid_lsn_and_cycle_detection() {
        let dir = tempdir().unwrap();
        let store = PitrSnapshotStore::open(dir.path()).unwrap();

        let (policy, _) =
            store.create_policy("t1", "alice", None, sample_policy_req("p1")).unwrap();

        let base = store
            .record_snapshot(
                "t1",
                "bot",
                CreateSnapshotRequest {
                    policy_id: policy.id.clone(),
                    parent_snapshot_id: None,
                    lsn: 500,
                    size_bytes: 1000,
                    changed_pages: 4,
                    page_digests: vec!["p1".to_string()],
                },
            )
            .unwrap();

        let err_lsn = store
            .record_snapshot(
                "t1",
                "bot",
                CreateSnapshotRequest {
                    policy_id: policy.id.clone(),
                    parent_snapshot_id: Some(base.id.clone()),
                    lsn: 500,
                    size_bytes: 500,
                    changed_pages: 1,
                    page_digests: vec!["p2".to_string()],
                },
            )
            .unwrap_err();
        assert!(matches!(err_lsn, PitrError::Validation(_)));

        let cycle_nodes = vec![
            SnapshotRecord {
                id: "s1".to_string(),
                tenant_id: "t1".to_string(),
                policy_id: policy.id.clone(),
                parent_snapshot_id: Some("s2".to_string()),
                lsn: 10,
                size_bytes: 100,
                changed_pages: 1,
                sha256_manifest: "m1".to_string(),
                encrypted: true,
                created_at_ms: 1,
            },
            SnapshotRecord {
                id: "s2".to_string(),
                tenant_id: "t1".to_string(),
                policy_id: policy.id,
                parent_snapshot_id: Some("s1".to_string()),
                lsn: 20,
                size_bytes: 100,
                changed_pages: 1,
                sha256_manifest: "m2".to_string(),
                encrypted: true,
                created_at_ms: 2,
            },
        ];
        assert!(matches!(validate_snapshot_dag(&cycle_nodes), Err(PitrError::CycleDetected(_))));
    }
}
