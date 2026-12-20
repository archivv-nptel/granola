//! Granola R24-F17: Postgres/Object-Store Partitioning & Backup.
//!
//! Provides a tenant-isolated, ACID LMDB-backed partition catalog and attested backup snapshot
//! store (`granola_storage_partition_catalog_f17`) implementing `internal.core.v1`:
//! - Deterministic SHA-256 tenant-hash bucket routing + validated time-range partition keys
//! - Real SHA-256 manifest digests and constant-time HMAC-SHA256 backup attestation
//! - Persisted `Idempotency-Key` deduplication and optimistic locking (`VersionConflict`)
//! - Immutable backup snapshots and CloudEvents 1.0 audit ledger surviving partition deletes
//! - Cascading partition delete without resurrection and strict cross-tenant IDOR isolation
//! - Per-tenant `[SES-2]` degraded-mode fallback state

#![deny(clippy::todo)]

use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use heed::types::{SerdeJson, Str};
use heed::{CommitOrAbort, Database, Env, EnvOpenOptions, WithoutTls};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub const DOMAIN_ENTITY_F17: &str = "granola_storage_partition_catalog_f17";
pub const CONTRACT_SCHEMA_VERSION: &str = "internal.core.v1";
pub const EVENT_TYPE_F17: &str = "com.strataiq.r24.postgres_object_store_partitioning_backup.v1";
pub const CLOUDEVENT_SOURCE: &str = "urn:granola:storage-partitions:f17";
pub const MIN_SHARD_COUNT: u32 = 1;
pub const MAX_SHARD_COUNT: u32 = 1024;

static EVENT_SEQUENCE: AtomicU64 = AtomicU64::new(1);

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Error)]
pub enum StoragePartitionError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("storage partition resource not found: {0}")]
    NotFound(String),
    #[error("optimistic lock conflict: expected version {expected}, actual version {actual}")]
    VersionConflict { expected: u64, actual: u64 },
    #[error("storage error: {0}")]
    Storage(String),
}

impl From<heed::Error> for StoragePartitionError {
    fn from(err: heed::Error) -> Self {
        Self::Storage(err.to_string())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CloudEventEnvelope {
    pub specversion: String,
    pub id: String,
    pub source: String,
    pub event_type: String,
    pub subject: String,
    pub contract: String,
    pub tenant_id: String,
    pub actor_id: String,
    pub action: String,
    pub resource_id: String,
    pub degraded_mode: bool,
    pub time_epoch_ms: u64,
    pub datacontenttype: String,
    pub data: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PartitionCatalogRecord {
    pub id: String,
    pub entity: String,
    pub contract: String,
    pub tenant_id: String,
    pub actor_id: String,
    pub idempotency_key: String,
    pub table_name: String,
    pub storage_tier: String,
    pub object_store_prefix: String,
    pub shard_count: u32,
    pub hash_bucket: u32,
    pub range_start: u64,
    pub range_end: u64,
    pub partition_key: String,
    pub retention_days: u32,
    pub status: String,
    pub degraded_mode: bool,
    pub version: u64,
    pub created_at_epoch_ms: u64,
    pub updated_at_epoch_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupSnapshotRecord {
    pub id: String,
    pub entity: String,
    pub contract: String,
    pub tenant_id: String,
    pub actor_id: String,
    pub partition_id: String,
    pub partition_key: String,
    pub hash_bucket: u32,
    pub shard_count: u32,
    pub range_start: u64,
    pub range_end: u64,
    pub backup_type: String,
    pub object_store_uri: String,
    pub retention_days: u32,
    pub status: String,
    pub degraded_mode: bool,
    pub manifest_sha256: String,
    pub hmac_signature: String,
    pub created_at_epoch_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreatePartitionInput {
    pub table_name: String,
    pub storage_tier: String,
    pub object_store_prefix: String,
    pub shard_count: u32,
    pub range_start: u64,
    pub range_end: u64,
    pub retention_days: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdatePartitionInput {
    pub expected_version: u64,
    pub storage_tier: Option<String>,
    pub object_store_prefix: Option<String>,
    pub range_start: Option<u64>,
    pub range_end: Option<u64>,
    pub retention_days: Option<u32>,
    pub status: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TriggerBackupInput {
    pub backup_type: String,
    pub object_store_uri: String,
    pub retention_days: u32,
}

#[derive(Serialize)]
struct BackupManifestPayload<'a> {
    id: &'a str,
    entity: &'a str,
    contract: &'a str,
    tenant_id: &'a str,
    actor_id: &'a str,
    partition_id: &'a str,
    partition_key: &'a str,
    hash_bucket: u32,
    shard_count: u32,
    range_start: u64,
    range_end: u64,
    backup_type: &'a str,
    object_store_uri: &'a str,
    retention_days: u32,
    degraded_mode: bool,
    created_at_epoch_ms: u64,
}

/// Deterministically computes the SHA-256 tenant-hash bucket:
/// `u32::from_be_bytes(sha256(tenant_id)[0..4]) % shard_count`.
pub fn compute_tenant_hash_bucket(
    tenant_id: &str,
    shard_count: u32,
) -> Result<u32, StoragePartitionError> {
    validate_key_component("tenant_id", tenant_id)?;
    validate_shard_count(shard_count)?;
    let digest = Sha256::digest(tenant_id.as_bytes());
    let prefix = [digest[0], digest[1], digest[2], digest[3]];
    Ok(u32::from_be_bytes(prefix) % shard_count)
}

#[derive(Clone)]
pub struct StoragePartitionStore {
    env: Env<WithoutTls>,
    partitions: Database<'static, Str, SerdeJson<PartitionCatalogRecord>>,
    backups: Database<'static, Str, SerdeJson<BackupSnapshotRecord>>,
    idempotency: Database<'static, Str, Str>,
    events: Database<'static, Str, SerdeJson<CloudEventEnvelope>>,
    degraded: Database<'static, Str, SerdeJson<bool>>,
}

impl StoragePartitionStore {
    pub fn open(path: &Path) -> Result<Self, StoragePartitionError> {
        fs::create_dir_all(path)
            .map_err(|e| StoragePartitionError::Storage(format!("create_dir_all failed: {e}")))?;

        let options = EnvOpenOptions::new();
        let mut options = options.read_txn_without_tls();
        options.map_size(64 * 1024 * 1024);
        options.max_dbs(8);

        // SAFETY: `EnvOpenOptions::open` requires that no other process opens the same LMDB
        // environment with incompatible flags. Each store directory is owned exclusively by this
        // process with fixed WithoutTls flags, map size, and max_dbs.
        let env = unsafe {
            options
                .open(path)
                .map_err(|e| StoragePartitionError::Storage(format!("lmdb open failed: {e}")))?
        };

        let wtxn = env
            .write_txn()
            .map_err(|e| StoragePartitionError::Storage(format!("write_txn failed: {e}")))?;
        let (partitions, backups, idempotency, events, degraded) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, StoragePartitionError> {
                let partitions = dbo.create_database(wtxn, Some("partitions")).map_err(|e| {
                    StoragePartitionError::Storage(format!("create partitions db failed: {e}"))
                })?;
                let backups = dbo.create_database(wtxn, Some("backups")).map_err(|e| {
                    StoragePartitionError::Storage(format!("create backups db failed: {e}"))
                })?;
                let idempotency = dbo.create_database(wtxn, Some("idempotency")).map_err(|e| {
                    StoragePartitionError::Storage(format!("create idempotency db failed: {e}"))
                })?;
                let events = dbo.create_database(wtxn, Some("events")).map_err(|e| {
                    StoragePartitionError::Storage(format!("create events db failed: {e}"))
                })?;
                let degraded = dbo.create_database(wtxn, Some("degraded")).map_err(|e| {
                    StoragePartitionError::Storage(format!("create degraded db failed: {e}"))
                })?;
                Ok(CommitOrAbort::<_, ()>::Commit((
                    partitions,
                    backups,
                    idempotency,
                    events,
                    degraded,
                )))
            })
            .map_err(|e| StoragePartitionError::Storage(format!("create dbs failed: {e}")))?
            .unwrap_commit();

        Ok(Self { env, partitions, backups, idempotency, events, degraded })
    }

    pub fn create_partition(
        &self,
        tenant_id: &str,
        actor_id: &str,
        input: CreatePartitionInput,
        idempotency_key: &str,
    ) -> Result<PartitionCatalogRecord, StoragePartitionError> {
        validate_key_component("tenant_id", tenant_id)?;
        validate_non_empty("actor_id", actor_id)?;
        validate_key_component("idempotency_key", idempotency_key)?;
        validate_non_empty("table_name", &input.table_name)?;
        validate_non_empty("storage_tier", &input.storage_tier)?;
        validate_non_empty("object_store_prefix", &input.object_store_prefix)?;
        validate_shard_count(input.shard_count)?;
        validate_time_range(input.range_start, input.range_end)?;
        validate_retention_days(input.retention_days)?;

        let idem_key = composite_key(tenant_id, idempotency_key);
        let mut wtxn = self
            .env
            .write_txn()
            .map_err(|e| StoragePartitionError::Storage(format!("write_txn failed: {e}")))?;

        if let Some(existing_id) = self
            .idempotency
            .get(&wtxn, &idem_key)
            .map_err(|e| StoragePartitionError::Storage(format!("idempotency get failed: {e}")))?
        {
            let existing_key = composite_key(tenant_id, existing_id);
            if let Some(existing) = self
                .partitions
                .get(&wtxn, &existing_key)
                .map_err(|e| StoragePartitionError::Storage(format!("partition get failed: {e}")))?
            {
                return Ok(existing);
            }
        }

        let degraded_mode = self
            .degraded
            .get(&wtxn, tenant_id)
            .map_err(|e| StoragePartitionError::Storage(format!("degraded get failed: {e}")))?
            .unwrap_or(false);

        let hash_bucket = compute_tenant_hash_bucket(tenant_id, input.shard_count)?;
        let partition_key =
            build_partition_key(&input.table_name, hash_bucket, input.range_start, input.range_end);
        let id = format!("part-{}", Uuid::new_v4());
        let now = now_epoch_ms();
        let status = if degraded_mode { "degraded".to_string() } else { "active".to_string() };

        let record = PartitionCatalogRecord {
            id: id.clone(),
            entity: DOMAIN_ENTITY_F17.to_string(),
            contract: CONTRACT_SCHEMA_VERSION.to_string(),
            tenant_id: tenant_id.to_string(),
            actor_id: actor_id.to_string(),
            idempotency_key: idempotency_key.to_string(),
            table_name: input.table_name,
            storage_tier: input.storage_tier,
            object_store_prefix: input.object_store_prefix,
            shard_count: input.shard_count,
            hash_bucket,
            range_start: input.range_start,
            range_end: input.range_end,
            partition_key,
            retention_days: input.retention_days,
            status,
            degraded_mode,
            version: 1,
            created_at_epoch_ms: now,
            updated_at_epoch_ms: now,
        };

        let record_key = composite_key(tenant_id, &id);
        self.partitions
            .put(&mut wtxn, &record_key, &record)
            .map_err(|e| StoragePartitionError::Storage(format!("partition put failed: {e}")))?;
        self.idempotency
            .put(&mut wtxn, &idem_key, &id)
            .map_err(|e| StoragePartitionError::Storage(format!("idempotency put failed: {e}")))?;

        let event = build_cloudevent(
            tenant_id,
            actor_id,
            "partition.created",
            &id,
            degraded_mode,
            now,
            serde_json::json!({
                "partition_key": record.partition_key,
                "hash_bucket": record.hash_bucket,
                "shard_count": record.shard_count,
                "range_start": record.range_start,
                "range_end": record.range_end,
                "version": record.version,
            }),
        );
        let event_key = composite_event_key(tenant_id, now, &event.id);
        self.events
            .put(&mut wtxn, &event_key, &event)
            .map_err(|e| StoragePartitionError::Storage(format!("event put failed: {e}")))?;

        wtxn.commit()
            .map_err(|e| StoragePartitionError::Storage(format!("commit create failed: {e}")))?;
        Ok(record)
    }

    pub fn get_partition(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<PartitionCatalogRecord, StoragePartitionError> {
        validate_key_component("tenant_id", tenant_id)?;
        validate_key_component("id", id)?;

        let rtxn = self
            .env
            .read_txn()
            .map_err(|e| StoragePartitionError::Storage(format!("read_txn failed: {e}")))?;
        let key = composite_key(tenant_id, id);
        self.partitions
            .get(&rtxn, &key)
            .map_err(|e| StoragePartitionError::Storage(format!("partition get failed: {e}")))?
            .ok_or_else(|| StoragePartitionError::NotFound(id.to_string()))
    }

    pub fn list_partitions(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<PartitionCatalogRecord>, StoragePartitionError> {
        validate_key_component("tenant_id", tenant_id)?;

        let rtxn = self
            .env
            .read_txn()
            .map_err(|e| StoragePartitionError::Storage(format!("read_txn failed: {e}")))?;
        let prefix = tenant_prefix(tenant_id);
        let mut results = Vec::new();
        let iter = self
            .partitions
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| StoragePartitionError::Storage(format!("prefix_iter failed: {e}")))?;
        for entry in iter {
            let (_, val) = entry
                .map_err(|e| StoragePartitionError::Storage(format!("iter entry failed: {e}")))?;
            results.push(val);
        }
        results.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(results)
    }

    pub fn update_partition(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        input: UpdatePartitionInput,
    ) -> Result<PartitionCatalogRecord, StoragePartitionError> {
        validate_key_component("tenant_id", tenant_id)?;
        validate_non_empty("actor_id", actor_id)?;
        validate_key_component("id", id)?;

        let key = composite_key(tenant_id, id);
        let mut wtxn = self
            .env
            .write_txn()
            .map_err(|e| StoragePartitionError::Storage(format!("write_txn failed: {e}")))?;
        let mut record = self
            .partitions
            .get(&wtxn, &key)
            .map_err(|e| StoragePartitionError::Storage(format!("partition get failed: {e}")))?
            .ok_or_else(|| StoragePartitionError::NotFound(id.to_string()))?;

        if record.version != input.expected_version {
            return Err(StoragePartitionError::VersionConflict {
                expected: input.expected_version,
                actual: record.version,
            });
        }

        if let Some(storage_tier) = input.storage_tier {
            validate_non_empty("storage_tier", &storage_tier)?;
            record.storage_tier = storage_tier;
        }
        if let Some(object_store_prefix) = input.object_store_prefix {
            validate_non_empty("object_store_prefix", &object_store_prefix)?;
            record.object_store_prefix = object_store_prefix;
        }

        let next_start = input.range_start.unwrap_or(record.range_start);
        let next_end = input.range_end.unwrap_or(record.range_end);
        validate_time_range(next_start, next_end)?;
        record.range_start = next_start;
        record.range_end = next_end;
        record.partition_key = build_partition_key(
            &record.table_name,
            record.hash_bucket,
            record.range_start,
            record.range_end,
        );

        if let Some(retention_days) = input.retention_days {
            validate_retention_days(retention_days)?;
            record.retention_days = retention_days;
        }
        if let Some(status) = input.status {
            validate_partition_status(&status)?;
            record.status = status;
        }

        let degraded_mode = self
            .degraded
            .get(&wtxn, tenant_id)
            .map_err(|e| StoragePartitionError::Storage(format!("degraded get failed: {e}")))?
            .unwrap_or(false);
        record.degraded_mode = degraded_mode;
        record.actor_id = actor_id.to_string();
        record.version += 1;
        let now = now_epoch_ms();
        record.updated_at_epoch_ms = now;

        self.partitions
            .put(&mut wtxn, &key, &record)
            .map_err(|e| StoragePartitionError::Storage(format!("partition put failed: {e}")))?;

        let event = build_cloudevent(
            tenant_id,
            actor_id,
            "partition.updated",
            id,
            degraded_mode,
            now,
            serde_json::json!({
                "partition_key": record.partition_key,
                "storage_tier": record.storage_tier,
                "status": record.status,
                "version": record.version,
            }),
        );
        let event_key = composite_event_key(tenant_id, now, &event.id);
        self.events
            .put(&mut wtxn, &event_key, &event)
            .map_err(|e| StoragePartitionError::Storage(format!("event put failed: {e}")))?;

        wtxn.commit()
            .map_err(|e| StoragePartitionError::Storage(format!("commit update failed: {e}")))?;
        Ok(record)
    }

    pub fn delete_partition(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
    ) -> Result<(), StoragePartitionError> {
        validate_key_component("tenant_id", tenant_id)?;
        validate_non_empty("actor_id", actor_id)?;
        validate_key_component("id", id)?;

        let key = composite_key(tenant_id, id);
        let mut wtxn = self
            .env
            .write_txn()
            .map_err(|e| StoragePartitionError::Storage(format!("write_txn failed: {e}")))?;
        let record = self
            .partitions
            .get(&wtxn, &key)
            .map_err(|e| StoragePartitionError::Storage(format!("partition get failed: {e}")))?
            .ok_or_else(|| StoragePartitionError::NotFound(id.to_string()))?;

        self.partitions
            .delete(&mut wtxn, &key)
            .map_err(|e| StoragePartitionError::Storage(format!("partition delete failed: {e}")))?;

        let idem_key = composite_key(tenant_id, &record.idempotency_key);
        let _ = self.idempotency.delete(&mut wtxn, &idem_key).map_err(|e| {
            StoragePartitionError::Storage(format!("idempotency delete failed: {e}"))
        })?;

        let degraded_mode = self
            .degraded
            .get(&wtxn, tenant_id)
            .map_err(|e| StoragePartitionError::Storage(format!("degraded get failed: {e}")))?
            .unwrap_or(false);
        let now = now_epoch_ms();
        let event = build_cloudevent(
            tenant_id,
            actor_id,
            "partition.deleted",
            id,
            degraded_mode,
            now,
            serde_json::json!({
                "partition_key": record.partition_key,
                "deleted_version": record.version,
            }),
        );
        let event_key = composite_event_key(tenant_id, now, &event.id);
        self.events
            .put(&mut wtxn, &event_key, &event)
            .map_err(|e| StoragePartitionError::Storage(format!("event put failed: {e}")))?;

        wtxn.commit()
            .map_err(|e| StoragePartitionError::Storage(format!("commit delete failed: {e}")))?;
        Ok(())
    }

    pub fn trigger_backup(
        &self,
        tenant_id: &str,
        actor_id: &str,
        partition_id: &str,
        input: TriggerBackupInput,
        signing_secret: &[u8],
    ) -> Result<BackupSnapshotRecord, StoragePartitionError> {
        validate_key_component("tenant_id", tenant_id)?;
        validate_non_empty("actor_id", actor_id)?;
        validate_key_component("partition_id", partition_id)?;
        validate_non_empty("backup_type", &input.backup_type)?;
        validate_non_empty("object_store_uri", &input.object_store_uri)?;
        validate_retention_days(input.retention_days)?;
        validate_signing_secret(signing_secret)?;

        let part_key = composite_key(tenant_id, partition_id);
        let mut wtxn = self
            .env
            .write_txn()
            .map_err(|e| StoragePartitionError::Storage(format!("write_txn failed: {e}")))?;
        let partition = self
            .partitions
            .get(&wtxn, &part_key)
            .map_err(|e| StoragePartitionError::Storage(format!("partition get failed: {e}")))?
            .ok_or_else(|| StoragePartitionError::NotFound(partition_id.to_string()))?;

        let degraded_mode = self
            .degraded
            .get(&wtxn, tenant_id)
            .map_err(|e| StoragePartitionError::Storage(format!("degraded get failed: {e}")))?
            .unwrap_or(false);

        let backup_id = format!("bkp-{}", Uuid::new_v4());
        let now = now_epoch_ms();
        let status =
            if degraded_mode { "degraded_attested".to_string() } else { "attested".to_string() };

        let manifest_sha256 = compute_backup_manifest_sha256(&BackupManifestPayload {
            id: &backup_id,
            entity: DOMAIN_ENTITY_F17,
            contract: CONTRACT_SCHEMA_VERSION,
            tenant_id,
            actor_id,
            partition_id,
            partition_key: &partition.partition_key,
            hash_bucket: partition.hash_bucket,
            shard_count: partition.shard_count,
            range_start: partition.range_start,
            range_end: partition.range_end,
            backup_type: &input.backup_type,
            object_store_uri: &input.object_store_uri,
            retention_days: input.retention_days,
            degraded_mode,
            created_at_epoch_ms: now,
        })?;
        let hmac_signature = compute_hmac_hex(signing_secret, manifest_sha256.as_bytes())?;

        let snapshot = BackupSnapshotRecord {
            id: backup_id.clone(),
            entity: DOMAIN_ENTITY_F17.to_string(),
            contract: CONTRACT_SCHEMA_VERSION.to_string(),
            tenant_id: tenant_id.to_string(),
            actor_id: actor_id.to_string(),
            partition_id: partition_id.to_string(),
            partition_key: partition.partition_key.clone(),
            hash_bucket: partition.hash_bucket,
            shard_count: partition.shard_count,
            range_start: partition.range_start,
            range_end: partition.range_end,
            backup_type: input.backup_type,
            object_store_uri: input.object_store_uri,
            retention_days: input.retention_days,
            status,
            degraded_mode,
            manifest_sha256,
            hmac_signature,
            created_at_epoch_ms: now,
        };

        let bkp_key = composite_key(tenant_id, &backup_id);
        self.backups
            .put(&mut wtxn, &bkp_key, &snapshot)
            .map_err(|e| StoragePartitionError::Storage(format!("backup put failed: {e}")))?;

        let event = build_cloudevent(
            tenant_id,
            actor_id,
            "backup.triggered",
            &backup_id,
            degraded_mode,
            now,
            serde_json::json!({
                "partition_id": snapshot.partition_id,
                "partition_key": snapshot.partition_key,
                "manifest_sha256": snapshot.manifest_sha256,
                "object_store_uri": snapshot.object_store_uri,
                "status": snapshot.status,
            }),
        );
        let event_key = composite_event_key(tenant_id, now, &event.id);
        self.events
            .put(&mut wtxn, &event_key, &event)
            .map_err(|e| StoragePartitionError::Storage(format!("event put failed: {e}")))?;

        wtxn.commit()
            .map_err(|e| StoragePartitionError::Storage(format!("commit backup failed: {e}")))?;
        Ok(snapshot)
    }

    pub fn verify_backup(
        &self,
        tenant_id: &str,
        backup_id: &str,
        signing_secret: &[u8],
    ) -> Result<bool, StoragePartitionError> {
        validate_key_component("tenant_id", tenant_id)?;
        validate_key_component("backup_id", backup_id)?;
        validate_signing_secret(signing_secret)?;

        let rtxn = self
            .env
            .read_txn()
            .map_err(|e| StoragePartitionError::Storage(format!("read_txn failed: {e}")))?;
        let key = composite_key(tenant_id, backup_id);
        let snapshot = self
            .backups
            .get(&rtxn, &key)
            .map_err(|e| StoragePartitionError::Storage(format!("backup get failed: {e}")))?
            .ok_or_else(|| StoragePartitionError::NotFound(backup_id.to_string()))?;

        let recomputed_digest = compute_backup_manifest_sha256(&BackupManifestPayload {
            id: &snapshot.id,
            entity: &snapshot.entity,
            contract: &snapshot.contract,
            tenant_id: &snapshot.tenant_id,
            actor_id: &snapshot.actor_id,
            partition_id: &snapshot.partition_id,
            partition_key: &snapshot.partition_key,
            hash_bucket: snapshot.hash_bucket,
            shard_count: snapshot.shard_count,
            range_start: snapshot.range_start,
            range_end: snapshot.range_end,
            backup_type: &snapshot.backup_type,
            object_store_uri: &snapshot.object_store_uri,
            retention_days: snapshot.retention_days,
            degraded_mode: snapshot.degraded_mode,
            created_at_epoch_ms: snapshot.created_at_epoch_ms,
        })?;

        if recomputed_digest != snapshot.manifest_sha256 {
            return Ok(false);
        }

        let Ok(sig_bytes) = hex::decode(&snapshot.hmac_signature) else {
            return Ok(false);
        };

        let mut mac = HmacSha256::new_from_slice(signing_secret).map_err(|e| {
            StoragePartitionError::Validation(format!("invalid signing secret: {e}"))
        })?;
        mac.update(snapshot.manifest_sha256.as_bytes());
        Ok(mac.verify_slice(&sig_bytes).is_ok())
    }

    pub fn list_backups(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<BackupSnapshotRecord>, StoragePartitionError> {
        validate_key_component("tenant_id", tenant_id)?;

        let rtxn = self
            .env
            .read_txn()
            .map_err(|e| StoragePartitionError::Storage(format!("read_txn failed: {e}")))?;
        let prefix = tenant_prefix(tenant_id);
        let mut results = Vec::new();
        let iter = self
            .backups
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| StoragePartitionError::Storage(format!("prefix_iter failed: {e}")))?;
        for entry in iter {
            let (_, val) = entry
                .map_err(|e| StoragePartitionError::Storage(format!("iter entry failed: {e}")))?;
            results.push(val);
        }
        results.sort_by(|a, b| {
            a.created_at_epoch_ms.cmp(&b.created_at_epoch_ms).then_with(|| a.id.cmp(&b.id))
        });
        Ok(results)
    }

    pub fn set_degraded(
        &self,
        tenant_id: &str,
        degraded: bool,
    ) -> Result<(), StoragePartitionError> {
        validate_key_component("tenant_id", tenant_id)?;

        let mut wtxn = self
            .env
            .write_txn()
            .map_err(|e| StoragePartitionError::Storage(format!("write_txn failed: {e}")))?;
        self.degraded
            .put(&mut wtxn, tenant_id, &degraded)
            .map_err(|e| StoragePartitionError::Storage(format!("degraded put failed: {e}")))?;
        wtxn.commit()
            .map_err(|e| StoragePartitionError::Storage(format!("commit degraded failed: {e}")))?;
        Ok(())
    }

    pub fn is_degraded(&self, tenant_id: &str) -> Result<bool, StoragePartitionError> {
        validate_key_component("tenant_id", tenant_id)?;

        let rtxn = self
            .env
            .read_txn()
            .map_err(|e| StoragePartitionError::Storage(format!("read_txn failed: {e}")))?;
        let state = self
            .degraded
            .get(&rtxn, tenant_id)
            .map_err(|e| StoragePartitionError::Storage(format!("degraded get failed: {e}")))?
            .unwrap_or(false);
        Ok(state)
    }

    pub fn list_events(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<CloudEventEnvelope>, StoragePartitionError> {
        validate_key_component("tenant_id", tenant_id)?;

        let rtxn = self
            .env
            .read_txn()
            .map_err(|e| StoragePartitionError::Storage(format!("read_txn failed: {e}")))?;
        let prefix = tenant_prefix(tenant_id);
        let mut results = Vec::new();
        let iter = self
            .events
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| StoragePartitionError::Storage(format!("prefix_iter failed: {e}")))?;
        for entry in iter {
            let (_, val) = entry
                .map_err(|e| StoragePartitionError::Storage(format!("iter entry failed: {e}")))?;
            results.push(val);
        }
        Ok(results)
    }
}

fn composite_key(tenant_id: &str, id: &str) -> String {
    format!("{tenant_id}\0{id}")
}

fn composite_event_key(tenant_id: &str, time_epoch_ms: u64, event_id: &str) -> String {
    let seq = EVENT_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    format!("{tenant_id}\0{time_epoch_ms:020}\0{seq:020}\0{event_id}")
}

fn tenant_prefix(tenant_id: &str) -> String {
    format!("{tenant_id}\0")
}

fn build_partition_key(
    table_name: &str,
    hash_bucket: u32,
    range_start: u64,
    range_end: u64,
) -> String {
    format!("{table_name}:b{hash_bucket:04}:{range_start}_{range_end}")
}

fn build_cloudevent(
    tenant_id: &str,
    actor_id: &str,
    action: &str,
    resource_id: &str,
    degraded_mode: bool,
    time_epoch_ms: u64,
    data: serde_json::Value,
) -> CloudEventEnvelope {
    CloudEventEnvelope {
        specversion: "1.0".to_string(),
        id: format!("evt-{}", Uuid::new_v4()),
        source: CLOUDEVENT_SOURCE.to_string(),
        event_type: EVENT_TYPE_F17.to_string(),
        subject: format!("{tenant_id}/{resource_id}"),
        contract: CONTRACT_SCHEMA_VERSION.to_string(),
        tenant_id: tenant_id.to_string(),
        actor_id: actor_id.to_string(),
        action: action.to_string(),
        resource_id: resource_id.to_string(),
        degraded_mode,
        time_epoch_ms,
        datacontenttype: "application/json".to_string(),
        data,
    }
}

fn compute_backup_manifest_sha256(
    payload: &BackupManifestPayload<'_>,
) -> Result<String, StoragePartitionError> {
    let bytes = serde_json::to_vec(payload)
        .map_err(|e| StoragePartitionError::Storage(format!("manifest serialize failed: {e}")))?;
    Ok(hex::encode(Sha256::digest(&bytes)))
}

fn compute_hmac_hex(secret: &[u8], data: &[u8]) -> Result<String, StoragePartitionError> {
    let mut mac = HmacSha256::new_from_slice(secret)
        .map_err(|e| StoragePartitionError::Validation(format!("invalid signing secret: {e}")))?;
    mac.update(data);
    Ok(hex::encode(mac.finalize().into_bytes()))
}

fn validate_key_component(field: &str, value: &str) -> Result<(), StoragePartitionError> {
    if value.trim().is_empty() {
        return Err(StoragePartitionError::Validation(format!("{field} must not be empty")));
    }
    if value.contains('\0') {
        return Err(StoragePartitionError::Validation(format!(
            "{field} must not contain NUL characters"
        )));
    }
    Ok(())
}

fn validate_non_empty(field: &str, value: &str) -> Result<(), StoragePartitionError> {
    if value.trim().is_empty() {
        return Err(StoragePartitionError::Validation(format!("{field} must not be empty")));
    }
    Ok(())
}

fn validate_shard_count(shard_count: u32) -> Result<(), StoragePartitionError> {
    if !(MIN_SHARD_COUNT..=MAX_SHARD_COUNT).contains(&shard_count) {
        return Err(StoragePartitionError::Validation(format!(
            "shard_count must be between {MIN_SHARD_COUNT} and {MAX_SHARD_COUNT}, got {shard_count}"
        )));
    }
    Ok(())
}

fn validate_time_range(range_start: u64, range_end: u64) -> Result<(), StoragePartitionError> {
    if range_start >= range_end {
        return Err(StoragePartitionError::Validation(format!(
            "range_start ({range_start}) must be strictly less than range_end ({range_end})"
        )));
    }
    Ok(())
}

fn validate_retention_days(retention_days: u32) -> Result<(), StoragePartitionError> {
    if retention_days == 0 {
        return Err(StoragePartitionError::Validation(
            "retention_days must be greater than 0".to_string(),
        ));
    }
    Ok(())
}

fn validate_signing_secret(signing_secret: &[u8]) -> Result<(), StoragePartitionError> {
    if signing_secret.is_empty() {
        return Err(StoragePartitionError::Validation(
            "signing_secret must not be empty".to_string(),
        ));
    }
    Ok(())
}

fn validate_partition_status(status: &str) -> Result<(), StoragePartitionError> {
    match status {
        "active" | "draining" | "archived" | "degraded" => Ok(()),
        _ => Err(StoragePartitionError::Validation(format!(
            "unsupported partition status '{status}'"
        ))),
    }
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn sample_create_input() -> CreatePartitionInput {
        CreatePartitionInput {
            table_name: "meeting_transcripts".to_string(),
            storage_tier: "hot_postgres".to_string(),
            object_store_prefix: "s3://granola-partitions/transcripts".to_string(),
            shard_count: 64,
            range_start: 1_700_000_000,
            range_end: 1_702_592_000,
            retention_days: 90,
        }
    }

    fn sample_backup_input() -> TriggerBackupInput {
        TriggerBackupInput {
            backup_type: "full_snapshot".to_string(),
            object_store_uri: "s3://granola-backups/tenant-a/2026-12/snap-001.tar.zst".to_string(),
            retention_days: 365,
        }
    }

    #[test]
    fn test_01_crud_lifecycle() {
        let dir = TempDir::new().expect("tempdir");
        let store = StoragePartitionStore::open(dir.path()).expect("open store");

        let created = store
            .create_partition("tenant-alpha", "actor-1", sample_create_input(), "idem-crud-1")
            .expect("create");
        assert_eq!(created.entity, DOMAIN_ENTITY_F17);
        assert_eq!(created.contract, CONTRACT_SCHEMA_VERSION);
        assert_eq!(created.version, 1);
        assert_eq!(created.status, "active");

        let fetched = store.get_partition("tenant-alpha", &created.id).expect("get");
        assert_eq!(fetched, created);

        let listed = store.list_partitions("tenant-alpha").expect("list");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, created.id);

        let updated = store
            .update_partition(
                "tenant-alpha",
                "actor-2",
                &created.id,
                UpdatePartitionInput {
                    expected_version: 1,
                    storage_tier: Some("warm_object_store".to_string()),
                    object_store_prefix: None,
                    range_start: None,
                    range_end: Some(1_705_184_000),
                    retention_days: Some(180),
                    status: Some("draining".to_string()),
                },
            )
            .expect("update");
        assert_eq!(updated.version, 2);
        assert_eq!(updated.storage_tier, "warm_object_store");
        assert_eq!(updated.range_end, 1_705_184_000);
        assert_eq!(updated.retention_days, 180);
        assert_eq!(updated.status, "draining");

        store.delete_partition("tenant-alpha", "actor-2", &created.id).expect("delete");
        assert!(matches!(
            store.get_partition("tenant-alpha", &created.id),
            Err(StoragePartitionError::NotFound(_))
        ));
        assert!(store.list_partitions("tenant-alpha").expect("list after delete").is_empty());
    }

    #[test]
    fn test_02_deterministic_sha256_bucket_routing() {
        let dir = TempDir::new().expect("tempdir");
        let store = StoragePartitionStore::open(dir.path()).expect("open store");

        let tenant = "tenant-deterministic-routing";
        let shard_count = 128;
        let digest = Sha256::digest(tenant.as_bytes());
        let expected_bucket =
            u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]) % shard_count;

        let helper_bucket = compute_tenant_hash_bucket(tenant, shard_count).expect("helper bucket");
        assert_eq!(helper_bucket, expected_bucket);

        let mut input = sample_create_input();
        input.shard_count = shard_count;
        let p1 = store
            .create_partition(tenant, "actor-1", input.clone(), "idem-bucket-1")
            .expect("create p1");
        let p2 =
            store.create_partition(tenant, "actor-1", input, "idem-bucket-2").expect("create p2");

        assert_eq!(p1.hash_bucket, expected_bucket);
        assert_eq!(p2.hash_bucket, expected_bucket);
        assert!(p1.partition_key.contains(&format!(":b{expected_bucket:04}:")));
    }

    #[test]
    fn test_03_range_and_shard_count_validation() {
        let dir = TempDir::new().expect("tempdir");
        let store = StoragePartitionStore::open(dir.path()).expect("open store");

        let mut bad_equal_range = sample_create_input();
        bad_equal_range.range_start = 1000;
        bad_equal_range.range_end = 1000;
        assert!(matches!(
            store.create_partition("tenant-v", "actor-1", bad_equal_range, "idem-v1"),
            Err(StoragePartitionError::Validation(_))
        ));

        let mut bad_inverted_range = sample_create_input();
        bad_inverted_range.range_start = 2000;
        bad_inverted_range.range_end = 1000;
        assert!(matches!(
            store.create_partition("tenant-v", "actor-1", bad_inverted_range, "idem-v2"),
            Err(StoragePartitionError::Validation(_))
        ));

        let mut zero_shards = sample_create_input();
        zero_shards.shard_count = 0;
        assert!(matches!(
            store.create_partition("tenant-v", "actor-1", zero_shards, "idem-v3"),
            Err(StoragePartitionError::Validation(_))
        ));

        let mut too_many_shards = sample_create_input();
        too_many_shards.shard_count = 1025;
        assert!(matches!(
            store.create_partition("tenant-v", "actor-1", too_many_shards, "idem-v4"),
            Err(StoragePartitionError::Validation(_))
        ));

        assert!(matches!(
            store.create_partition("tenant\0inject", "actor-1", sample_create_input(), "idem-v5"),
            Err(StoragePartitionError::Validation(_))
        ));
    }

    #[test]
    fn test_04_backup_creation_and_hmac_verification_pass() {
        let dir = TempDir::new().expect("tempdir");
        let store = StoragePartitionStore::open(dir.path()).expect("open store");
        let secret = b"ephemeral-test-kms-secret-32bytes!";

        let part = store
            .create_partition("tenant-bkp", "actor-1", sample_create_input(), "idem-bkp-1")
            .expect("create partition");
        let snapshot = store
            .trigger_backup("tenant-bkp", "actor-ops", &part.id, sample_backup_input(), secret)
            .expect("trigger backup");

        assert_eq!(snapshot.partition_id, part.id);
        assert_eq!(snapshot.manifest_sha256.len(), 64);
        assert_eq!(snapshot.hmac_signature.len(), 64);
        assert_eq!(snapshot.status, "attested");

        let verified =
            store.verify_backup("tenant-bkp", &snapshot.id, secret).expect("verify backup");
        assert!(verified);
    }

    #[test]
    fn test_05_backup_hmac_verification_fail_wrong_secret_and_tamper() {
        let dir = TempDir::new().expect("tempdir");
        let store = StoragePartitionStore::open(dir.path()).expect("open store");
        let secret = b"caller-supplied-signing-key-a";
        let wrong_secret = b"caller-supplied-signing-key-b";

        let part = store
            .create_partition("tenant-tamper", "actor-1", sample_create_input(), "idem-t1")
            .expect("create partition");
        let snapshot = store
            .trigger_backup("tenant-tamper", "actor-1", &part.id, sample_backup_input(), secret)
            .expect("trigger backup");

        assert!(!store
            .verify_backup("tenant-tamper", &snapshot.id, wrong_secret)
            .expect("verify with wrong secret"));
        assert!(matches!(
            store.verify_backup("tenant-tamper", &snapshot.id, b""),
            Err(StoragePartitionError::Validation(_))
        ));

        // Tamper directly with the stored backup URI in LMDB to prove SHA-256 manifest check fails.
        let mut tampered = snapshot.clone();
        tampered.object_store_uri = "s3://attacker-bucket/evil.tar.zst".to_string();
        let mut wtxn = store.env.write_txn().expect("write_txn");
        let key = composite_key("tenant-tamper", &snapshot.id);
        store.backups.put(&mut wtxn, &key, &tampered).expect("put tampered");
        wtxn.commit().expect("commit tampered");

        assert!(!store
            .verify_backup("tenant-tamper", &snapshot.id, secret)
            .expect("verify tampered"));
    }

    #[test]
    fn test_06_restart_persistence() {
        let dir = TempDir::new().expect("tempdir");
        let secret = b"restart-persistence-secret-key";

        let (part_id, backup_id) = {
            let store = StoragePartitionStore::open(dir.path()).expect("open initial");
            store.set_degraded("tenant-persist", true).expect("set degraded");
            let part = store
                .create_partition("tenant-persist", "actor-1", sample_create_input(), "idem-p1")
                .expect("create");
            let backup = store
                .trigger_backup(
                    "tenant-persist",
                    "actor-1",
                    &part.id,
                    sample_backup_input(),
                    secret,
                )
                .expect("backup");
            (part.id, backup.id)
        };

        let reopened = StoragePartitionStore::open(dir.path()).expect("reopen store");
        assert!(reopened.is_degraded("tenant-persist").expect("is_degraded"));
        let part = reopened.get_partition("tenant-persist", &part_id).expect("get after restart");
        assert!(part.degraded_mode);
        assert!(reopened
            .verify_backup("tenant-persist", &backup_id, secret)
            .expect("verify after restart"));
        assert_eq!(reopened.list_backups("tenant-persist").expect("list backups").len(), 1);
        assert_eq!(reopened.list_events("tenant-persist").expect("list events").len(), 2);
    }

    #[test]
    fn test_07_idempotency_replay() {
        let dir = TempDir::new().expect("tempdir");
        let store = StoragePartitionStore::open(dir.path()).expect("open store");

        let first = store
            .create_partition("tenant-idem", "actor-1", sample_create_input(), "idem-key-42")
            .expect("first create");
        let second = store
            .create_partition("tenant-idem", "actor-1", sample_create_input(), "idem-key-42")
            .expect("replay create");

        assert_eq!(first, second);
        assert_eq!(store.list_partitions("tenant-idem").expect("list").len(), 1);
        assert_eq!(store.list_events("tenant-idem").expect("events").len(), 1);

        // Same idempotency key in a different tenant must be isolated.
        let other_tenant = store
            .create_partition("tenant-idem-2", "actor-2", sample_create_input(), "idem-key-42")
            .expect("other tenant create");
        assert_ne!(first.id, other_tenant.id);
    }

    #[test]
    fn test_08_optimistic_locking_version_conflict() {
        let dir = TempDir::new().expect("tempdir");
        let store = StoragePartitionStore::open(dir.path()).expect("open store");

        let part = store
            .create_partition("tenant-lock", "actor-1", sample_create_input(), "idem-lock-1")
            .expect("create");
        let updated = store
            .update_partition(
                "tenant-lock",
                "actor-1",
                &part.id,
                UpdatePartitionInput {
                    expected_version: 1,
                    storage_tier: Some("cold_archive".to_string()),
                    object_store_prefix: None,
                    range_start: None,
                    range_end: None,
                    retention_days: None,
                    status: None,
                },
            )
            .expect("v1 -> v2");
        assert_eq!(updated.version, 2);

        let conflict = store.update_partition(
            "tenant-lock",
            "actor-2",
            &part.id,
            UpdatePartitionInput {
                expected_version: 1,
                storage_tier: Some("stale_tier".to_string()),
                object_store_prefix: None,
                range_start: None,
                range_end: None,
                retention_days: None,
                status: None,
            },
        );
        assert!(matches!(
            conflict,
            Err(StoragePartitionError::VersionConflict { expected: 1, actual: 2 })
        ));

        let current = store.get_partition("tenant-lock", &part.id).expect("get");
        assert_eq!(current.storage_tier, "cold_archive");
        assert_eq!(current.version, 2);
    }

    #[test]
    fn test_09_strict_tenant_idor_isolation() {
        let dir = TempDir::new().expect("tempdir");
        let store = StoragePartitionStore::open(dir.path()).expect("open store");
        let secret = b"tenant-isolation-secret";

        let part_a = store
            .create_partition("tenant-a", "actor-a", sample_create_input(), "idem-a1")
            .expect("create a");
        let backup_a = store
            .trigger_backup("tenant-a", "actor-a", &part_a.id, sample_backup_input(), secret)
            .expect("backup a");

        assert!(matches!(
            store.get_partition("tenant-b", &part_a.id),
            Err(StoragePartitionError::NotFound(_))
        ));
        assert!(matches!(
            store.update_partition(
                "tenant-b",
                "actor-b",
                &part_a.id,
                UpdatePartitionInput {
                    expected_version: 1,
                    storage_tier: Some("hijacked".to_string()),
                    object_store_prefix: None,
                    range_start: None,
                    range_end: None,
                    retention_days: None,
                    status: None,
                },
            ),
            Err(StoragePartitionError::NotFound(_))
        ));
        assert!(matches!(
            store.delete_partition("tenant-b", "actor-b", &part_a.id),
            Err(StoragePartitionError::NotFound(_))
        ));
        assert!(matches!(
            store.trigger_backup("tenant-b", "actor-b", &part_a.id, sample_backup_input(), secret),
            Err(StoragePartitionError::NotFound(_))
        ));
        assert!(matches!(
            store.verify_backup("tenant-b", &backup_a.id, secret),
            Err(StoragePartitionError::NotFound(_))
        ));

        assert!(store.list_partitions("tenant-b").expect("list parts b").is_empty());
        assert!(store.list_backups("tenant-b").expect("list backups b").is_empty());
        assert!(store.list_events("tenant-b").expect("list events b").is_empty());
    }

    #[test]
    fn test_10_cascading_delete_without_resurrection() {
        let dir = TempDir::new().expect("tempdir");

        let deleted_id = {
            let store = StoragePartitionStore::open(dir.path()).expect("open");
            let part = store
                .create_partition("tenant-del", "actor-1", sample_create_input(), "idem-del-1")
                .expect("create");
            store.delete_partition("tenant-del", "actor-1", &part.id).expect("delete");
            assert!(matches!(
                store.delete_partition("tenant-del", "actor-1", &part.id),
                Err(StoragePartitionError::NotFound(_))
            ));
            part.id
        };

        let reopened = StoragePartitionStore::open(dir.path()).expect("reopen");
        assert!(matches!(
            reopened.get_partition("tenant-del", &deleted_id),
            Err(StoragePartitionError::NotFound(_))
        ));
        assert!(reopened.list_partitions("tenant-del").expect("list").is_empty());

        // Creating again with the same idempotency key after delete yields a brand-new record,
        // proving the old deleted partition was not resurrected.
        let recreated = reopened
            .create_partition("tenant-del", "actor-1", sample_create_input(), "idem-del-1")
            .expect("recreate");
        assert_ne!(recreated.id, deleted_id);
    }

    #[test]
    fn test_11_immutable_backup_and_cloudevents_ledger_survives_delete() {
        let dir = TempDir::new().expect("tempdir");
        let store = StoragePartitionStore::open(dir.path()).expect("open");
        let secret = b"immutable-ledger-secret";

        let part = store
            .create_partition("tenant-ledger", "actor-1", sample_create_input(), "idem-l1")
            .expect("create");
        let backup = store
            .trigger_backup("tenant-ledger", "actor-1", &part.id, sample_backup_input(), secret)
            .expect("backup");
        store.delete_partition("tenant-ledger", "actor-2", &part.id).expect("delete");

        // Partition is gone, but backup snapshot and CloudEvents audit trail remain immutable.
        assert!(matches!(
            store.get_partition("tenant-ledger", &part.id),
            Err(StoragePartitionError::NotFound(_))
        ));
        let backups = store.list_backups("tenant-ledger").expect("list backups");
        assert_eq!(backups.len(), 1);
        assert_eq!(backups[0].id, backup.id);
        assert!(store
            .verify_backup("tenant-ledger", &backup.id, secret)
            .expect("verify surviving backup"));

        let events = store.list_events("tenant-ledger").expect("list events");
        assert_eq!(events.len(), 3);
        assert!(events.iter().all(|e| e.specversion == "1.0"
            && e.event_type == EVENT_TYPE_F17
            && e.contract == CONTRACT_SCHEMA_VERSION));
        let actions: Vec<&str> = events.iter().map(|e| e.action.as_str()).collect();
        assert_eq!(actions, vec!["partition.created", "backup.triggered", "partition.deleted"]);
    }

    #[test]
    fn test_12_per_tenant_degraded_mode_ses2() {
        let dir = TempDir::new().expect("tempdir");
        let store = StoragePartitionStore::open(dir.path()).expect("open");
        let secret = b"degraded-mode-secret";

        assert!(!store.is_degraded("tenant-ses2").expect("default false"));
        assert!(!store.is_degraded("tenant-healthy").expect("default false"));

        store.set_degraded("tenant-ses2", true).expect("enable degraded");
        assert!(store.is_degraded("tenant-ses2").expect("degraded true"));
        assert!(!store.is_degraded("tenant-healthy").expect("other tenant unaffected"));

        let degraded_part = store
            .create_partition("tenant-ses2", "actor-1", sample_create_input(), "idem-d1")
            .expect("create degraded");
        assert!(degraded_part.degraded_mode);
        assert_eq!(degraded_part.status, "degraded");

        let degraded_bkp = store
            .trigger_backup(
                "tenant-ses2",
                "actor-1",
                &degraded_part.id,
                sample_backup_input(),
                secret,
            )
            .expect("backup degraded");
        assert!(degraded_bkp.degraded_mode);
        assert_eq!(degraded_bkp.status, "degraded_attested");
        assert!(store
            .verify_backup("tenant-ses2", &degraded_bkp.id, secret)
            .expect("verify degraded backup"));

        store.set_degraded("tenant-ses2", false).expect("disable degraded");
        assert!(!store.is_degraded("tenant-ses2").expect("degraded false"));
        let recovered_part = store
            .create_partition("tenant-ses2", "actor-1", sample_create_input(), "idem-d2")
            .expect("create recovered");
        assert!(!recovered_part.degraded_mode);
        assert_eq!(recovered_part.status, "active");
    }
}
