//! Granola `R24-F22` — R11 CRDT Multiplayer Co-Editing & Presence (`contracts.collab.yjs.ws.v1`).
//!
//! Provides ACID LMDB (`heed`) persistence for CRDT document snapshots
//! (`granola_collab_crdt_snapshots_f22`), commutative/associative/idempotent vector-clock merges,
//! deterministic SHA-256 state digests, concurrent editor presence capacity enforcement (max 25),
//! optimistic locking, `Idempotency-Key` deduplication, per-tenant `[SES-2]` degraded-mode flags,
//! cascading deletes without resurrection, strict tenant isolation, and an immutable CloudEvents 1.0
//! audit ledger.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use heed::types::{SerdeJson, Str};
use heed::{Database, Env, EnvOpenOptions, WithoutTls};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub const FEATURE_ID: &str = "R24-F22";
pub const CONTRACT_ID: &str = "contracts.collab.yjs.ws.v1";
pub const CLOUDEVENT_TYPE: &str = "com.strataiq.r24.r11_crdt_multiplayer_co_editing_presence.v1";
pub const TABLE_NAME: &str = "granola_collab_crdt_snapshots_f22";
pub const MAX_CONCURRENT_EDITORS: usize = 25;

const MAX_LMDB_DBS: u32 = 8;
const LMDB_MAP_SIZE: usize = 64 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum CrdtCollabError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("crdt snapshot not found: {0}")]
    NotFound(String),
    #[error("version conflict: expected {expected}, actual {actual}")]
    VersionConflict { expected: u64, actual: u64 },
    #[error("capacity exceeded: {0}")]
    CapacityExceeded(String),
    #[error("storage error: {0}")]
    Storage(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateCrdtSnapshotInput {
    pub doc_id: String,
    #[serde(default)]
    pub state_vector: BTreeMap<String, u64>,
    #[serde(default)]
    pub active_editors: Vec<String>,
    pub payload_delta_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MergeCrdtDeltaInput {
    pub expected_version: u64,
    #[serde(default)]
    pub incoming_state_vector: BTreeMap<String, u64>,
    #[serde(default)]
    pub active_editors: Option<Vec<String>>,
    #[serde(default)]
    pub payload_delta_b64: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CrdtSnapshotRecord {
    pub id: String,
    pub tenant_id: String,
    pub doc_id: String,
    pub state_vector: BTreeMap<String, u64>,
    pub active_editors: Vec<String>,
    pub payload_delta_b64: String,
    pub state_digest_sha256: String,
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

/// Merges two CRDT vector clocks by taking the element-wise maximum.
/// Guaranteed commutative, associative, and idempotent.
pub fn merge_state_vectors(
    a: &BTreeMap<String, u64>,
    b: &BTreeMap<String, u64>,
) -> BTreeMap<String, u64> {
    let mut merged = a.clone();
    for (node_id, &counter) in b {
        merged
            .entry(node_id.clone())
            .and_modify(|existing| {
                if counter > *existing {
                    *existing = counter;
                }
            })
            .or_insert(counter);
    }
    merged
}

/// Computes a deterministic SHA-256 hex digest over sorted vector-clock entries
/// and the payload delta string.
pub fn compute_state_digest(
    state_vector: &BTreeMap<String, u64>,
    payload_delta_b64: &str,
) -> String {
    let mut hasher = Sha256::new();
    for (node_id, counter) in state_vector {
        hasher.update((node_id.len() as u64).to_be_bytes());
        hasher.update(node_id.as_bytes());
        hasher.update(counter.to_be_bytes());
    }
    hasher.update([0u8]);
    hasher.update((payload_delta_b64.len() as u64).to_be_bytes());
    hasher.update(payload_delta_b64.as_bytes());
    hex::encode(hasher.finalize())
}

pub struct CrdtCollabStore {
    env: Env<WithoutTls>,
    snapshots: Database<'static, Str, SerdeJson<CrdtSnapshotRecord>>,
    idempotency: Database<'static, Str, SerdeJson<String>>,
    events: Database<'static, Str, SerdeJson<CloudEventEnvelope>>,
    degraded: Database<'static, Str, SerdeJson<bool>>,
}

impl CrdtCollabStore {
    pub fn open(path: &Path) -> Result<Self, CrdtCollabError> {
        fs::create_dir_all(path).map_err(|e| CrdtCollabError::Storage(e.to_string()))?;
        let mut options = EnvOpenOptions::new().read_txn_without_tls();
        options.map_size(LMDB_MAP_SIZE).max_dbs(MAX_LMDB_DBS);
        // SAFETY: Environment is owned exclusively by this store instance with WithoutTls enabled.
        let env =
            unsafe { options.open(path) }.map_err(|e| CrdtCollabError::Storage(e.to_string()))?;
        let wtxn = env.write_txn().map_err(|e| CrdtCollabError::Storage(e.to_string()))?;
        let heed::CommitOrAbort::Commit((snapshots, idempotency, events, degraded)) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, heed::Error> {
                let snapshots = dbo.create_database(wtxn, Some("granola_f22_snapshots"))?;
                let idempotency = dbo.create_database(wtxn, Some("granola_f22_idempotency"))?;
                let events = dbo.create_database(wtxn, Some("granola_f22_events"))?;
                let degraded = dbo.create_database(wtxn, Some("granola_f22_degraded"))?;
                Ok(heed::CommitOrAbort::<_, ()>::Commit((snapshots, idempotency, events, degraded)))
            })
            .map_err(|e| CrdtCollabError::Storage(format!("lmdb init failed: {e:?}")))?
        else {
            return Err(CrdtCollabError::Storage("lmdb init aborted".to_string()));
        };
        Ok(Self { env, snapshots, idempotency, events, degraded })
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

    fn validate_non_empty(field: &str, value: &str) -> Result<(), CrdtCollabError> {
        if value.trim().is_empty() {
            return Err(CrdtCollabError::Validation(format!("{field} must not be empty")));
        }
        Ok(())
    }

    fn validate_state_vector(state_vector: &BTreeMap<String, u64>) -> Result<(), CrdtCollabError> {
        for node_id in state_vector.keys() {
            if node_id.trim().is_empty() {
                return Err(CrdtCollabError::Validation(
                    "state_vector node id must not be empty".to_string(),
                ));
            }
        }
        Ok(())
    }

    fn validate_active_editors(active_editors: &[String]) -> Result<(), CrdtCollabError> {
        if active_editors.len() > MAX_CONCURRENT_EDITORS {
            return Err(CrdtCollabError::CapacityExceeded(format!(
                "active_editors count {} exceeds maximum of {MAX_CONCURRENT_EDITORS}",
                active_editors.len()
            )));
        }
        for editor in active_editors {
            if editor.trim().is_empty() {
                return Err(CrdtCollabError::Validation(
                    "active_editors entries must not be empty".to_string(),
                ));
            }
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

    pub fn create_snapshot(
        &self,
        tenant_id: &str,
        actor_id: &str,
        input: CreateCrdtSnapshotInput,
        idempotency_key: Option<&str>,
    ) -> Result<CrdtSnapshotRecord, CrdtCollabError> {
        Self::validate_non_empty("tenant_id", tenant_id)?;
        Self::validate_non_empty("actor_id", actor_id)?;
        Self::validate_non_empty("doc_id", &input.doc_id)?;
        Self::validate_non_empty("payload_delta_b64", &input.payload_delta_b64)?;
        Self::validate_state_vector(&input.state_vector)?;
        Self::validate_active_editors(&input.active_editors)?;

        let mut wtxn = self.env.write_txn().map_err(|e| CrdtCollabError::Storage(e.to_string()))?;

        if let Some(idem) = idempotency_key.filter(|k| !k.trim().is_empty()) {
            let idem_key = Self::tenant_key(tenant_id, idem);
            if let Some(existing_id) = self
                .idempotency
                .get(&wtxn, &idem_key)
                .map_err(|e| CrdtCollabError::Storage(e.to_string()))?
            {
                let skey = Self::tenant_key(tenant_id, &existing_id);
                if let Some(existing) = self
                    .snapshots
                    .get(&wtxn, &skey)
                    .map_err(|e| CrdtCollabError::Storage(e.to_string()))?
                {
                    return Ok(existing);
                }
            }
        }

        let now = Self::now_secs();
        let id = Uuid::new_v4().to_string();
        let payload_delta_b64 = input.payload_delta_b64.trim().to_string();
        let state_digest_sha256 = compute_state_digest(&input.state_vector, &payload_delta_b64);

        let record = CrdtSnapshotRecord {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            doc_id: input.doc_id.trim().to_string(),
            state_vector: input.state_vector,
            active_editors: input.active_editors,
            payload_delta_b64,
            state_digest_sha256: state_digest_sha256.clone(),
            version: 1,
            created_by: actor_id.to_string(),
            updated_by: actor_id.to_string(),
            created_at: now,
            updated_at: now,
        };

        let skey = Self::tenant_key(tenant_id, &id);
        self.snapshots
            .put(&mut wtxn, &skey, &record)
            .map_err(|e| CrdtCollabError::Storage(e.to_string()))?;

        if let Some(idem) = idempotency_key.filter(|k| !k.trim().is_empty()) {
            let idem_key = Self::tenant_key(tenant_id, idem);
            self.idempotency
                .put(&mut wtxn, &idem_key, &id)
                .map_err(|e| CrdtCollabError::Storage(e.to_string()))?;
        }

        let event = Self::make_event(
            tenant_id,
            &id,
            "crdt_snapshot.created",
            actor_id,
            serde_json::json!({
                "doc_id": record.doc_id,
                "state_digest_sha256": state_digest_sha256,
                "active_editors_count": record.active_editors.len(),
                "version": record.version
            }),
        );
        let ekey = Self::tenant_key(tenant_id, &event.id);
        self.events
            .put(&mut wtxn, &ekey, &event)
            .map_err(|e| CrdtCollabError::Storage(e.to_string()))?;

        wtxn.commit().map_err(|e| CrdtCollabError::Storage(e.to_string()))?;
        Ok(record)
    }

    pub fn get_snapshot(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<CrdtSnapshotRecord, CrdtCollabError> {
        let rtxn = self.env.read_txn().map_err(|e| CrdtCollabError::Storage(e.to_string()))?;
        let key = Self::tenant_key(tenant_id, id);
        self.snapshots
            .get(&rtxn, &key)
            .map_err(|e| CrdtCollabError::Storage(e.to_string()))?
            .ok_or_else(|| CrdtCollabError::NotFound(id.to_string()))
    }

    pub fn list_snapshots(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<CrdtSnapshotRecord>, CrdtCollabError> {
        let rtxn = self.env.read_txn().map_err(|e| CrdtCollabError::Storage(e.to_string()))?;
        let prefix = Self::tenant_prefix(tenant_id);
        let mut items = Vec::new();
        for entry in self
            .snapshots
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| CrdtCollabError::Storage(e.to_string()))?
        {
            let (_, val) = entry.map_err(|e| CrdtCollabError::Storage(e.to_string()))?;
            items.push(val);
        }
        Ok(items)
    }

    pub fn merge_delta(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        input: MergeCrdtDeltaInput,
    ) -> Result<CrdtSnapshotRecord, CrdtCollabError> {
        Self::validate_non_empty("tenant_id", tenant_id)?;
        Self::validate_non_empty("actor_id", actor_id)?;
        Self::validate_state_vector(&input.incoming_state_vector)?;
        if let Some(ref editors) = input.active_editors {
            Self::validate_active_editors(editors)?;
        }
        if let Some(ref delta) = input.payload_delta_b64 {
            Self::validate_non_empty("payload_delta_b64", delta)?;
        }

        let mut wtxn = self.env.write_txn().map_err(|e| CrdtCollabError::Storage(e.to_string()))?;
        let key = Self::tenant_key(tenant_id, id);
        let mut existing = self
            .snapshots
            .get(&wtxn, &key)
            .map_err(|e| CrdtCollabError::Storage(e.to_string()))?
            .ok_or_else(|| CrdtCollabError::NotFound(id.to_string()))?;

        if existing.version != input.expected_version {
            return Err(CrdtCollabError::VersionConflict {
                expected: input.expected_version,
                actual: existing.version,
            });
        }

        existing.state_vector =
            merge_state_vectors(&existing.state_vector, &input.incoming_state_vector);
        if let Some(editors) = input.active_editors {
            existing.active_editors = editors;
        }
        if let Some(delta) = input.payload_delta_b64 {
            existing.payload_delta_b64 = delta.trim().to_string();
        }
        existing.state_digest_sha256 =
            compute_state_digest(&existing.state_vector, &existing.payload_delta_b64);
        existing.version += 1;
        existing.updated_by = actor_id.to_string();
        existing.updated_at = Self::now_secs();

        self.snapshots
            .put(&mut wtxn, &key, &existing)
            .map_err(|e| CrdtCollabError::Storage(e.to_string()))?;

        let event = Self::make_event(
            tenant_id,
            id,
            "crdt_snapshot.merged",
            actor_id,
            serde_json::json!({
                "doc_id": existing.doc_id,
                "state_digest_sha256": existing.state_digest_sha256,
                "active_editors_count": existing.active_editors.len(),
                "version": existing.version
            }),
        );
        let ekey = Self::tenant_key(tenant_id, &event.id);
        self.events
            .put(&mut wtxn, &ekey, &event)
            .map_err(|e| CrdtCollabError::Storage(e.to_string()))?;

        wtxn.commit().map_err(|e| CrdtCollabError::Storage(e.to_string()))?;
        Ok(existing)
    }

    pub fn delete_snapshot(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
    ) -> Result<(), CrdtCollabError> {
        Self::validate_non_empty("tenant_id", tenant_id)?;
        Self::validate_non_empty("actor_id", actor_id)?;

        let mut wtxn = self.env.write_txn().map_err(|e| CrdtCollabError::Storage(e.to_string()))?;
        let key = Self::tenant_key(tenant_id, id);
        let existing = self
            .snapshots
            .get(&wtxn, &key)
            .map_err(|e| CrdtCollabError::Storage(e.to_string()))?
            .ok_or_else(|| CrdtCollabError::NotFound(id.to_string()))?;

        self.snapshots
            .delete(&mut wtxn, &key)
            .map_err(|e| CrdtCollabError::Storage(e.to_string()))?;

        let event = Self::make_event(
            tenant_id,
            id,
            "crdt_snapshot.deleted",
            actor_id,
            serde_json::json!({
                "doc_id": existing.doc_id,
                "deleted_version": existing.version,
                "last_state_digest_sha256": existing.state_digest_sha256
            }),
        );
        let ekey = Self::tenant_key(tenant_id, &event.id);
        self.events
            .put(&mut wtxn, &ekey, &event)
            .map_err(|e| CrdtCollabError::Storage(e.to_string()))?;

        wtxn.commit().map_err(|e| CrdtCollabError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn set_degraded(&self, tenant_id: &str, degraded: bool) -> Result<(), CrdtCollabError> {
        Self::validate_non_empty("tenant_id", tenant_id)?;
        let mut wtxn = self.env.write_txn().map_err(|e| CrdtCollabError::Storage(e.to_string()))?;
        self.degraded
            .put(&mut wtxn, tenant_id, &degraded)
            .map_err(|e| CrdtCollabError::Storage(e.to_string()))?;
        wtxn.commit().map_err(|e| CrdtCollabError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn is_degraded(&self, tenant_id: &str) -> Result<bool, CrdtCollabError> {
        let rtxn = self.env.read_txn().map_err(|e| CrdtCollabError::Storage(e.to_string()))?;
        Ok(self
            .degraded
            .get(&rtxn, tenant_id)
            .map_err(|e| CrdtCollabError::Storage(e.to_string()))?
            .unwrap_or(false))
    }

    pub fn list_events(&self, tenant_id: &str) -> Result<Vec<CloudEventEnvelope>, CrdtCollabError> {
        let rtxn = self.env.read_txn().map_err(|e| CrdtCollabError::Storage(e.to_string()))?;
        let prefix = Self::tenant_prefix(tenant_id);
        let mut out = Vec::new();
        for entry in self
            .events
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| CrdtCollabError::Storage(e.to_string()))?
        {
            let (_, val) = entry.map_err(|e| CrdtCollabError::Storage(e.to_string()))?;
            out.push(val);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn sample_input(doc_id: &str) -> CreateCrdtSnapshotInput {
        let mut sv = BTreeMap::new();
        sv.insert("node-a".to_string(), 2);
        sv.insert("node-b".to_string(), 1);
        CreateCrdtSnapshotInput {
            doc_id: doc_id.to_string(),
            state_vector: sv,
            active_editors: vec!["alice".to_string(), "bob".to_string()],
            payload_delta_b64: "AQIDBA==".to_string(),
        }
    }

    fn open_temp() -> (TempDir, CrdtCollabStore) {
        let dir = TempDir::new().expect("tempdir");
        let store = CrdtCollabStore::open(dir.path()).expect("open store");
        (dir, store)
    }

    #[test]
    fn test_crud_lifecycle() {
        let (_dir, store) = open_temp();
        let created = store
            .create_snapshot("tenant-1", "alice", sample_input("doc-1"), None)
            .expect("create");
        assert_eq!(created.version, 1);
        assert_eq!(created.doc_id, "doc-1");
        assert_eq!(created.tenant_id, "tenant-1");

        let fetched = store.get_snapshot("tenant-1", &created.id).expect("get");
        assert_eq!(fetched, created);

        let listed = store.list_snapshots("tenant-1").expect("list");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, created.id);

        let mut incoming = BTreeMap::new();
        incoming.insert("node-a".to_string(), 1);
        incoming.insert("node-b".to_string(), 5);
        incoming.insert("node-c".to_string(), 3);
        let merged = store
            .merge_delta(
                "tenant-1",
                "bob",
                &created.id,
                MergeCrdtDeltaInput {
                    expected_version: 1,
                    incoming_state_vector: incoming,
                    active_editors: Some(vec![
                        "alice".to_string(),
                        "bob".to_string(),
                        "carol".to_string(),
                    ]),
                    payload_delta_b64: Some("BQYHCA==".to_string()),
                },
            )
            .expect("merge");
        assert_eq!(merged.version, 2);
        assert_eq!(merged.state_vector.get("node-a"), Some(&2));
        assert_eq!(merged.state_vector.get("node-b"), Some(&5));
        assert_eq!(merged.state_vector.get("node-c"), Some(&3));
        assert_eq!(merged.active_editors.len(), 3);
        assert_eq!(merged.updated_by, "bob");

        store.delete_snapshot("tenant-1", "alice", &created.id).expect("delete");
        assert!(matches!(
            store.get_snapshot("tenant-1", &created.id),
            Err(CrdtCollabError::NotFound(_))
        ));
        assert!(store.list_snapshots("tenant-1").expect("list").is_empty());
    }

    #[test]
    fn test_vector_clock_commutativity_and_associativity() {
        let a = BTreeMap::from([("n1".to_string(), 3u64), ("n2".to_string(), 1u64)]);
        let b = BTreeMap::from([
            ("n1".to_string(), 2u64),
            ("n2".to_string(), 4u64),
            ("n3".to_string(), 5u64),
        ]);
        let c = BTreeMap::from([("n2".to_string(), 2u64), ("n4".to_string(), 7u64)]);

        assert_eq!(merge_state_vectors(&a, &b), merge_state_vectors(&b, &a));
        assert_eq!(
            merge_state_vectors(&merge_state_vectors(&a, &b), &c),
            merge_state_vectors(&a, &merge_state_vectors(&b, &c))
        );
    }

    #[test]
    fn test_vector_clock_idempotency() {
        let (_dir, store) = open_temp();
        let a = BTreeMap::from([("n1".to_string(), 4u64), ("n2".to_string(), 9u64)]);
        assert_eq!(merge_state_vectors(&a, &a), a);

        let created = store
            .create_snapshot("tenant-1", "alice", sample_input("doc-idem-vc"), None)
            .expect("create");
        let merged = store
            .merge_delta(
                "tenant-1",
                "alice",
                &created.id,
                MergeCrdtDeltaInput {
                    expected_version: 1,
                    incoming_state_vector: created.state_vector.clone(),
                    active_editors: None,
                    payload_delta_b64: None,
                },
            )
            .expect("merge same vector");
        assert_eq!(merged.state_vector, created.state_vector);
        assert_eq!(merged.state_digest_sha256, created.state_digest_sha256);
    }

    #[test]
    fn test_sha256_state_digest_determinism() {
        let mut sv1 = BTreeMap::new();
        sv1.insert("z".to_string(), 10);
        sv1.insert("a".to_string(), 2);

        let mut sv2 = BTreeMap::new();
        sv2.insert("a".to_string(), 2);
        sv2.insert("z".to_string(), 10);

        let d1 = compute_state_digest(&sv1, "AQID");
        let d2 = compute_state_digest(&sv2, "AQID");
        assert_eq!(d1, d2);
        assert_eq!(d1.len(), 64);

        let d3 = compute_state_digest(&sv1, "AQIE");
        assert_ne!(d1, d3);

        let mut sv3 = sv1.clone();
        sv3.insert("a".to_string(), 3);
        let d4 = compute_state_digest(&sv3, "AQID");
        assert_ne!(d1, d4);
    }

    #[test]
    fn test_active_editors_capacity_limit() {
        let (_dir, store) = open_temp();
        let editors_25: Vec<String> = (0..25).map(|i| format!("user-{i}")).collect();
        let editors_26: Vec<String> = (0..26).map(|i| format!("user-{i}")).collect();

        let mut over_input = sample_input("doc-cap");
        over_input.active_editors = editors_26.clone();
        assert!(matches!(
            store.create_snapshot("tenant-1", "alice", over_input, None),
            Err(CrdtCollabError::CapacityExceeded(_))
        ));

        let mut ok_input = sample_input("doc-cap");
        ok_input.active_editors = editors_25;
        let created = store.create_snapshot("tenant-1", "alice", ok_input, None).expect("25 ok");
        assert_eq!(created.active_editors.len(), 25);

        let err = store.merge_delta(
            "tenant-1",
            "alice",
            &created.id,
            MergeCrdtDeltaInput {
                expected_version: 1,
                incoming_state_vector: BTreeMap::new(),
                active_editors: Some(editors_26),
                payload_delta_b64: None,
            },
        );
        assert!(matches!(err, Err(CrdtCollabError::CapacityExceeded(_))));

        let unchanged = store.get_snapshot("tenant-1", &created.id).expect("still intact");
        assert_eq!(unchanged.version, 1);
        assert_eq!(unchanged.active_editors.len(), 25);
    }

    #[test]
    fn test_validation_errors() {
        let (_dir, store) = open_temp();
        assert!(matches!(
            store.create_snapshot("", "alice", sample_input("doc-1"), None),
            Err(CrdtCollabError::Validation(_))
        ));
        assert!(matches!(
            store.create_snapshot("t1", "   ", sample_input("doc-1"), None),
            Err(CrdtCollabError::Validation(_))
        ));
        assert!(matches!(
            store.create_snapshot("t1", "alice", sample_input(""), None),
            Err(CrdtCollabError::Validation(_))
        ));

        let mut bad_payload = sample_input("doc-1");
        bad_payload.payload_delta_b64 = "  ".to_string();
        assert!(matches!(
            store.create_snapshot("t1", "alice", bad_payload, None),
            Err(CrdtCollabError::Validation(_))
        ));

        let mut bad_editor = sample_input("doc-1");
        bad_editor.active_editors = vec!["alice".to_string(), "".to_string()];
        assert!(matches!(
            store.create_snapshot("t1", "alice", bad_editor, None),
            Err(CrdtCollabError::Validation(_))
        ));

        let mut bad_node = sample_input("doc-1");
        bad_node.state_vector.insert("".to_string(), 1);
        assert!(matches!(
            store.create_snapshot("t1", "alice", bad_node, None),
            Err(CrdtCollabError::Validation(_))
        ));
    }

    #[test]
    fn test_restart_persistence() {
        let dir = TempDir::new().expect("tempdir");
        let id = {
            let store = CrdtCollabStore::open(dir.path()).expect("open 1");
            let rec = store
                .create_snapshot("tenant-p", "alice", sample_input("doc-persist"), Some("k-1"))
                .expect("create");
            store.set_degraded("tenant-p", true).expect("set degraded");
            rec.id
        };

        let reopened = CrdtCollabStore::open(dir.path()).expect("reopen");
        let fetched = reopened.get_snapshot("tenant-p", &id).expect("persisted snapshot");
        assert_eq!(fetched.doc_id, "doc-persist");
        assert!(reopened.is_degraded("tenant-p").expect("persisted degraded"));
        assert_eq!(reopened.list_events("tenant-p").expect("persisted events").len(), 1);
    }

    #[test]
    fn test_idempotency_key_replay() {
        let (_dir, store) = open_temp();
        let first = store
            .create_snapshot("tenant-1", "alice", sample_input("doc-1"), Some("idem-abc"))
            .expect("first create");
        let replay = store
            .create_snapshot("tenant-1", "alice", sample_input("doc-1"), Some("idem-abc"))
            .expect("replay create");
        assert_eq!(first, replay);
        assert_eq!(store.list_snapshots("tenant-1").expect("list").len(), 1);
        assert_eq!(store.list_events("tenant-1").expect("events").len(), 1);
    }

    #[test]
    fn test_optimistic_lock_version_conflict() {
        let (_dir, store) = open_temp();
        let created = store
            .create_snapshot("tenant-1", "alice", sample_input("doc-lock"), None)
            .expect("create");

        let v2 = store
            .merge_delta(
                "tenant-1",
                "bob",
                &created.id,
                MergeCrdtDeltaInput {
                    expected_version: 1,
                    incoming_state_vector: BTreeMap::from([("node-x".to_string(), 1)]),
                    active_editors: None,
                    payload_delta_b64: None,
                },
            )
            .expect("merge v2");
        assert_eq!(v2.version, 2);

        let conflict = store.merge_delta(
            "tenant-1",
            "carol",
            &created.id,
            MergeCrdtDeltaInput {
                expected_version: 1,
                incoming_state_vector: BTreeMap::from([("node-y".to_string(), 1)]),
                active_editors: None,
                payload_delta_b64: None,
            },
        );
        assert!(matches!(
            conflict,
            Err(CrdtCollabError::VersionConflict { expected: 1, actual: 2 })
        ));
    }

    #[test]
    fn test_tenant_idor_isolation() {
        let (_dir, store) = open_temp();
        let rec_a = store
            .create_snapshot("tenant-a", "alice", sample_input("shared-doc"), Some("same-key"))
            .expect("create a");
        let rec_b = store
            .create_snapshot("tenant-b", "bob", sample_input("shared-doc"), Some("same-key"))
            .expect("create b");
        assert_ne!(rec_a.id, rec_b.id);

        assert!(matches!(
            store.get_snapshot("tenant-b", &rec_a.id),
            Err(CrdtCollabError::NotFound(_))
        ));
        assert!(matches!(
            store.merge_delta(
                "tenant-b",
                "bob",
                &rec_a.id,
                MergeCrdtDeltaInput {
                    expected_version: 1,
                    incoming_state_vector: BTreeMap::new(),
                    active_editors: None,
                    payload_delta_b64: None,
                },
            ),
            Err(CrdtCollabError::NotFound(_))
        ));
        assert!(matches!(
            store.delete_snapshot("tenant-b", "bob", &rec_a.id),
            Err(CrdtCollabError::NotFound(_))
        ));

        assert_eq!(store.list_snapshots("tenant-a").expect("list a").len(), 1);
        assert_eq!(store.list_snapshots("tenant-b").expect("list b").len(), 1);
        assert_eq!(store.list_events("tenant-a").expect("events a").len(), 1);
        assert_eq!(store.list_events("tenant-b").expect("events b").len(), 1);
    }

    #[test]
    fn test_cascading_delete_and_event_ledger_survival() {
        let (_dir, store) = open_temp();
        let created = store
            .create_snapshot("tenant-1", "alice", sample_input("doc-del"), None)
            .expect("create");
        let _ = store
            .merge_delta(
                "tenant-1",
                "bob",
                &created.id,
                MergeCrdtDeltaInput {
                    expected_version: 1,
                    incoming_state_vector: BTreeMap::from([("node-c".to_string(), 7)]),
                    active_editors: None,
                    payload_delta_b64: None,
                },
            )
            .expect("merge");

        store.delete_snapshot("tenant-1", "alice", &created.id).expect("delete");

        // No resurrection on subsequent operations.
        assert!(matches!(
            store.get_snapshot("tenant-1", &created.id),
            Err(CrdtCollabError::NotFound(_))
        ));
        assert!(matches!(
            store.merge_delta(
                "tenant-1",
                "bob",
                &created.id,
                MergeCrdtDeltaInput {
                    expected_version: 2,
                    incoming_state_vector: BTreeMap::new(),
                    active_editors: None,
                    payload_delta_b64: None,
                },
            ),
            Err(CrdtCollabError::NotFound(_))
        ));
        assert!(matches!(
            store.delete_snapshot("tenant-1", "alice", &created.id),
            Err(CrdtCollabError::NotFound(_))
        ));

        // Immutable CloudEvents 1.0 audit ledger survives delete.
        let events = store.list_events("tenant-1").expect("events");
        assert_eq!(events.len(), 3);
        let actions: Vec<&str> =
            events.iter().filter_map(|e| e.data.get("action").and_then(|v| v.as_str())).collect();
        assert!(actions.contains(&"crdt_snapshot.created"));
        assert!(actions.contains(&"crdt_snapshot.merged"));
        assert!(actions.contains(&"crdt_snapshot.deleted"));
        for ev in &events {
            assert_eq!(ev.specversion, "1.0");
            assert_eq!(ev.event_type, CLOUDEVENT_TYPE);
            assert_eq!(ev.subject, created.id);
            assert_eq!(ev.tenant_id, "tenant-1");
        }
    }

    #[test]
    fn test_per_tenant_degraded_mode() {
        let (_dir, store) = open_temp();
        assert!(!store.is_degraded("tenant-a").expect("default a"));
        assert!(!store.is_degraded("tenant-b").expect("default b"));

        store.set_degraded("tenant-a", true).expect("degrade a");
        assert!(store.is_degraded("tenant-a").expect("check a"));
        assert!(!store.is_degraded("tenant-b").expect("b unaffected"));

        store.set_degraded("tenant-a", false).expect("recover a");
        assert!(!store.is_degraded("tenant-a").expect("check recovered a"));
    }
}
