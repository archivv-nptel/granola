//! Feature R24-F02: R22 ReBAC RoaringBitmap Pre-Filter.
//!
//! Provides an LMDB-backed (`heed`) ReBAC tuple and state store with
//! `RoaringBitmap` authorization pre-filtering, strict tenant isolation,
//! monotonic `zed_token` consistency enforcement, SHA-256 audit checksums,
//! idempotency deduplication, and deterministic `[SES-2]` degraded fallback.

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use heed::types::{SerdeJson, Str};
use heed::{CommitOrAbort, Database, Env, EnvOpenOptions, WithoutTls};
use roaring::RoaringBitmap;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

/// Deterministic `[SES-2]` degraded fallback error code.
pub const FALLBACK_CODE_PROVIDER_UNAVAILABLE: &str = "OWN07_PROVIDER_UNAVAILABLE";

const DB_STATES: &str = "granola_core_f02_state_f02";
const DB_IDEMPOTENCY: &str = "granola_core_f02_idempotency";
const DB_TUPLES: &str = "granola_core_f02_tuples";
const LMDB_MAP_SIZE_BYTES: usize = 64 * 1024 * 1024;
const LMDB_MAX_DBS: u32 = 8;

/// Errors returned by [`RebacPrefilterStore`] operations.
#[derive(Debug, Error)]
pub enum RebacError {
    /// Underlying LMDB / `heed` storage error.
    #[error("storage error: {0}")]
    Storage(#[from] heed::Error),

    /// Filesystem I/O error while preparing the storage directory.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON serialization error during checksum calculation.
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    /// Invalid input parameter.
    #[error("validation error: {0}")]
    Validation(String),

    /// Requested record was not found within the caller's tenant boundary.
    #[error("record not found: {id}")]
    NotFound { id: String },

    /// Requested minimum ZedToken has not yet been reached for the tenant (fail-closed).
    #[error("stale zed_token: required >= {required}, observed {observed}")]
    StaleZedToken { required: u64, observed: u64 },
}

/// Persisted ReBAC state record matching `granola_core_f02_state_f02`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RebacStateRecord {
    pub id: String,
    pub tenant_id: String,
    pub idempotency_key: Option<String>,
    pub status: String,
    pub zed_token: u64,
    pub payload_json: Value,
    pub audit_checksum: String,
    pub degraded_fallback_used: bool,
    pub created_at_epoch: u64,
    pub updated_at_epoch: u64,
}

/// Persisted ReBAC relation tuple mapping a subject/relation/namespace to allowed document IDs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelationTuple {
    pub tuple_id: String,
    pub tenant_id: String,
    pub subject: String,
    pub relation: String,
    pub object_namespace: String,
    pub allowed_doc_ids: Vec<u32>,
    pub zed_token: u64,
}

/// Deterministic `[SES-2]` degraded fallback envelope returned when the backing pool is degraded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DegradedFallbackEnvelope {
    pub code: String,
    pub degraded_fallback_used: bool,
    pub correlation_id: String,
}

/// Result of a `RoaringBitmap` authorization pre-filter evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrefilterEvaluation {
    pub tenant_id: String,
    pub subject: String,
    pub relation: String,
    pub object_namespace: String,
    pub allowed_doc_ids: Vec<u32>,
    pub candidate_count: u64,
    pub authorized_count: u64,
    pub matched_count: u64,
    pub observed_zed_token: u64,
    pub degraded_fallback_used: bool,
    pub fallback_envelope: Option<DegradedFallbackEnvelope>,
    pub audit_checksum: String,
}

/// LMDB-backed ReBAC `RoaringBitmap` pre-filter store.
pub struct RebacPrefilterStore {
    env: Env<WithoutTls>,
    states: Database<'static, Str, SerdeJson<RebacStateRecord>>,
    idempotency: Database<'static, Str, SerdeJson<String>>,
    tuples: Database<'static, Str, SerdeJson<RelationTuple>>,
    current_zed_token: AtomicU64,
}

impl RebacPrefilterStore {
    /// Opens or initializes an LMDB-backed ReBAC pre-filter store at `path`.
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self, RebacError> {
        std::fs::create_dir_all(path.as_ref())?;

        let options = EnvOpenOptions::new();
        let mut options = options.read_txn_without_tls();
        options.map_size(LMDB_MAP_SIZE_BYTES);
        options.max_dbs(LMDB_MAX_DBS);

        // SAFETY: The LMDB environment is opened on a dedicated directory path with
        // valid options and managed exclusively through `heed`'s transactional API.
        let env = unsafe { options.open(path.as_ref()) }?;
        let wtxn = env.write_txn()?;
        let (states, idempotency, tuples) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, RebacError> {
                let states = dbo.create_database(wtxn, Some(DB_STATES))?;
                let idempotency = dbo.create_database(wtxn, Some(DB_IDEMPOTENCY))?;
                let tuples = dbo.create_database(wtxn, Some(DB_TUPLES))?;
                Ok(CommitOrAbort::<_, ()>::Commit((states, idempotency, tuples)))
            })?
            .unwrap_commit();

        let rtxn = env.read_txn()?;
        let mut max_zed: u64 = 0;
        for entry in states.iter(&rtxn)? {
            let (_, record): (&str, RebacStateRecord) = entry?;
            if record.zed_token > max_zed {
                max_zed = record.zed_token;
            }
        }
        for entry in tuples.iter(&rtxn)? {
            let (_, tuple): (&str, RelationTuple) = entry?;
            if tuple.zed_token > max_zed {
                max_zed = tuple.zed_token;
            }
        }
        drop(rtxn);

        Ok(Self { env, states, idempotency, tuples, current_zed_token: AtomicU64::new(max_zed) })
    }

    /// Returns the latest monotonic `zed_token` issued by this store.
    pub fn current_zed_token(&self) -> u64 {
        self.current_zed_token.load(Ordering::SeqCst)
    }

    /// Grants a ReBAC relation tuple and persists its corresponding `RebacStateRecord`.
    ///
    /// Enforces `(tenant_id, idempotency_key)` deduplication, monotonic `zed_token`
    /// progression, and SHA-256 `audit_checksum` computation.
    pub fn grant_tuple(
        &self,
        tenant_id: &str,
        subject: &str,
        relation: &str,
        object_namespace: &str,
        allowed_doc_ids: Vec<u32>,
        idempotency_key: Option<&str>,
    ) -> Result<RebacStateRecord, RebacError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("subject", subject)?;
        validate_non_empty("relation", relation)?;
        validate_non_empty("object_namespace", object_namespace)?;
        if let Some(key) = idempotency_key {
            validate_non_empty("idempotency_key", key)?;
        }

        let mut wtxn = self.env.write_txn()?;

        let composite_idem_key = idempotency_key.map(|k| format!("{tenant_id}\x1f{k}"));
        if let Some(ref idem_key) = composite_idem_key {
            if let Some(existing_state_id) = self.idempotency.get(&wtxn, idem_key)? {
                if let Some(existing_record) = self.states.get(&wtxn, &existing_state_id)? {
                    if existing_record.tenant_id == tenant_id {
                        return Ok(existing_record);
                    }
                }
            }
        }

        let bitmap: RoaringBitmap = allowed_doc_ids.into_iter().collect();
        let normalized_doc_ids: Vec<u32> = bitmap.iter().collect();

        let zed_token = self.next_zed_token();
        let now_epoch = current_epoch_secs();
        let state_id = Uuid::new_v4().to_string();
        let tuple_id = Uuid::new_v4().to_string();

        let tuple = RelationTuple {
            tuple_id: tuple_id.clone(),
            tenant_id: tenant_id.to_string(),
            subject: subject.to_string(),
            relation: relation.to_string(),
            object_namespace: object_namespace.to_string(),
            allowed_doc_ids: normalized_doc_ids.clone(),
            zed_token,
        };

        let payload_json = json!({
            "tuple_id": tuple_id,
            "subject": subject,
            "relation": relation,
            "object_namespace": object_namespace,
            "allowed_doc_ids": normalized_doc_ids,
            "bitmap_cardinality": bitmap.len(),
        });

        let mut record = RebacStateRecord {
            id: state_id.clone(),
            tenant_id: tenant_id.to_string(),
            idempotency_key: idempotency_key.map(ToString::to_string),
            status: "GRANTED".to_string(),
            zed_token,
            payload_json,
            audit_checksum: String::new(),
            degraded_fallback_used: false,
            created_at_epoch: now_epoch,
            updated_at_epoch: now_epoch,
        };
        record.audit_checksum = compute_state_checksum(&record)?;

        self.tuples.put(&mut wtxn, &tuple.tuple_id, &tuple)?;
        self.states.put(&mut wtxn, &record.id, &record)?;
        if let Some(ref idem_key) = composite_idem_key {
            self.idempotency.put(&mut wtxn, idem_key, &record.id)?;
        }
        wtxn.commit()?;

        Ok(record)
    }

    /// Evaluates the `RoaringBitmap` authorization pre-filter for a candidate document set.
    ///
    /// - Strictly isolates tuples by `tenant_id` (zero cross-tenant leakage).
    /// - When `simulate_pool_degraded` is `true`, fails closed with an empty allowed set
    ///   and attaches the deterministic `[SES-2]` fallback envelope.
    /// - When `simulate_pool_degraded` is `false` and `min_zed_token` exceeds the
    ///   tenant's observed `zed_token`, fails closed with [`RebacError::StaleZedToken`].
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_prefilter(
        &self,
        tenant_id: &str,
        subject: &str,
        relation: &str,
        object_namespace: &str,
        candidate_doc_ids: &[u32],
        min_zed_token: Option<u64>,
        simulate_pool_degraded: bool,
    ) -> Result<PrefilterEvaluation, RebacError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("subject", subject)?;
        validate_non_empty("relation", relation)?;
        validate_non_empty("object_namespace", object_namespace)?;

        let candidate_bitmap: RoaringBitmap = candidate_doc_ids.iter().copied().collect();
        let candidate_count = candidate_bitmap.len();

        let rtxn = self.env.read_txn()?;
        let mut tenant_max_zed: u64 = 0;
        let mut authorized_bitmap = RoaringBitmap::new();

        for entry in self.tuples.iter(&rtxn)? {
            let (_, tuple): (&str, RelationTuple) = entry?;
            if tuple.tenant_id != tenant_id {
                continue;
            }
            if tuple.zed_token > tenant_max_zed {
                tenant_max_zed = tuple.zed_token;
            }
            if !simulate_pool_degraded
                && tuple.subject == subject
                && tuple.relation == relation
                && tuple.object_namespace == object_namespace
            {
                let tuple_bitmap: RoaringBitmap = tuple.allowed_doc_ids.iter().copied().collect();
                authorized_bitmap |= tuple_bitmap;
            }
        }

        if simulate_pool_degraded {
            let correlation_id = compute_deterministic_correlation_id(
                tenant_id,
                subject,
                relation,
                object_namespace,
                &candidate_bitmap,
                min_zed_token,
            );
            let envelope = DegradedFallbackEnvelope {
                code: FALLBACK_CODE_PROVIDER_UNAVAILABLE.to_string(),
                degraded_fallback_used: true,
                correlation_id,
            };
            let audit_checksum = compute_evaluation_checksum(
                tenant_id,
                subject,
                relation,
                object_namespace,
                &[],
                tenant_max_zed,
                true,
                Some(&envelope),
            );
            return Ok(PrefilterEvaluation {
                tenant_id: tenant_id.to_string(),
                subject: subject.to_string(),
                relation: relation.to_string(),
                object_namespace: object_namespace.to_string(),
                allowed_doc_ids: Vec::new(),
                candidate_count,
                authorized_count: 0,
                matched_count: 0,
                observed_zed_token: tenant_max_zed,
                degraded_fallback_used: true,
                fallback_envelope: Some(envelope),
                audit_checksum,
            });
        }

        if let Some(required) = min_zed_token {
            if tenant_max_zed < required {
                return Err(RebacError::StaleZedToken { required, observed: tenant_max_zed });
            }
        }

        let matched_bitmap = &candidate_bitmap & &authorized_bitmap;
        let allowed_doc_ids: Vec<u32> = matched_bitmap.iter().collect();
        let audit_checksum = compute_evaluation_checksum(
            tenant_id,
            subject,
            relation,
            object_namespace,
            &allowed_doc_ids,
            tenant_max_zed,
            false,
            None,
        );

        Ok(PrefilterEvaluation {
            tenant_id: tenant_id.to_string(),
            subject: subject.to_string(),
            relation: relation.to_string(),
            object_namespace: object_namespace.to_string(),
            allowed_doc_ids,
            candidate_count,
            authorized_count: authorized_bitmap.len(),
            matched_count: matched_bitmap.len(),
            observed_zed_token: tenant_max_zed,
            degraded_fallback_used: false,
            fallback_envelope: None,
            audit_checksum,
        })
    }

    /// Lists all `RebacStateRecord` entries belonging to `tenant_id`, ordered by `zed_token`.
    pub fn list_states(&self, tenant_id: &str) -> Result<Vec<RebacStateRecord>, RebacError> {
        validate_non_empty("tenant_id", tenant_id)?;

        let rtxn = self.env.read_txn()?;
        let mut records = Vec::new();
        for entry in self.states.iter(&rtxn)? {
            let (_, record): (&str, RebacStateRecord) = entry?;
            if record.tenant_id == tenant_id {
                records.push(record);
            }
        }
        records.sort_by(|a, b| a.zed_token.cmp(&b.zed_token).then_with(|| a.id.cmp(&b.id)));
        Ok(records)
    }

    /// Lists all `RelationTuple` entries belonging to `tenant_id`, ordered by `zed_token`.
    pub fn list_tuples(&self, tenant_id: &str) -> Result<Vec<RelationTuple>, RebacError> {
        validate_non_empty("tenant_id", tenant_id)?;

        let rtxn = self.env.read_txn()?;
        let mut tuples = Vec::new();
        for entry in self.tuples.iter(&rtxn)? {
            let (_, tuple): (&str, RelationTuple) = entry?;
            if tuple.tenant_id == tenant_id {
                tuples.push(tuple);
            }
        }
        tuples.sort_by(|a, b| {
            a.zed_token.cmp(&b.zed_token).then_with(|| a.tuple_id.cmp(&b.tuple_id))
        });
        Ok(tuples)
    }

    /// Fetches a single `RebacStateRecord` by `id`, enforcing `record.tenant_id == tenant_id`.
    pub fn get_state(&self, tenant_id: &str, id: &str) -> Result<RebacStateRecord, RebacError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("id", id)?;

        let rtxn = self.env.read_txn()?;
        match self.states.get(&rtxn, id)? {
            Some(record) if record.tenant_id == tenant_id => Ok(record),
            _ => Err(RebacError::NotFound { id: id.to_string() }),
        }
    }

    /// Updates `status` and `payload_json` of a tenant-owned `RebacStateRecord`.
    ///
    /// Enforces `record.tenant_id == tenant_id`, advances `zed_token`, and recomputes
    /// the SHA-256 `audit_checksum`.
    pub fn update_state(
        &self,
        tenant_id: &str,
        id: &str,
        status: &str,
        payload_json: Value,
    ) -> Result<RebacStateRecord, RebacError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("id", id)?;
        validate_non_empty("status", status)?;

        let mut wtxn = self.env.write_txn()?;
        let existing = match self.states.get(&wtxn, id)? {
            Some(record) if record.tenant_id == tenant_id => record,
            _ => return Err(RebacError::NotFound { id: id.to_string() }),
        };

        let mut updated = RebacStateRecord {
            id: existing.id,
            tenant_id: existing.tenant_id,
            idempotency_key: existing.idempotency_key,
            status: status.to_string(),
            zed_token: self.next_zed_token(),
            payload_json,
            audit_checksum: String::new(),
            degraded_fallback_used: existing.degraded_fallback_used,
            created_at_epoch: existing.created_at_epoch,
            updated_at_epoch: current_epoch_secs(),
        };
        updated.audit_checksum = compute_state_checksum(&updated)?;

        self.states.put(&mut wtxn, id, &updated)?;
        wtxn.commit()?;

        Ok(updated)
    }

    /// Deletes a tenant-owned `RebacStateRecord`, enforcing `record.tenant_id == tenant_id`.
    pub fn delete_state(&self, tenant_id: &str, id: &str) -> Result<bool, RebacError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("id", id)?;

        let mut wtxn = self.env.write_txn()?;
        let existing = match self.states.get(&wtxn, id)? {
            Some(record) if record.tenant_id == tenant_id => record,
            _ => return Err(RebacError::NotFound { id: id.to_string() }),
        };

        let deleted = self.states.delete(&mut wtxn, id)?;
        if let Some(ref idem_key) = existing.idempotency_key {
            let composite = format!("{tenant_id}\x1f{idem_key}");
            let _ = self.idempotency.delete(&mut wtxn, &composite)?;
        }
        wtxn.commit()?;

        Ok(deleted)
    }

    fn next_zed_token(&self) -> u64 {
        self.current_zed_token.fetch_add(1, Ordering::SeqCst) + 1
    }
}

/// Computes the deterministic SHA-256 hex audit checksum for a [`RebacStateRecord`].
pub fn compute_state_checksum(record: &RebacStateRecord) -> Result<String, RebacError> {
    let payload_serialized = serde_json::to_string(&record.payload_json)?;
    let mut hasher = Sha256::new();
    hasher.update(b"granola_core_f02_state_f02:v1:");
    hasher.update(record.id.as_bytes());
    hasher.update(b"|");
    hasher.update(record.tenant_id.as_bytes());
    hasher.update(b"|");
    if let Some(ref key) = record.idempotency_key {
        hasher.update(key.as_bytes());
    }
    hasher.update(b"|");
    hasher.update(record.status.as_bytes());
    hasher.update(b"|");
    hasher.update(record.zed_token.to_be_bytes());
    hasher.update(b"|");
    hasher.update(payload_serialized.as_bytes());
    hasher.update(b"|");
    hasher.update([u8::from(record.degraded_fallback_used)]);
    hasher.update(b"|");
    hasher.update(record.created_at_epoch.to_be_bytes());
    hasher.update(b"|");
    hasher.update(record.updated_at_epoch.to_be_bytes());
    Ok(hex::encode(hasher.finalize()))
}

/// Verifies that `record.audit_checksum` matches its recomputed SHA-256 checksum.
pub fn verify_state_checksum(record: &RebacStateRecord) -> Result<bool, RebacError> {
    let expected = compute_state_checksum(record)?;
    Ok(expected == record.audit_checksum)
}

#[allow(clippy::too_many_arguments)]
fn compute_evaluation_checksum(
    tenant_id: &str,
    subject: &str,
    relation: &str,
    object_namespace: &str,
    allowed_doc_ids: &[u32],
    observed_zed_token: u64,
    degraded_fallback_used: bool,
    fallback_envelope: Option<&DegradedFallbackEnvelope>,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"granola_core_f02_prefilter_eval:v1:");
    hasher.update(tenant_id.as_bytes());
    hasher.update(b"|");
    hasher.update(subject.as_bytes());
    hasher.update(b"|");
    hasher.update(relation.as_bytes());
    hasher.update(b"|");
    hasher.update(object_namespace.as_bytes());
    hasher.update(b"|");
    for doc_id in allowed_doc_ids {
        hasher.update(doc_id.to_be_bytes());
    }
    hasher.update(b"|");
    hasher.update(observed_zed_token.to_be_bytes());
    hasher.update(b"|");
    hasher.update([u8::from(degraded_fallback_used)]);
    if let Some(env) = fallback_envelope {
        hasher.update(b"|");
        hasher.update(env.code.as_bytes());
        hasher.update(b"|");
        hasher.update(env.correlation_id.as_bytes());
    }
    hex::encode(hasher.finalize())
}

fn compute_deterministic_correlation_id(
    tenant_id: &str,
    subject: &str,
    relation: &str,
    object_namespace: &str,
    candidate_bitmap: &RoaringBitmap,
    min_zed_token: Option<u64>,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"ses2:");
    hasher.update(FALLBACK_CODE_PROVIDER_UNAVAILABLE.as_bytes());
    hasher.update(b"|");
    hasher.update(tenant_id.as_bytes());
    hasher.update(b"|");
    hasher.update(subject.as_bytes());
    hasher.update(b"|");
    hasher.update(relation.as_bytes());
    hasher.update(b"|");
    hasher.update(object_namespace.as_bytes());
    hasher.update(b"|");
    for doc_id in candidate_bitmap.iter() {
        hasher.update(doc_id.to_be_bytes());
    }
    hasher.update(b"|");
    if let Some(min_zed) = min_zed_token {
        hasher.update(min_zed.to_be_bytes());
    }
    let digest = hex::encode(hasher.finalize());
    format!("ses2-{}", &digest[..16])
}

fn validate_non_empty(field: &str, value: &str) -> Result<(), RebacError> {
    if value.trim().is_empty() {
        return Err(RebacError::Validation(format!("{field} must not be empty")));
    }
    Ok(())
}

fn current_epoch_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn open_temp_store() -> (TempDir, RebacPrefilterStore) {
        let dir = TempDir::new().expect("tempdir creation should succeed");
        let store = RebacPrefilterStore::open(dir.path()).expect("store open should succeed");
        (dir, store)
    }

    #[test]
    fn test_lmdb_persistence_across_reopen() {
        let dir = TempDir::new().expect("tempdir");
        let first_id: String;
        let first_zed: u64;

        {
            let store = RebacPrefilterStore::open(dir.path()).expect("initial open");
            let rec = store
                .grant_tuple(
                    "tenant-alpha",
                    "user:alice",
                    "viewer",
                    "meeting_note",
                    vec![10, 20, 30],
                    Some("idem-persist-1"),
                )
                .expect("grant tuple");
            first_id = rec.id;
            first_zed = rec.zed_token;
            assert_eq!(first_zed, 1);
        }

        let reopened = RebacPrefilterStore::open(dir.path()).expect("reopen store");
        assert_eq!(reopened.current_zed_token(), first_zed);

        let fetched = reopened
            .get_state("tenant-alpha", &first_id)
            .expect("persisted state should be readable after reopen");
        assert_eq!(fetched.id, first_id);
        assert_eq!(fetched.zed_token, first_zed);
        assert!(verify_state_checksum(&fetched).expect("checksum check"));

        let eval = reopened
            .evaluate_prefilter(
                "tenant-alpha",
                "user:alice",
                "viewer",
                "meeting_note",
                &[5, 10, 25, 30],
                Some(first_zed),
                false,
            )
            .expect("prefilter eval after reopen");
        assert_eq!(eval.allowed_doc_ids, vec![10, 30]);

        let second = reopened
            .grant_tuple(
                "tenant-alpha",
                "user:alice",
                "viewer",
                "meeting_note",
                vec![40],
                Some("idem-persist-2"),
            )
            .expect("second grant after reopen");
        assert_eq!(second.zed_token, first_zed + 1);
    }

    #[test]
    fn test_roaring_bitmap_intersection_and_union_accuracy() {
        let (_dir, store) = open_temp_store();

        store
            .grant_tuple(
                "tenant-1",
                "user:bob",
                "editor",
                "transcript",
                vec![100, 2, 50, 2, 100],
                None,
            )
            .expect("grant 1");
        store
            .grant_tuple(
                "tenant-1",
                "user:bob",
                "editor",
                "transcript",
                vec![50, 75, 200, 999],
                None,
            )
            .expect("grant 2");
        // Different relation should not be unioned.
        store
            .grant_tuple("tenant-1", "user:bob", "owner", "transcript", vec![777], None)
            .expect("grant 3");

        let eval = store
            .evaluate_prefilter(
                "tenant-1",
                "user:bob",
                "editor",
                "transcript",
                &[999, 777, 50, 2, 50, 1],
                None,
                false,
            )
            .expect("evaluate prefilter");

        assert_eq!(eval.allowed_doc_ids, vec![2, 50, 999]);
        assert_eq!(eval.candidate_count, 5);
        assert_eq!(eval.authorized_count, 6);
        assert_eq!(eval.matched_count, 3);
        assert!(!eval.degraded_fallback_used);
        assert!(eval.fallback_envelope.is_none());
    }

    #[test]
    fn test_roaring_bitmap_empty_intersection_and_empty_candidates() {
        let (_dir, store) = open_temp_store();
        store
            .grant_tuple("tenant-1", "user:carol", "viewer", "doc", vec![1, 2, 3], None)
            .expect("grant");

        let disjoint = store
            .evaluate_prefilter(
                "tenant-1",
                "user:carol",
                "viewer",
                "doc",
                &[10, 20, 30],
                None,
                false,
            )
            .expect("disjoint eval");
        assert!(disjoint.allowed_doc_ids.is_empty());
        assert_eq!(disjoint.matched_count, 0);
        assert_eq!(disjoint.authorized_count, 3);

        let empty_candidates = store
            .evaluate_prefilter("tenant-1", "user:carol", "viewer", "doc", &[], None, false)
            .expect("empty candidates eval");
        assert!(empty_candidates.allowed_doc_ids.is_empty());
        assert_eq!(empty_candidates.candidate_count, 0);
        assert_eq!(empty_candidates.matched_count, 0);
    }

    #[test]
    fn test_idempotency_deduplication_same_tenant() {
        let (_dir, store) = open_temp_store();

        let first = store
            .grant_tuple("tenant-idem", "user:dave", "viewer", "note", vec![11, 22], Some("req-42"))
            .expect("first grant");
        let second = store
            .grant_tuple(
                "tenant-idem",
                "user:dave",
                "viewer",
                "note",
                vec![11, 22, 33],
                Some("req-42"),
            )
            .expect("duplicate grant");

        assert_eq!(first, second);
        assert_eq!(store.list_states("tenant-idem").expect("list states").len(), 1);
        assert_eq!(store.list_tuples("tenant-idem").expect("list tuples").len(), 1);
    }

    #[test]
    fn test_idempotency_scoped_per_tenant() {
        let (_dir, store) = open_temp_store();

        let t1 = store
            .grant_tuple("tenant-a", "user:erin", "viewer", "note", vec![1], Some("shared-key"))
            .expect("tenant-a grant");
        let t2 = store
            .grant_tuple("tenant-b", "user:erin", "viewer", "note", vec![2], Some("shared-key"))
            .expect("tenant-b grant");

        assert_ne!(t1.id, t2.id);
        assert_eq!(t1.tenant_id, "tenant-a");
        assert_eq!(t2.tenant_id, "tenant-b");
        assert_eq!(store.list_states("tenant-a").expect("list a").len(), 1);
        assert_eq!(store.list_states("tenant-b").expect("list b").len(), 1);
    }

    #[test]
    fn test_cross_tenant_idor_isolation_prefilter() {
        let (_dir, store) = open_temp_store();

        store
            .grant_tuple(
                "tenant-a",
                "user:frank",
                "viewer",
                "secret_doc",
                vec![101, 102, 103],
                None,
            )
            .expect("grant tenant-a");

        let eval_b = store
            .evaluate_prefilter(
                "tenant-b",
                "user:frank",
                "viewer",
                "secret_doc",
                &[101, 102, 103],
                None,
                false,
            )
            .expect("eval tenant-b");

        assert!(eval_b.allowed_doc_ids.is_empty());
        assert_eq!(eval_b.authorized_count, 0);
        assert_eq!(eval_b.matched_count, 0);
        assert_eq!(eval_b.observed_zed_token, 0);
    }

    #[test]
    fn test_cross_tenant_idor_isolation_crud() {
        let (_dir, store) = open_temp_store();

        let rec_a = store
            .grant_tuple("tenant-a", "user:grace", "editor", "doc", vec![7], None)
            .expect("grant tenant-a");

        assert!(matches!(store.get_state("tenant-b", &rec_a.id), Err(RebacError::NotFound { .. })));
        assert!(matches!(
            store.update_state("tenant-b", &rec_a.id, "REVOKED", json!({"tamper": true})),
            Err(RebacError::NotFound { .. })
        ));
        assert!(matches!(
            store.delete_state("tenant-b", &rec_a.id),
            Err(RebacError::NotFound { .. })
        ));
        assert!(store.list_states("tenant-b").expect("list b").is_empty());

        // Original tenant-a record remains untouched.
        let intact = store.get_state("tenant-a", &rec_a.id).expect("get a");
        assert_eq!(intact.status, "GRANTED");
        assert_eq!(intact.audit_checksum, rec_a.audit_checksum);
    }

    #[test]
    fn test_crud_lifecycle_create_read_update_delete() {
        let (_dir, store) = open_temp_store();

        let created = store
            .grant_tuple(
                "tenant-crud",
                "user:heidi",
                "viewer",
                "note",
                vec![5, 6],
                Some("crud-key-1"),
            )
            .expect("create");
        assert_eq!(created.status, "GRANTED");
        assert_eq!(store.list_states("tenant-crud").expect("list").len(), 1);

        let fetched = store.get_state("tenant-crud", &created.id).expect("get created");
        assert_eq!(fetched, created);

        let updated = store
            .update_state(
                "tenant-crud",
                &created.id,
                "SUSPENDED",
                json!({"reason": "policy_review"}),
            )
            .expect("update");
        assert_eq!(updated.status, "SUSPENDED");
        assert_eq!(updated.payload_json, json!({"reason": "policy_review"}));
        assert!(updated.zed_token > created.zed_token);
        assert_ne!(updated.audit_checksum, created.audit_checksum);
        assert!(verify_state_checksum(&updated).expect("updated checksum valid"));

        let deleted = store.delete_state("tenant-crud", &created.id).expect("delete");
        assert!(deleted);
        assert!(matches!(
            store.get_state("tenant-crud", &created.id),
            Err(RebacError::NotFound { .. })
        ));
        assert!(store.list_states("tenant-crud").expect("list after delete").is_empty());
    }

    #[test]
    fn test_zed_token_consistency_fail_closed_on_stale() {
        let (_dir, store) = open_temp_store();

        let rec = store
            .grant_tuple("tenant-zed", "user:ivan", "viewer", "doc", vec![42], None)
            .expect("grant");

        let stale_err = store
            .evaluate_prefilter(
                "tenant-zed",
                "user:ivan",
                "viewer",
                "doc",
                &[42],
                Some(rec.zed_token + 5),
                false,
            )
            .expect_err("stale zed_token must fail closed");

        assert!(matches!(
            stale_err,
            RebacError::StaleZedToken { required, observed }
            if required == rec.zed_token + 5 && observed == rec.zed_token
        ));

        let ok_eval = store
            .evaluate_prefilter(
                "tenant-zed",
                "user:ivan",
                "viewer",
                "doc",
                &[42],
                Some(rec.zed_token),
                false,
            )
            .expect("exact zed_token should succeed");
        assert_eq!(ok_eval.allowed_doc_ids, vec![42]);
    }

    #[test]
    fn test_deterministic_ses2_degraded_fallback_envelope() {
        let (_dir, store) = open_temp_store();

        store
            .grant_tuple("tenant-fb", "user:judy", "viewer", "doc", vec![1, 2, 3], None)
            .expect("grant");

        let eval1 = store
            .evaluate_prefilter(
                "tenant-fb",
                "user:judy",
                "viewer",
                "doc",
                &[1, 2, 3],
                Some(999),
                true,
            )
            .expect("degraded eval 1");
        let eval2 = store
            .evaluate_prefilter(
                "tenant-fb",
                "user:judy",
                "viewer",
                "doc",
                &[3, 1, 2],
                Some(999),
                true,
            )
            .expect("degraded eval 2");

        assert!(eval1.allowed_doc_ids.is_empty());
        assert_eq!(eval1.matched_count, 0);
        assert!(eval1.degraded_fallback_used);

        let env1 = eval1.fallback_envelope.as_ref().expect("fallback envelope present");
        let env2 = eval2.fallback_envelope.as_ref().expect("fallback envelope present");

        assert_eq!(env1.code, FALLBACK_CODE_PROVIDER_UNAVAILABLE);
        assert!(env1.degraded_fallback_used);
        assert!(env1.correlation_id.starts_with("ses2-"));
        assert_eq!(env1, env2);
        assert_eq!(eval1.audit_checksum, eval2.audit_checksum);
    }

    #[test]
    fn test_sha256_audit_checksum_integrity_and_tamper_detection() {
        let (_dir, store) = open_temp_store();

        let mut rec = store
            .grant_tuple("tenant-chk", "user:mallory", "viewer", "doc", vec![9], None)
            .expect("grant");

        assert_eq!(rec.audit_checksum.len(), 64);
        assert!(rec.audit_checksum.chars().all(|c| c.is_ascii_hexdigit()));
        assert!(verify_state_checksum(&rec).expect("valid checksum"));

        rec.status = "TAMPERED".to_string();
        assert!(!verify_state_checksum(&rec).expect("tampered status detected"));
    }

    #[test]
    fn test_validation_rejects_empty_identifiers() {
        let (_dir, store) = open_temp_store();

        assert!(matches!(
            store.grant_tuple("   ", "u", "r", "ns", vec![1], None),
            Err(RebacError::Validation(_))
        ));
        assert!(matches!(
            store.grant_tuple("t", "", "r", "ns", vec![1], None),
            Err(RebacError::Validation(_))
        ));
        assert!(matches!(
            store.grant_tuple("t", "u", "", "ns", vec![1], None),
            Err(RebacError::Validation(_))
        ));
        assert!(matches!(
            store.grant_tuple("t", "u", "r", "", vec![1], None),
            Err(RebacError::Validation(_))
        ));
        assert!(matches!(
            store.grant_tuple("t", "u", "r", "ns", vec![1], Some("   ")),
            Err(RebacError::Validation(_))
        ));
        assert!(matches!(store.list_states(""), Err(RebacError::Validation(_))));
        assert!(matches!(store.get_state("t", ""), Err(RebacError::Validation(_))));
        assert!(matches!(
            store.update_state("t", "id", "", json!({})),
            Err(RebacError::Validation(_))
        ));
        assert!(matches!(store.delete_state("t", "  "), Err(RebacError::Validation(_))));
    }
}
