use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use heed::types::Str;
use heed::{Database, Env, EnvOpenOptions, RoTxn, RwTxn, WithoutTls};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub const SCHEMA_VERSION: &str = "20261219_batch9_f44_v1";
pub const CLOUD_EVENT_SPECVERSION: &str = "1.0";
pub const CLOUD_EVENT_SOURCE: &str = "urn:strataiq:r24:rebac-bitmap-acl";
pub const CLOUD_EVENT_TYPE: &str =
    "com.strataiq.r24.pre_filter_r22_rebac_roaring_bitmap_acl_engine.v1";

const DB_POLICIES: &str = "policies";
const DB_IDEMPOTENCY: &str = "idempotency";
const DB_EVENTS: &str = "events";
const DB_DEGRADED: &str = "degraded";
const DB_META: &str = "meta";
const META_SCHEMA_VERSION_KEY: &str = "schema_version";
const DEFAULT_MAP_SIZE_BYTES: usize = 64 * 1024 * 1024;
const MAX_DBS: u32 = 8;

/// Error type for R24-F44 Pre-Filter R22 ReBAC Roaring-Bitmap ACL Engine.
#[derive(Debug, Error)]
pub enum RebacBitmapError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("storage error: {0}")]
    Storage(String),
}

/// Deterministic roaring-style compressed bitmap using 16-bit high keys
/// mapped to sorted, deduplicated 16-bit low-value containers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CompressedBitmap {
    containers: BTreeMap<u16, Vec<u16>>,
}

impl CompressedBitmap {
    pub fn new() -> Self {
        Self { containers: BTreeMap::new() }
    }

    pub fn from_doc_ids(doc_ids: &[u32]) -> Self {
        let mut containers: BTreeMap<u16, Vec<u16>> = BTreeMap::new();
        for &doc_id in doc_ids {
            let high = (doc_id >> 16) as u16;
            let low = (doc_id & 0xFFFF) as u16;
            containers.entry(high).or_default().push(low);
        }
        for values in containers.values_mut() {
            values.sort_unstable();
            values.dedup();
        }
        Self { containers }
    }

    pub fn to_doc_ids(&self) -> Vec<u32> {
        let mut out = Vec::with_capacity(self.len());
        for (&high, lows) in &self.containers {
            let prefix = u32::from(high) << 16;
            for &low in lows {
                out.push(prefix | u32::from(low));
            }
        }
        out
    }

    pub fn intersect(&self, other: &Self) -> Self {
        let mut result = BTreeMap::new();
        for (&high, a) in &self.containers {
            if let Some(b) = other.containers.get(&high) {
                let lows = intersect_sorted(a, b);
                if !lows.is_empty() {
                    result.insert(high, lows);
                }
            }
        }
        Self { containers: result }
    }

    pub fn union(&self, other: &Self) -> Self {
        let mut result = BTreeMap::new();
        let mut iter_a = self.containers.iter().peekable();
        let mut iter_b = other.containers.iter().peekable();

        while let (Some(&(&ha, a)), Some(&(&hb, b))) = (iter_a.peek(), iter_b.peek()) {
            match ha.cmp(&hb) {
                std::cmp::Ordering::Less => {
                    result.insert(ha, a.clone());
                    iter_a.next();
                }
                std::cmp::Ordering::Greater => {
                    result.insert(hb, b.clone());
                    iter_b.next();
                }
                std::cmp::Ordering::Equal => {
                    let lows = union_sorted(a, b);
                    if !lows.is_empty() {
                        result.insert(ha, lows);
                    }
                    iter_a.next();
                    iter_b.next();
                }
            }
        }

        for (&ha, a) in iter_a {
            result.insert(ha, a.clone());
        }
        for (&hb, b) in iter_b {
            result.insert(hb, b.clone());
        }

        Self { containers: result }
    }

    pub fn difference(&self, other: &Self) -> Self {
        let mut result = BTreeMap::new();
        for (&high, a) in &self.containers {
            match other.containers.get(&high) {
                Some(b) => {
                    let lows = difference_sorted(a, b);
                    if !lows.is_empty() {
                        result.insert(high, lows);
                    }
                }
                None => {
                    if !a.is_empty() {
                        result.insert(high, a.clone());
                    }
                }
            }
        }
        Self { containers: result }
    }

    pub fn contains(&self, doc_id: u32) -> bool {
        let high = (doc_id >> 16) as u16;
        let low = (doc_id & 0xFFFF) as u16;
        self.containers.get(&high).is_some_and(|lows| lows.binary_search(&low).is_ok())
    }

    pub fn len(&self) -> usize {
        self.containers.values().map(Vec::len).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.containers.values().all(Vec::is_empty)
    }
}

fn intersect_sorted(a: &[u16], b: &[u16]) -> Vec<u16> {
    let mut out = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
            std::cmp::Ordering::Equal => {
                out.push(a[i]);
                i += 1;
                j += 1;
            }
        }
    }
    out
}

fn union_sorted(a: &[u16], b: &[u16]) -> Vec<u16> {
    let mut out = Vec::with_capacity(a.len() + b.len());
    let (mut i, mut j) = (0, 0);
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Less => {
                out.push(a[i]);
                i += 1;
            }
            std::cmp::Ordering::Greater => {
                out.push(b[j]);
                j += 1;
            }
            std::cmp::Ordering::Equal => {
                out.push(a[i]);
                i += 1;
                j += 1;
            }
        }
    }
    out.extend_from_slice(&a[i..]);
    out.extend_from_slice(&b[j..]);
    out
}

fn difference_sorted(a: &[u16], b: &[u16]) -> Vec<u16> {
    let mut out = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Less => {
                out.push(a[i]);
                i += 1;
            }
            std::cmp::Ordering::Greater => j += 1,
            std::cmp::Ordering::Equal => {
                i += 1;
                j += 1;
            }
        }
    }
    out.extend_from_slice(&a[i..]);
    out
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct PrincipalAclBitmap {
    pub principal_id: String,
    pub allowed_doc_ids: Vec<u32>,
    pub denied_doc_ids: Vec<u32>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct RebacBitmapPolicyRecord {
    pub id: String,
    pub tenant_id: String,
    pub index_uid: String,
    pub r22_sync_revision: u64,
    pub principals: Vec<PrincipalAclBitmap>,
    pub bitmap_digest_sha256: String,
    pub version: u64,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct CreateRebacPolicyInput {
    pub id: Option<String>,
    pub index_uid: String,
    pub r22_sync_revision: u64,
    pub principals: Vec<PrincipalAclBitmap>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct UpdateRebacPolicyInput {
    pub expected_version: u64,
    pub r22_sync_revision: Option<u64>,
    pub principals: Option<Vec<PrincipalAclBitmap>>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct PreFilterInput {
    pub principal_ids: Vec<String>,
    pub candidate_doc_ids: Vec<u32>,
    pub min_sync_revision: Option<u64>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct PreFilterResult {
    pub policy_id: String,
    pub authorized_doc_ids: Vec<u32>,
    pub blocked_count: usize,
    pub r22_sync_revision: u64,
    pub zero_leakage_verified: bool,
    pub degraded_mode: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct DegradedModeState {
    pub tenant_id: String,
    pub degraded: bool,
    pub reason: Option<String>,
    pub updated_at_ms: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct CloudEventEnvelope {
    pub specversion: String,
    pub id: String,
    pub source: String,
    pub r#type: String,
    pub subject: String,
    pub time_ms: u64,
    pub tenant_id: String,
    pub actor_id: String,
    pub data: serde_json::Value,
}

pub struct RebacBitmapStore {
    env: Env<WithoutTls>,
    policies: Database<'static, Str, Str>,
    idempotency: Database<'static, Str, Str>,
    events: Database<'static, Str, Str>,
    degraded: Database<'static, Str, Str>,
    meta: Database<'static, Str, Str>,
}

impl RebacBitmapStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, RebacBitmapError> {
        let dir = path.as_ref();
        fs::create_dir_all(dir)
            .map_err(|e| RebacBitmapError::Storage(format!("failed to create dir: {e}")))?;

        let mut opts = EnvOpenOptions::new().read_txn_without_tls();
        opts.max_dbs(MAX_DBS).map_size(DEFAULT_MAP_SIZE_BYTES);
        let env: Env<WithoutTls> = unsafe { opts.open(dir) }
            .map_err(|e| RebacBitmapError::Storage(format!("failed to open lmdb env: {e}")))?;

        let wtxn = env
            .write_txn()
            .map_err(|e| RebacBitmapError::Storage(format!("failed to start write txn: {e}")))?;

        let heed::CommitOrAbort::Commit((policies, idempotency, events, degraded, meta)) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, heed::Error> {
                let policies = dbo.create_database::<Str, Str>(wtxn, Some(DB_POLICIES))?;
                let idempotency = dbo.create_database::<Str, Str>(wtxn, Some(DB_IDEMPOTENCY))?;
                let events = dbo.create_database::<Str, Str>(wtxn, Some(DB_EVENTS))?;
                let degraded = dbo.create_database::<Str, Str>(wtxn, Some(DB_DEGRADED))?;
                let meta = dbo.create_database::<Str, Str>(wtxn, Some(DB_META))?;
                if meta.get(wtxn, META_SCHEMA_VERSION_KEY)?.is_none() {
                    meta.put(wtxn, META_SCHEMA_VERSION_KEY, SCHEMA_VERSION)?;
                }
                Ok(heed::CommitOrAbort::<_, ()>::Commit((
                    policies,
                    idempotency,
                    events,
                    degraded,
                    meta,
                )))
            })
            .map_err(|e| RebacBitmapError::Storage(format!("lmdb init failed: {e:?}")))?
        else {
            return Err(RebacBitmapError::Storage("lmdb init aborted".to_string()));
        };

        Ok(Self { env, policies, idempotency, events, degraded, meta })
    }

    pub fn schema_version(&self) -> Result<Option<String>, RebacBitmapError> {
        let rtxn =
            self.env.read_txn().map_err(|e| RebacBitmapError::Storage(format!("read txn: {e}")))?;
        self.meta
            .get(&rtxn, META_SCHEMA_VERSION_KEY)
            .map(|opt| opt.map(str::to_owned))
            .map_err(|e| RebacBitmapError::Storage(format!("read schema version: {e}")))
    }

    pub fn create_policy(
        &self,
        tenant_id: &str,
        actor_id: &str,
        idempotency_key: Option<&str>,
        input: CreateRebacPolicyInput,
    ) -> Result<(RebacBitmapPolicyRecord, bool), RebacBitmapError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("actor_id", actor_id)?;
        validate_non_empty("index_uid", &input.index_uid)?;

        let normalized_idem = match idempotency_key {
            Some(k) => {
                validate_non_empty("idempotency_key", k)?;
                Some(k)
            }
            None => None,
        };

        let normalized_principals = normalize_principals(input.principals)?;

        let mut wtxn = self
            .env
            .write_txn()
            .map_err(|e| RebacBitmapError::Storage(format!("write txn: {e}")))?;

        if let Some(idem_key) = normalized_idem {
            let scoped_idem = composite_key(tenant_id, idem_key);
            if let Some(existing_id) = self
                .idempotency
                .get(&wtxn, &scoped_idem)
                .map_err(|e| RebacBitmapError::Storage(format!("read idempotency: {e}")))?
            {
                let scoped_policy = composite_key(tenant_id, existing_id);
                if let Some(record) =
                    get_json::<RebacBitmapPolicyRecord>(&self.policies, &wtxn, &scoped_policy)?
                {
                    return Ok((record, true));
                }
            }
        }

        let policy_id = match input.id {
            Some(id) => {
                validate_non_empty("id", &id)?;
                id
            }
            None => Uuid::new_v4().to_string(),
        };

        let scoped_policy_key = composite_key(tenant_id, &policy_id);
        if self
            .policies
            .get(&wtxn, &scoped_policy_key)
            .map_err(|e| RebacBitmapError::Storage(format!("check existing policy: {e}")))?
            .is_some()
        {
            return Err(RebacBitmapError::Conflict(format!(
                "policy '{policy_id}' already exists for tenant '{tenant_id}'"
            )));
        }

        let now = now_ms();
        let digest = compute_bitmap_digest(&normalized_principals, input.r22_sync_revision);

        let record = RebacBitmapPolicyRecord {
            id: policy_id.clone(),
            tenant_id: tenant_id.to_owned(),
            index_uid: input.index_uid,
            r22_sync_revision: input.r22_sync_revision,
            principals: normalized_principals,
            bitmap_digest_sha256: digest,
            version: 1,
            created_at_ms: now,
            updated_at_ms: now,
        };

        put_json(&self.policies, &mut wtxn, &scoped_policy_key, &record)?;

        if let Some(idem_key) = normalized_idem {
            let scoped_idem = composite_key(tenant_id, idem_key);
            self.idempotency
                .put(&mut wtxn, &scoped_idem, &policy_id)
                .map_err(|e| RebacBitmapError::Storage(format!("write idempotency: {e}")))?;
        }

        self.append_event(
            &mut wtxn,
            tenant_id,
            actor_id,
            &format!("policy:{policy_id}"),
            now,
            serde_json::json!({
                "action": "policy.created",
                "policy_id": record.id,
                "index_uid": record.index_uid,
                "r22_sync_revision": record.r22_sync_revision,
                "version": record.version,
                "bitmap_digest_sha256": record.bitmap_digest_sha256,
            }),
        )?;

        wtxn.commit()
            .map_err(|e| RebacBitmapError::Storage(format!("commit create_policy: {e}")))?;

        Ok((record, false))
    }

    pub fn get_policy(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<RebacBitmapPolicyRecord, RebacBitmapError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("id", id)?;

        let rtxn =
            self.env.read_txn().map_err(|e| RebacBitmapError::Storage(format!("read txn: {e}")))?;
        let key = composite_key(tenant_id, id);
        get_json(&self.policies, &rtxn, &key)?.ok_or_else(|| {
            RebacBitmapError::NotFound(format!("policy '{id}' not found for tenant '{tenant_id}'"))
        })
    }

    pub fn list_policies(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<RebacBitmapPolicyRecord>, RebacBitmapError> {
        validate_non_empty("tenant_id", tenant_id)?;

        let rtxn =
            self.env.read_txn().map_err(|e| RebacBitmapError::Storage(format!("read txn: {e}")))?;
        let prefix = tenant_prefix(tenant_id);
        let iter = self
            .policies
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| RebacBitmapError::Storage(format!("prefix_iter policies: {e}")))?;

        let mut records = Vec::new();
        for entry in iter {
            let (_, val) = entry
                .map_err(|e| RebacBitmapError::Storage(format!("iterate policies entry: {e}")))?;
            let record: RebacBitmapPolicyRecord = serde_json::from_str(val)
                .map_err(|e| RebacBitmapError::Storage(format!("deserialize policy: {e}")))?;
            records.push(record);
        }
        Ok(records)
    }

    pub fn update_policy(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        input: UpdateRebacPolicyInput,
    ) -> Result<RebacBitmapPolicyRecord, RebacBitmapError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("actor_id", actor_id)?;
        validate_non_empty("id", id)?;

        let mut wtxn = self
            .env
            .write_txn()
            .map_err(|e| RebacBitmapError::Storage(format!("write txn: {e}")))?;
        let key = composite_key(tenant_id, id);

        let mut existing = get_json::<RebacBitmapPolicyRecord>(&self.policies, &wtxn, &key)?
            .ok_or_else(|| {
                RebacBitmapError::NotFound(format!(
                    "policy '{id}' not found for tenant '{tenant_id}'"
                ))
            })?;

        if existing.version != input.expected_version {
            return Err(RebacBitmapError::Conflict(format!(
                "version conflict for policy '{id}': expected {}, current {}",
                input.expected_version, existing.version
            )));
        }

        if let Some(new_rev) = input.r22_sync_revision {
            if new_rev < existing.r22_sync_revision {
                return Err(RebacBitmapError::Conflict(format!(
                    "non-monotonic r22_sync_revision for policy '{id}': current {}, requested {new_rev}",
                    existing.r22_sync_revision
                )));
            }
            existing.r22_sync_revision = new_rev;
        }

        if let Some(new_principals) = input.principals {
            existing.principals = normalize_principals(new_principals)?;
        }

        existing.bitmap_digest_sha256 =
            compute_bitmap_digest(&existing.principals, existing.r22_sync_revision);
        existing.version = existing
            .version
            .checked_add(1)
            .ok_or_else(|| RebacBitmapError::Conflict("policy version overflow".to_owned()))?;
        let now = now_ms();
        existing.updated_at_ms = now;

        put_json(&self.policies, &mut wtxn, &key, &existing)?;

        self.append_event(
            &mut wtxn,
            tenant_id,
            actor_id,
            &format!("policy:{id}"),
            now,
            serde_json::json!({
                "action": "policy.updated",
                "policy_id": existing.id,
                "r22_sync_revision": existing.r22_sync_revision,
                "version": existing.version,
                "bitmap_digest_sha256": existing.bitmap_digest_sha256,
            }),
        )?;

        wtxn.commit()
            .map_err(|e| RebacBitmapError::Storage(format!("commit update_policy: {e}")))?;

        Ok(existing)
    }

    pub fn delete_policy(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
    ) -> Result<(), RebacBitmapError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("actor_id", actor_id)?;
        validate_non_empty("id", id)?;

        let mut wtxn = self
            .env
            .write_txn()
            .map_err(|e| RebacBitmapError::Storage(format!("write txn: {e}")))?;
        let key = composite_key(tenant_id, id);

        let deleted = self
            .policies
            .delete(&mut wtxn, &key)
            .map_err(|e| RebacBitmapError::Storage(format!("delete policy: {e}")))?;
        if !deleted {
            return Err(RebacBitmapError::NotFound(format!(
                "policy '{id}' not found for tenant '{tenant_id}'"
            )));
        }

        // Cascade delete matching idempotency keys for this tenant/policy.
        let idem_prefix = tenant_prefix(tenant_id);
        let keys_to_delete: Vec<String> = {
            let iter = self
                .idempotency
                .prefix_iter(&wtxn, &idem_prefix)
                .map_err(|e| RebacBitmapError::Storage(format!("prefix_iter idempotency: {e}")))?;
            let mut matched = Vec::new();
            for entry in iter {
                let (k, v) = entry.map_err(|e| {
                    RebacBitmapError::Storage(format!("iterate idempotency entry: {e}"))
                })?;
                if v == id {
                    matched.push(k.to_owned());
                }
            }
            matched
        };

        for idem_key in keys_to_delete {
            self.idempotency
                .delete(&mut wtxn, &idem_key)
                .map_err(|e| RebacBitmapError::Storage(format!("delete idempotency key: {e}")))?;
        }

        let now = now_ms();
        self.append_event(
            &mut wtxn,
            tenant_id,
            actor_id,
            &format!("policy:{id}"),
            now,
            serde_json::json!({
                "action": "policy.deleted",
                "policy_id": id,
            }),
        )?;

        wtxn.commit()
            .map_err(|e| RebacBitmapError::Storage(format!("commit delete_policy: {e}")))?;

        Ok(())
    }

    pub fn pre_filter(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        input: PreFilterInput,
    ) -> Result<PreFilterResult, RebacBitmapError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("actor_id", actor_id)?;
        validate_non_empty("id", id)?;

        let rtxn =
            self.env.read_txn().map_err(|e| RebacBitmapError::Storage(format!("read txn: {e}")))?;

        let key = composite_key(tenant_id, id);
        let policy =
            get_json::<RebacBitmapPolicyRecord>(&self.policies, &rtxn, &key)?.ok_or_else(|| {
                RebacBitmapError::NotFound(format!(
                    "policy '{id}' not found for tenant '{tenant_id}'"
                ))
            })?;

        let degraded_mode = self.is_degraded_in_txn(&rtxn, tenant_id)?;

        // Fail-closed: reject stale R22 bitmap revisions to prevent ACL leakage.
        if let Some(min_rev) = input.min_sync_revision {
            if min_rev > policy.r22_sync_revision {
                return Err(RebacBitmapError::Conflict(format!(
                    "stale r22_sync_revision for policy '{id}': required >= {min_rev}, current {}",
                    policy.r22_sync_revision
                )));
            }
        }

        let candidate_bitmap = CompressedBitmap::from_doc_ids(&input.candidate_doc_ids);
        let requested_principals: HashSet<&str> =
            input.principal_ids.iter().map(String::as_str).collect();

        let mut allowed_union = CompressedBitmap::new();
        let mut denied_union = CompressedBitmap::new();

        for p in &policy.principals {
            if requested_principals.contains(p.principal_id.as_str()) {
                let p_allowed = CompressedBitmap::from_doc_ids(&p.allowed_doc_ids);
                let p_denied = CompressedBitmap::from_doc_ids(&p.denied_doc_ids);
                allowed_union = allowed_union.union(&p_allowed);
                denied_union = denied_union.union(&p_denied);
            }
        }

        // Deny ALWAYS overrides allow.
        let effective_allowed = allowed_union.difference(&denied_union);
        let authorized_bitmap = candidate_bitmap.intersect(&effective_allowed);
        let authorized_doc_ids = authorized_bitmap.to_doc_ids();
        let zero_leakage_verified = authorized_doc_ids
            .iter()
            .all(|doc_id| !denied_union.contains(*doc_id) && allowed_union.contains(*doc_id));

        let blocked_count = candidate_bitmap.len().saturating_sub(authorized_doc_ids.len());

        Ok(PreFilterResult {
            policy_id: policy.id,
            authorized_doc_ids,
            blocked_count,
            r22_sync_revision: policy.r22_sync_revision,
            zero_leakage_verified,
            degraded_mode,
        })
    }

    pub fn set_degraded_mode(
        &self,
        tenant_id: &str,
        actor_id: &str,
        degraded: bool,
        reason: Option<String>,
    ) -> Result<DegradedModeState, RebacBitmapError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("actor_id", actor_id)?;

        let mut wtxn = self
            .env
            .write_txn()
            .map_err(|e| RebacBitmapError::Storage(format!("write txn: {e}")))?;

        let now = now_ms();
        let state = DegradedModeState {
            tenant_id: tenant_id.to_owned(),
            degraded,
            reason,
            updated_at_ms: now,
        };

        put_json(&self.degraded, &mut wtxn, tenant_id, &state)?;

        self.append_event(
            &mut wtxn,
            tenant_id,
            actor_id,
            &format!("tenant:{tenant_id}:degraded"),
            now,
            serde_json::json!({
                "action": "tenant.degraded_mode_changed",
                "degraded": state.degraded,
                "reason": state.reason,
            }),
        )?;

        wtxn.commit()
            .map_err(|e| RebacBitmapError::Storage(format!("commit set_degraded_mode: {e}")))?;

        Ok(state)
    }

    pub fn is_degraded(&self, tenant_id: &str) -> Result<bool, RebacBitmapError> {
        validate_non_empty("tenant_id", tenant_id)?;
        let rtxn =
            self.env.read_txn().map_err(|e| RebacBitmapError::Storage(format!("read txn: {e}")))?;
        self.is_degraded_in_txn(&rtxn, tenant_id)
    }

    pub fn list_events(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<CloudEventEnvelope>, RebacBitmapError> {
        validate_non_empty("tenant_id", tenant_id)?;

        let rtxn =
            self.env.read_txn().map_err(|e| RebacBitmapError::Storage(format!("read txn: {e}")))?;
        let prefix = tenant_prefix(tenant_id);
        let iter = self
            .events
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| RebacBitmapError::Storage(format!("prefix_iter events: {e}")))?;

        let mut events = Vec::new();
        for entry in iter {
            let (_, val) = entry
                .map_err(|e| RebacBitmapError::Storage(format!("iterate events entry: {e}")))?;
            let event: CloudEventEnvelope = serde_json::from_str(val)
                .map_err(|e| RebacBitmapError::Storage(format!("deserialize event: {e}")))?;
            events.push(event);
        }
        Ok(events)
    }

    fn is_degraded_in_txn(
        &self,
        rtxn: &RoTxn<'_>,
        tenant_id: &str,
    ) -> Result<bool, RebacBitmapError> {
        Ok(get_json::<DegradedModeState>(&self.degraded, rtxn, tenant_id)?
            .is_some_and(|s| s.degraded))
    }

    fn next_event_seq(&self, wtxn: &RwTxn<'_>, tenant_id: &str) -> Result<u64, RebacBitmapError> {
        let prefix = tenant_prefix(tenant_id);
        let mut iter = self
            .events
            .prefix_iter(wtxn, &prefix)
            .map_err(|e| RebacBitmapError::Storage(format!("prefix_iter events for seq: {e}")))?;

        let mut last_seq = 0u64;
        for entry in iter.by_ref() {
            let (k, _) =
                entry.map_err(|e| RebacBitmapError::Storage(format!("iterate event key: {e}")))?;
            if let Some(seq_str) = k.strip_prefix(&prefix) {
                if let Ok(seq) = seq_str.parse::<u64>() {
                    if seq > last_seq {
                        last_seq = seq;
                    }
                }
            }
        }
        last_seq
            .checked_add(1)
            .ok_or_else(|| RebacBitmapError::Storage("event sequence overflow".to_owned()))
    }

    fn append_event(
        &self,
        wtxn: &mut RwTxn<'_>,
        tenant_id: &str,
        actor_id: &str,
        subject: &str,
        time_ms: u64,
        data: serde_json::Value,
    ) -> Result<CloudEventEnvelope, RebacBitmapError> {
        let seq = self.next_event_seq(wtxn, tenant_id)?;
        let key = format!("{tenant_id}\0{seq:020}");
        let envelope = CloudEventEnvelope {
            specversion: CLOUD_EVENT_SPECVERSION.to_owned(),
            id: Uuid::new_v4().to_string(),
            source: CLOUD_EVENT_SOURCE.to_owned(),
            r#type: CLOUD_EVENT_TYPE.to_owned(),
            subject: subject.to_owned(),
            time_ms,
            tenant_id: tenant_id.to_owned(),
            actor_id: actor_id.to_owned(),
            data,
        };
        put_json(&self.events, wtxn, &key, &envelope)?;
        Ok(envelope)
    }
}

fn composite_key(tenant_id: &str, suffix: &str) -> String {
    format!("{tenant_id}\0{suffix}")
}

fn tenant_prefix(tenant_id: &str) -> String {
    format!("{tenant_id}\0")
}

fn validate_non_empty(field: &str, value: &str) -> Result<(), RebacBitmapError> {
    if value.trim().is_empty() {
        return Err(RebacBitmapError::Validation(format!("{field} must not be empty")));
    }
    if value.contains('\0') {
        return Err(RebacBitmapError::Validation(format!("{field} must not contain null byte")));
    }
    Ok(())
}

fn normalize_principals(
    principals: Vec<PrincipalAclBitmap>,
) -> Result<Vec<PrincipalAclBitmap>, RebacBitmapError> {
    let mut by_id: BTreeMap<String, (CompressedBitmap, CompressedBitmap)> = BTreeMap::new();
    for p in principals {
        validate_non_empty("principal_id", &p.principal_id)?;
        let allowed = CompressedBitmap::from_doc_ids(&p.allowed_doc_ids);
        let denied = CompressedBitmap::from_doc_ids(&p.denied_doc_ids);
        let entry = by_id.entry(p.principal_id).or_default();
        entry.0 = entry.0.union(&allowed);
        entry.1 = entry.1.union(&denied);
    }
    Ok(by_id
        .into_iter()
        .map(|(principal_id, (allowed, denied))| PrincipalAclBitmap {
            principal_id,
            allowed_doc_ids: allowed.to_doc_ids(),
            denied_doc_ids: denied.to_doc_ids(),
        })
        .collect())
}

fn compute_bitmap_digest(principals: &[PrincipalAclBitmap], r22_sync_revision: u64) -> String {
    let mut hasher = Sha256::new();
    hasher.update(r22_sync_revision.to_le_bytes());
    for p in principals {
        hasher.update(p.principal_id.as_bytes());
        hasher.update([0u8]);
        hasher.update((p.allowed_doc_ids.len() as u64).to_le_bytes());
        for &doc_id in &p.allowed_doc_ids {
            hasher.update(doc_id.to_le_bytes());
        }
        hasher.update((p.denied_doc_ids.len() as u64).to_le_bytes());
        for &doc_id in &p.denied_doc_ids {
            hasher.update(doc_id.to_le_bytes());
        }
    }
    hex::encode(hasher.finalize())
}

fn get_json<T: DeserializeOwned>(
    db: &Database<'static, Str, Str>,
    txn: &RoTxn<'_>,
    key: &str,
) -> Result<Option<T>, RebacBitmapError> {
    match db.get(txn, key).map_err(|e| RebacBitmapError::Storage(format!("lmdb get: {e}")))? {
        Some(raw) => serde_json::from_str(raw)
            .map(Some)
            .map_err(|e| RebacBitmapError::Storage(format!("json deserialize: {e}"))),
        None => Ok(None),
    }
}

fn put_json<T: Serialize>(
    db: &Database<'static, Str, Str>,
    wtxn: &mut RwTxn<'_>,
    key: &str,
    value: &T,
) -> Result<(), RebacBitmapError> {
    let encoded = serde_json::to_string(value)
        .map_err(|e| RebacBitmapError::Storage(format!("json serialize: {e}")))?;
    db.put(wtxn, key, &encoded).map_err(|e| RebacBitmapError::Storage(format!("lmdb put: {e}")))
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn sample_policy_input(id: Option<&str>, rev: u64) -> CreateRebacPolicyInput {
        CreateRebacPolicyInput {
            id: id.map(str::to_owned),
            index_uid: "docs-prod".to_owned(),
            r22_sync_revision: rev,
            principals: vec![
                PrincipalAclBitmap {
                    principal_id: "user:alice".to_owned(),
                    allowed_doc_ids: vec![1, 2, 65_536, 70_000, 131_072],
                    denied_doc_ids: vec![70_000],
                },
                PrincipalAclBitmap {
                    principal_id: "group:eng".to_owned(),
                    allowed_doc_ids: vec![2, 3, 70_000, 131_073],
                    denied_doc_ids: vec![3],
                },
            ],
        }
    }

    #[test]
    fn compressed_bitmap_high_bit_boundary_ops() {
        let a = CompressedBitmap::from_doc_ids(&[0, 1, 65_535, 65_536, 70_000, 131_072, 1]);
        let b = CompressedBitmap::from_doc_ids(&[1, 65_536, 70_001, 131_072, 200_000]);

        assert_eq!(a.len(), 6);
        assert!(a.contains(65_536));
        assert!(!a.contains(65_537));

        assert_eq!(a.intersect(&b).to_doc_ids(), vec![1, 65_536, 131_072]);
        assert_eq!(
            a.union(&b).to_doc_ids(),
            vec![0, 1, 65_535, 65_536, 70_000, 70_001, 131_072, 200_000]
        );
        assert_eq!(a.difference(&b).to_doc_ids(), vec![0, 65_535, 70_000]);
        assert!(a.difference(&a).is_empty());
    }

    #[test]
    fn crud_and_reopen_persistence() {
        let dir = TempDir::new().unwrap();
        let created = {
            let store = RebacBitmapStore::open(dir.path()).unwrap();
            assert_eq!(store.schema_version().unwrap().as_deref(), Some(SCHEMA_VERSION));

            let (rec, replayed) = store
                .create_policy("tenant-a", "actor-1", None, sample_policy_input(Some("p1"), 10))
                .unwrap();
            assert!(!replayed);
            assert_eq!(rec.version, 1);
            assert_eq!(rec.bitmap_digest_sha256.len(), 64);

            let fetched = store.get_policy("tenant-a", "p1").unwrap();
            assert_eq!(fetched, rec);
            assert_eq!(store.list_policies("tenant-a").unwrap().len(), 1);
            rec
        };

        // Reopen LMDB environment and verify durability.
        let store = RebacBitmapStore::open(dir.path()).unwrap();
        let reloaded = store.get_policy("tenant-a", "p1").unwrap();
        assert_eq!(reloaded, created);
        assert_eq!(store.list_events("tenant-a").unwrap().len(), 1);
    }

    #[test]
    fn pre_filter_deny_overrides_allow_zero_leakage() {
        let dir = TempDir::new().unwrap();
        let store = RebacBitmapStore::open(dir.path()).unwrap();
        store.create_policy("t1", "actor", None, sample_policy_input(Some("acl-1"), 42)).unwrap();

        let res = store
            .pre_filter(
                "t1",
                "searcher",
                "acl-1",
                PreFilterInput {
                    principal_ids: vec!["user:alice".to_owned(), "group:eng".to_owned()],
                    candidate_doc_ids: vec![1, 2, 3, 65_536, 70_000, 999_999, 131_072, 131_073],
                    min_sync_revision: Some(42),
                },
            )
            .unwrap();

        // 3 denied by group:eng, 70_000 denied by user:alice (overrides group:eng allow), 999_999 unlisted.
        assert_eq!(res.authorized_doc_ids, vec![1, 2, 65_536, 131_072, 131_073]);
        assert_eq!(res.blocked_count, 3);
        assert_eq!(res.r22_sync_revision, 42);
        assert!(res.zero_leakage_verified);
        assert!(!res.degraded_mode);
    }

    #[test]
    fn pre_filter_rejects_stale_r22_sync_revision() {
        let dir = TempDir::new().unwrap();
        let store = RebacBitmapStore::open(dir.path()).unwrap();
        store
            .create_policy("t1", "actor", None, sample_policy_input(Some("acl-stale"), 5))
            .unwrap();

        let err = store
            .pre_filter(
                "t1",
                "searcher",
                "acl-stale",
                PreFilterInput {
                    principal_ids: vec!["user:alice".to_owned()],
                    candidate_doc_ids: vec![1, 2],
                    min_sync_revision: Some(6),
                },
            )
            .unwrap_err();

        assert!(matches!(err, RebacBitmapError::Conflict(_)));
    }

    #[test]
    fn idempotency_replay_returns_existing_policy() {
        let dir = TempDir::new().unwrap();
        let store = RebacBitmapStore::open(dir.path()).unwrap();

        let (first, replayed_first) = store
            .create_policy("t1", "actor", Some("idem-123"), sample_policy_input(Some("p-idem"), 1))
            .unwrap();
        let (second, replayed_second) = store
            .create_policy(
                "t1",
                "actor",
                Some("idem-123"),
                sample_policy_input(Some("p-other"), 99),
            )
            .unwrap();

        assert!(!replayed_first);
        assert!(replayed_second);
        assert_eq!(first, second);
        assert_eq!(store.list_policies("t1").unwrap().len(), 1);
        assert_eq!(store.list_events("t1").unwrap().len(), 1);
    }

    #[test]
    fn update_optimistic_lock_and_monotonic_revision() {
        let dir = TempDir::new().unwrap();
        let store = RebacBitmapStore::open(dir.path()).unwrap();
        store.create_policy("t1", "actor", None, sample_policy_input(Some("p-upd"), 10)).unwrap();

        // Wrong expected_version -> Conflict.
        let err_ver = store
            .update_policy(
                "t1",
                "actor",
                "p-upd",
                UpdateRebacPolicyInput {
                    expected_version: 99,
                    r22_sync_revision: Some(11),
                    principals: None,
                },
            )
            .unwrap_err();
        assert!(matches!(err_ver, RebacBitmapError::Conflict(_)));

        // Decreasing r22_sync_revision -> Conflict.
        let err_rev = store
            .update_policy(
                "t1",
                "actor",
                "p-upd",
                UpdateRebacPolicyInput {
                    expected_version: 1,
                    r22_sync_revision: Some(9),
                    principals: None,
                },
            )
            .unwrap_err();
        assert!(matches!(err_rev, RebacBitmapError::Conflict(_)));

        // Valid update advances version and updates digest.
        let updated = store
            .update_policy(
                "t1",
                "actor",
                "p-upd",
                UpdateRebacPolicyInput {
                    expected_version: 1,
                    r22_sync_revision: Some(12),
                    principals: Some(vec![PrincipalAclBitmap {
                        principal_id: "user:bob".to_owned(),
                        allowed_doc_ids: vec![500],
                        denied_doc_ids: vec![],
                    }]),
                },
            )
            .unwrap();
        assert_eq!(updated.version, 2);
        assert_eq!(updated.r22_sync_revision, 12);
        assert_eq!(updated.principals.len(), 1);
    }

    #[test]
    fn cross_tenant_isolation() {
        let dir = TempDir::new().unwrap();
        let store = RebacBitmapStore::open(dir.path()).unwrap();
        store
            .create_policy("tenant-1", "a1", None, sample_policy_input(Some("shared"), 1))
            .unwrap();
        store
            .create_policy("tenant-2", "a2", None, sample_policy_input(Some("shared"), 2))
            .unwrap();

        assert_eq!(store.get_policy("tenant-1", "shared").unwrap().r22_sync_revision, 1);
        assert_eq!(store.get_policy("tenant-2", "shared").unwrap().r22_sync_revision, 2);
        assert!(matches!(
            store.get_policy("tenant-3", "shared"),
            Err(RebacBitmapError::NotFound(_))
        ));
        assert_eq!(store.list_policies("tenant-1").unwrap().len(), 1);
        assert_eq!(store.list_events("tenant-1").unwrap().len(), 1);
        assert_eq!(store.list_events("tenant-2").unwrap().len(), 1);
    }

    #[test]
    fn delete_cascades_idempotency_and_preserves_cloudevents() {
        let dir = TempDir::new().unwrap();
        let store = RebacBitmapStore::open(dir.path()).unwrap();

        store
            .create_policy("t1", "actor", Some("idem-del"), sample_policy_input(Some("p-del"), 1))
            .unwrap();
        store.delete_policy("t1", "actor", "p-del").unwrap();

        // Deleted policy does not resurrect.
        assert!(matches!(store.get_policy("t1", "p-del"), Err(RebacBitmapError::NotFound(_))));

        // Reusing idempotency key creates a fresh record because the old key was cascaded.
        let (recreated, replayed) = store
            .create_policy("t1", "actor", Some("idem-del"), sample_policy_input(Some("p-new"), 2))
            .unwrap();
        assert!(!replayed);
        assert_eq!(recreated.id, "p-new");

        // Immutable CloudEvents survive deletion.
        let events = store.list_events("t1").unwrap();
        assert_eq!(events.len(), 3);
        assert!(events.iter().all(|e| e.r#type == CLOUD_EVENT_TYPE));
        assert_eq!(events[0].data["action"], "policy.created");
        assert_eq!(events[1].data["action"], "policy.deleted");
        assert_eq!(events[2].data["action"], "policy.created");
    }

    #[test]
    fn degraded_mode_toggle_and_reflection_in_prefilter() {
        let dir = TempDir::new().unwrap();
        let store = RebacBitmapStore::open(dir.path()).unwrap();
        assert!(!store.is_degraded("t1").unwrap());

        store.create_policy("t1", "actor", None, sample_policy_input(Some("p-deg"), 7)).unwrap();
        let state = store.set_degraded_mode("t1", "ops", true, Some("r22_lag".to_owned())).unwrap();
        assert!(state.degraded);
        assert!(store.is_degraded("t1").unwrap());

        let res = store
            .pre_filter(
                "t1",
                "searcher",
                "p-deg",
                PreFilterInput {
                    principal_ids: vec!["user:alice".to_owned()],
                    candidate_doc_ids: vec![1, 65_536],
                    min_sync_revision: None,
                },
            )
            .unwrap();
        assert!(res.degraded_mode);
        assert_eq!(res.authorized_doc_ids, vec![1, 65_536]);

        store.set_degraded_mode("t1", "ops", false, None).unwrap();
        assert!(!store.is_degraded("t1").unwrap());
    }

    #[test]
    fn validation_rejects_empty_and_null_byte_identifiers() {
        let dir = TempDir::new().unwrap();
        let store = RebacBitmapStore::open(dir.path()).unwrap();

        assert!(matches!(
            store.create_policy("", "actor", None, sample_policy_input(Some("p"), 1)),
            Err(RebacBitmapError::Validation(_))
        ));
        assert!(matches!(
            store.create_policy("t\x001", "actor", None, sample_policy_input(Some("p"), 1)),
            Err(RebacBitmapError::Validation(_))
        ));
        assert!(matches!(store.get_policy("t1", "  "), Err(RebacBitmapError::Validation(_))));
    }
}
