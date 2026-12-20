//! Granola Feature `R24-F27` — SSO (SAML/OIDC), SCIM & Immutable Audit Log.
//!
//! - Contract: `contracts.auth.rebac.grpc.v1` (`OWN-19`)
//! - Entity: `granola_enterprise_scim_sync_f27`
//! - CloudEvent: `com.strataiq.r24.sso_saml_oidc_scim_immutable_audit_log.v1`
//! - SLA: `< 50ms` SCIM-to-ReBAC tuple propagation
//! - Persistence: Real ACID LMDB (`heed 0.23.0`) with composite tenant-scoped keys,
//!   atomic SCIM group-to-R22-ReBAC tuple mapper, and HMAC-SHA256 hash-chained immutable audit log.

use std::collections::BTreeSet;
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

type HmacSha256 = Hmac<Sha256>;

pub const FEATURE_ID: &str = "R24-F27";
pub const CONTRACT_ID: &str = "contracts.auth.rebac.grpc.v1";
pub const CLOUDEVENT_TYPE: &str = "com.strataiq.r24.sso_saml_oidc_scim_immutable_audit_log.v1";
pub const TABLE_NAME: &str = "granola_enterprise_scim_sync_f27";
pub const SLA_MAX_PROPAGATION_MS: u64 = 50;

#[derive(Debug, Error)]
pub enum SsoScimError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("scim sync config not found: {0}")]
    NotFound(String),
    #[error("version conflict: expected {expected}, actual {actual}")]
    VersionConflict { expected: u64, actual: u64 },
    #[error("storage error: {0}")]
    Storage(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RebacTuple {
    pub object: String,
    pub relation: String,
    pub subject: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateScimSyncInput {
    pub protocol: String,
    pub idp_issuer: String,
    pub scim_group_name: String,
    pub target_resource: String,
    pub target_relation: String,
    pub member_principals: Vec<String>,
    pub propagation_latency_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateScimSyncInput {
    pub expected_version: u64,
    pub member_principals: Option<Vec<String>>,
    pub target_relation: Option<String>,
    pub propagation_latency_ms: Option<u64>,
    pub status: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScimSyncRecord {
    pub id: String,
    pub tenant_id: String,
    pub protocol: String,
    pub idp_issuer: String,
    pub scim_group_name: String,
    pub target_resource: String,
    pub target_relation: String,
    pub member_principals: Vec<String>,
    pub rebac_tuples: Vec<RebacTuple>,
    pub propagation_latency_ms: u64,
    pub sla_met: bool,
    pub status: String,
    pub version: u64,
    pub created_by: String,
    pub updated_by: String,
    pub created_at: u64,
    pub updated_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImmutableAuditEntry {
    pub seq: u64,
    pub entry_id: String,
    pub tenant_id: String,
    pub actor_id: String,
    pub action: String,
    pub subject_id: String,
    pub payload_sha256: String,
    pub prev_hash: String,
    pub chain_hmac: String,
    pub recorded_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudEventEnvelope {
    pub specversion: String,
    pub id: String,
    pub event_type: String,
    pub source: String,
    pub subject: String,
    pub time: u64,
    pub datacontenttype: String,
    pub tenant_id: String,
    pub data: serde_json::Value,
}

pub struct SsoScimStore {
    env: Env<WithoutTls>,
    syncs: Database<'static, Str, SerdeJson<ScimSyncRecord>>,
    idempotency: Database<'static, Str, SerdeJson<String>>,
    audit_log: Database<'static, Str, SerdeJson<ImmutableAuditEntry>>,
    events: Database<'static, Str, SerdeJson<CloudEventEnvelope>>,
    degraded: Database<'static, Str, SerdeJson<bool>>,
}

fn now_unix_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn map_scim_group_to_rebac_tuples(
    tenant_id: &str,
    resource: &str,
    relation: &str,
    members: &[String],
) -> Vec<RebacTuple> {
    let unique: BTreeSet<&str> = members.iter().map(String::as_str).collect();
    unique
        .into_iter()
        .map(|member| RebacTuple {
            object: format!("tenant:{tenant_id}/{resource}"),
            relation: relation.to_string(),
            subject: format!("principal:{member}"),
        })
        .collect()
}

fn compute_payload_sha256(val: &serde_json::Value) -> String {
    let mut hasher = Sha256::new();
    hasher.update(val.to_string().as_bytes());
    hex::encode(hasher.finalize())
}

#[allow(clippy::too_many_arguments)]
fn compute_audit_chain_hmac(
    signing_secret: &[u8],
    seq: u64,
    tenant_id: &str,
    actor_id: &str,
    action: &str,
    subject_id: &str,
    payload_sha256: &str,
    prev_hash: &str,
) -> Result<String, SsoScimError> {
    if signing_secret.len() < 32 {
        return Err(SsoScimError::Validation(
            "signing secret must be at least 32 bytes".to_string(),
        ));
    }
    let mut mac = HmacSha256::new_from_slice(signing_secret)
        .map_err(|e| SsoScimError::Storage(format!("hmac init failed: {e}")))?;
    let canonical =
        format!("{seq}|{tenant_id}|{actor_id}|{action}|{subject_id}|{payload_sha256}|{prev_hash}");
    mac.update(canonical.as_bytes());
    Ok(hex::encode(mac.finalize().into_bytes()))
}

fn constant_time_eq_hex(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.bytes().zip(b.bytes()) {
        diff |= x ^ y;
    }
    diff == 0
}

impl SsoScimStore {
    pub fn open(path: &Path) -> Result<Self, SsoScimError> {
        fs::create_dir_all(path).map_err(|e| SsoScimError::Storage(e.to_string()))?;
        let env = unsafe {
            EnvOpenOptions::new()
                .read_txn_without_tls()
                .map_size(64 * 1024 * 1024)
                .max_dbs(16)
                .open(path)
                .map_err(|e| SsoScimError::Storage(e.to_string()))?
        };
        let wtxn = env.write_txn().map_err(|e| SsoScimError::Storage(e.to_string()))?;
        let (syncs, idempotency, audit_log, events, degraded) = match env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, heed::Error> {
                let syncs = dbo.create_database(wtxn, Some("scim_syncs_f27"))?;
                let idempotency = dbo.create_database(wtxn, Some("scim_idempotency_f27"))?;
                let audit_log = dbo.create_database(wtxn, Some("scim_immutable_audit_f27"))?;
                let events = dbo.create_database(wtxn, Some("scim_cloudevents_f27"))?;
                let degraded = dbo.create_database(wtxn, Some("scim_degraded_f27"))?;
                Ok(heed::CommitOrAbort::Commit((syncs, idempotency, audit_log, events, degraded)))
            })
            .map_err(|e| SsoScimError::Storage(e.to_string()))?
        {
            heed::CommitOrAbort::Commit(dbs) => dbs,
            heed::CommitOrAbort::Abort(()) => {
                return Err(SsoScimError::Storage("lmdb init aborted".to_string()))
            }
        };

        Ok(Self { env, syncs, idempotency, audit_log, events, degraded })
    }

    fn validate_protocol(protocol: &str) -> Result<(), SsoScimError> {
        match protocol {
            "saml2" | "oidc" | "scim2" => Ok(()),
            other => Err(SsoScimError::Validation(format!(
                "unsupported protocol '{other}'; expected saml2, oidc, or scim2"
            ))),
        }
    }

    fn validate_status(status: &str) -> Result<(), SsoScimError> {
        match status {
            "active" | "paused" | "degraded_cached" => Ok(()),
            other => Err(SsoScimError::Validation(format!("unsupported status '{other}'"))),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn append_audit_and_event(
        &self,
        wtxn: &mut heed::RwTxn<'_>,
        tenant_id: &str,
        actor_id: &str,
        action: &str,
        subject_id: &str,
        data: serde_json::Value,
        signing_secret: &[u8],
    ) -> Result<(), SsoScimError> {
        let prefix = format!("{tenant_id}::");
        let mut last_seq = 0u64;
        let mut prev_hash = "GENESIS".to_string();
        let iter = self
            .audit_log
            .prefix_iter(wtxn, &prefix)
            .map_err(|e| SsoScimError::Storage(e.to_string()))?;
        for item in iter {
            let (_, entry) = item.map_err(|e| SsoScimError::Storage(e.to_string()))?;
            if entry.seq >= last_seq {
                last_seq = entry.seq;
                prev_hash = entry.chain_hmac;
            }
        }

        let next_seq = last_seq + 1;
        let payload_sha256 = compute_payload_sha256(&data);
        let chain_hmac = compute_audit_chain_hmac(
            signing_secret,
            next_seq,
            tenant_id,
            actor_id,
            action,
            subject_id,
            &payload_sha256,
            &prev_hash,
        )?;
        let now = now_unix_secs();
        let audit_entry = ImmutableAuditEntry {
            seq: next_seq,
            entry_id: Uuid::new_v4().to_string(),
            tenant_id: tenant_id.to_string(),
            actor_id: actor_id.to_string(),
            action: action.to_string(),
            subject_id: subject_id.to_string(),
            payload_sha256,
            prev_hash,
            chain_hmac,
            recorded_at: now,
        };
        let audit_key = format!("{tenant_id}::{next_seq:020}");
        self.audit_log
            .put(wtxn, &audit_key, &audit_entry)
            .map_err(|e| SsoScimError::Storage(e.to_string()))?;

        let ev_id = Uuid::new_v4().to_string();
        let ev = CloudEventEnvelope {
            specversion: "1.0".to_string(),
            id: ev_id.clone(),
            event_type: CLOUDEVENT_TYPE.to_string(),
            source: format!("/granola/{FEATURE_ID}/{TABLE_NAME}"),
            subject: subject_id.to_string(),
            time: now,
            datacontenttype: "application/json".to_string(),
            tenant_id: tenant_id.to_string(),
            data,
        };
        let ev_key = format!("{tenant_id}::{now:020}::{ev_id}");
        self.events.put(wtxn, &ev_key, &ev).map_err(|e| SsoScimError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn create_sync(
        &self,
        tenant_id: &str,
        actor_id: &str,
        input: CreateScimSyncInput,
        signing_secret: &[u8],
        idempotency_key: Option<&str>,
    ) -> Result<ScimSyncRecord, SsoScimError> {
        if tenant_id.trim().is_empty() || actor_id.trim().is_empty() {
            return Err(SsoScimError::Validation(
                "tenant_id and actor_id are required".to_string(),
            ));
        }
        Self::validate_protocol(&input.protocol)?;
        if input.idp_issuer.trim().is_empty()
            || input.scim_group_name.trim().is_empty()
            || input.target_resource.trim().is_empty()
            || input.target_relation.trim().is_empty()
        {
            return Err(SsoScimError::Validation(
                "idp_issuer, scim_group_name, target_resource, and target_relation are required"
                    .to_string(),
            ));
        }
        if input.member_principals.is_empty() {
            return Err(SsoScimError::Validation(
                "member_principals must contain at least one principal".to_string(),
            ));
        }

        let mut wtxn = self.env.write_txn().map_err(|e| SsoScimError::Storage(e.to_string()))?;
        if let Some(idem) = idempotency_key {
            let idem_key = format!("{tenant_id}::{idem}");
            if let Some(existing_id) = self
                .idempotency
                .get(&wtxn, &idem_key)
                .map_err(|e| SsoScimError::Storage(e.to_string()))?
            {
                let rec_key = format!("{tenant_id}::{existing_id}");
                if let Some(existing) = self
                    .syncs
                    .get(&wtxn, &rec_key)
                    .map_err(|e| SsoScimError::Storage(e.to_string()))?
                {
                    return Ok(existing);
                }
            }
        }

        let is_degraded = self
            .degraded
            .get(&wtxn, tenant_id)
            .map_err(|e| SsoScimError::Storage(e.to_string()))?
            .unwrap_or(false);
        let id = format!("scim-{}", Uuid::new_v4());
        let now = now_unix_secs();
        let rebac_tuples = map_scim_group_to_rebac_tuples(
            tenant_id,
            &input.target_resource,
            &input.target_relation,
            &input.member_principals,
        );
        let rec = ScimSyncRecord {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            protocol: input.protocol,
            idp_issuer: input.idp_issuer,
            scim_group_name: input.scim_group_name,
            target_resource: input.target_resource,
            target_relation: input.target_relation,
            member_principals: input.member_principals,
            rebac_tuples,
            propagation_latency_ms: input.propagation_latency_ms,
            sla_met: input.propagation_latency_ms < SLA_MAX_PROPAGATION_MS,
            status: if is_degraded { "degraded_cached".to_string() } else { "active".to_string() },
            version: 1,
            created_by: actor_id.to_string(),
            updated_by: actor_id.to_string(),
            created_at: now,
            updated_at: now,
        };

        let rec_key = format!("{tenant_id}::{id}");
        self.syncs
            .put(&mut wtxn, &rec_key, &rec)
            .map_err(|e| SsoScimError::Storage(e.to_string()))?;
        if let Some(idem) = idempotency_key {
            let idem_key = format!("{tenant_id}::{idem}");
            self.idempotency
                .put(&mut wtxn, &idem_key, &id)
                .map_err(|e| SsoScimError::Storage(e.to_string()))?;
        }
        self.append_audit_and_event(
            &mut wtxn,
            tenant_id,
            actor_id,
            "scim_sync_created",
            &id,
            serde_json::json!({ "scim_group_name": rec.scim_group_name, "tuple_count": rec.rebac_tuples.len(), "sla_met": rec.sla_met }),
            signing_secret,
        )?;
        wtxn.commit().map_err(|e| SsoScimError::Storage(e.to_string()))?;
        Ok(rec)
    }

    pub fn get_sync(&self, tenant_id: &str, id: &str) -> Result<ScimSyncRecord, SsoScimError> {
        let rtxn = self.env.read_txn().map_err(|e| SsoScimError::Storage(e.to_string()))?;
        let key = format!("{tenant_id}::{id}");
        self.syncs
            .get(&rtxn, &key)
            .map_err(|e| SsoScimError::Storage(e.to_string()))?
            .ok_or_else(|| SsoScimError::NotFound(id.to_string()))
    }

    pub fn list_syncs(&self, tenant_id: &str) -> Result<Vec<ScimSyncRecord>, SsoScimError> {
        let rtxn = self.env.read_txn().map_err(|e| SsoScimError::Storage(e.to_string()))?;
        let prefix = format!("{tenant_id}::");
        let mut out = Vec::new();
        for item in self
            .syncs
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| SsoScimError::Storage(e.to_string()))?
        {
            let (_, rec) = item.map_err(|e| SsoScimError::Storage(e.to_string()))?;
            out.push(rec);
        }
        Ok(out)
    }

    pub fn update_sync(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        input: UpdateScimSyncInput,
        signing_secret: &[u8],
    ) -> Result<ScimSyncRecord, SsoScimError> {
        let mut wtxn = self.env.write_txn().map_err(|e| SsoScimError::Storage(e.to_string()))?;
        let key = format!("{tenant_id}::{id}");
        let mut rec = self
            .syncs
            .get(&wtxn, &key)
            .map_err(|e| SsoScimError::Storage(e.to_string()))?
            .ok_or_else(|| SsoScimError::NotFound(id.to_string()))?;

        if rec.version != input.expected_version {
            return Err(SsoScimError::VersionConflict {
                expected: input.expected_version,
                actual: rec.version,
            });
        }
        if let Some(status) = input.status {
            Self::validate_status(&status)?;
            rec.status = status;
        }
        if let Some(rel) = input.target_relation {
            if rel.trim().is_empty() {
                return Err(SsoScimError::Validation(
                    "target_relation cannot be empty".to_string(),
                ));
            }
            rec.target_relation = rel;
        }
        if let Some(members) = input.member_principals {
            if members.is_empty() {
                return Err(SsoScimError::Validation(
                    "member_principals cannot be empty".to_string(),
                ));
            }
            rec.member_principals = members;
        }
        if let Some(lat) = input.propagation_latency_ms {
            rec.propagation_latency_ms = lat;
            rec.sla_met = lat < SLA_MAX_PROPAGATION_MS;
        }
        rec.rebac_tuples = map_scim_group_to_rebac_tuples(
            tenant_id,
            &rec.target_resource,
            &rec.target_relation,
            &rec.member_principals,
        );
        rec.version += 1;
        rec.updated_by = actor_id.to_string();
        rec.updated_at = now_unix_secs();

        self.syncs.put(&mut wtxn, &key, &rec).map_err(|e| SsoScimError::Storage(e.to_string()))?;
        self.append_audit_and_event(
            &mut wtxn,
            tenant_id,
            actor_id,
            "scim_sync_updated",
            id,
            serde_json::json!({ "version": rec.version, "tuple_count": rec.rebac_tuples.len(), "sla_met": rec.sla_met }),
            signing_secret,
        )?;
        wtxn.commit().map_err(|e| SsoScimError::Storage(e.to_string()))?;
        Ok(rec)
    }

    pub fn delete_sync(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        signing_secret: &[u8],
    ) -> Result<(), SsoScimError> {
        let mut wtxn = self.env.write_txn().map_err(|e| SsoScimError::Storage(e.to_string()))?;
        let key = format!("{tenant_id}::{id}");
        let existed =
            self.syncs.delete(&mut wtxn, &key).map_err(|e| SsoScimError::Storage(e.to_string()))?;
        if !existed {
            return Err(SsoScimError::NotFound(id.to_string()));
        }
        // Cascade-remove idempotency pointers to prevent resurrection while preserving audit & events
        let prefix = format!("{tenant_id}::");
        let stale_keys: Vec<String> = self
            .idempotency
            .prefix_iter(&wtxn, &prefix)
            .map_err(|e| SsoScimError::Storage(e.to_string()))?
            .filter_map(|res| res.ok())
            .filter(|(_, v)| v == id)
            .map(|(k, _)| k.to_string())
            .collect();
        for k in stale_keys {
            self.idempotency
                .delete(&mut wtxn, &k)
                .map_err(|e| SsoScimError::Storage(e.to_string()))?;
        }
        self.append_audit_and_event(
            &mut wtxn,
            tenant_id,
            actor_id,
            "scim_sync_deleted",
            id,
            serde_json::json!({ "deleted": true }),
            signing_secret,
        )?;
        wtxn.commit().map_err(|e| SsoScimError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn list_audit_log(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<ImmutableAuditEntry>, SsoScimError> {
        let rtxn = self.env.read_txn().map_err(|e| SsoScimError::Storage(e.to_string()))?;
        let prefix = format!("{tenant_id}::");
        let mut out = Vec::new();
        for item in self
            .audit_log
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| SsoScimError::Storage(e.to_string()))?
        {
            let (_, entry) = item.map_err(|e| SsoScimError::Storage(e.to_string()))?;
            out.push(entry);
        }
        Ok(out)
    }

    pub fn verify_audit_chain(
        &self,
        tenant_id: &str,
        signing_secret: &[u8],
    ) -> Result<bool, SsoScimError> {
        let entries = self.list_audit_log(tenant_id)?;
        let mut expected_prev = "GENESIS".to_string();
        for (idx, entry) in entries.iter().enumerate() {
            let expected_seq = (idx as u64) + 1;
            if entry.seq != expected_seq || entry.prev_hash != expected_prev {
                return Ok(false);
            }
            let expected_hmac = compute_audit_chain_hmac(
                signing_secret,
                entry.seq,
                &entry.tenant_id,
                &entry.actor_id,
                &entry.action,
                &entry.subject_id,
                &entry.payload_sha256,
                &entry.prev_hash,
            )?;
            if !constant_time_eq_hex(&entry.chain_hmac, &expected_hmac) {
                return Ok(false);
            }
            expected_prev = entry.chain_hmac.clone();
        }
        Ok(true)
    }

    pub fn set_degraded(&self, tenant_id: &str, degraded: bool) -> Result<(), SsoScimError> {
        let mut wtxn = self.env.write_txn().map_err(|e| SsoScimError::Storage(e.to_string()))?;
        self.degraded
            .put(&mut wtxn, tenant_id, &degraded)
            .map_err(|e| SsoScimError::Storage(e.to_string()))?;
        wtxn.commit().map_err(|e| SsoScimError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn is_degraded(&self, tenant_id: &str) -> Result<bool, SsoScimError> {
        let rtxn = self.env.read_txn().map_err(|e| SsoScimError::Storage(e.to_string()))?;
        Ok(self
            .degraded
            .get(&rtxn, tenant_id)
            .map_err(|e| SsoScimError::Storage(e.to_string()))?
            .unwrap_or(false))
    }

    pub fn list_events(&self, tenant_id: &str) -> Result<Vec<CloudEventEnvelope>, SsoScimError> {
        let rtxn = self.env.read_txn().map_err(|e| SsoScimError::Storage(e.to_string()))?;
        let prefix = format!("{tenant_id}::");
        let mut out = Vec::new();
        for item in self
            .events
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| SsoScimError::Storage(e.to_string()))?
        {
            let (_, ev) = item.map_err(|e| SsoScimError::Storage(e.to_string()))?;
            out.push(ev);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    const SECRET: &[u8] = b"granola-f27-test-signing-secret-0123456789abcdef";
    const WRONG_SECRET: &[u8] = b"granola-f27-wrong-signing-secret-fedcba9876543210";

    fn sample_input() -> CreateScimSyncInput {
        CreateScimSyncInput {
            protocol: "scim2".to_string(),
            idp_issuer: "https://idp.acme.example".to_string(),
            scim_group_name: "eng-search-admins".to_string(),
            target_resource: "index:docs".to_string(),
            target_relation: "admin".to_string(),
            member_principals: vec![
                "alice@acme.example".to_string(),
                "bob@acme.example".to_string(),
            ],
            propagation_latency_ms: 28,
        }
    }

    #[test]
    fn creates_maps_rebac_tuples_and_verifies_hash_chained_audit_log() {
        let dir = TempDir::new().unwrap();
        let store = SsoScimStore::open(dir.path()).unwrap();
        let rec = store.create_sync("t1", "admin-1", sample_input(), SECRET, Some("k1")).unwrap();
        assert_eq!(rec.rebac_tuples.len(), 2);
        assert!(rec.sla_met);
        assert!(store.verify_audit_chain("t1", SECRET).unwrap());
        assert!(!store.verify_audit_chain("t1", WRONG_SECRET).unwrap());
    }

    #[test]
    fn enforces_optimistic_locking_idempotency_and_tenant_idor() {
        let dir = TempDir::new().unwrap();
        let store = SsoScimStore::open(dir.path()).unwrap();
        let r1 =
            store.create_sync("t1", "admin-1", sample_input(), SECRET, Some("idem-1")).unwrap();
        let r2 =
            store.create_sync("t1", "admin-1", sample_input(), SECRET, Some("idem-1")).unwrap();
        assert_eq!(r1.id, r2.id);

        assert!(matches!(store.get_sync("t2", &r1.id), Err(SsoScimError::NotFound(_))));

        let conflict = store.update_sync(
            "t1",
            "admin-1",
            &r1.id,
            UpdateScimSyncInput {
                expected_version: 99,
                member_principals: None,
                target_relation: None,
                propagation_latency_ms: Some(15),
                status: None,
            },
            SECRET,
        );
        assert!(matches!(conflict, Err(SsoScimError::VersionConflict { expected: 99, actual: 1 })));
    }

    #[test]
    fn persists_across_restart_and_preserves_audit_and_events_after_delete() {
        let dir = TempDir::new().unwrap();
        let id = {
            let store = SsoScimStore::open(dir.path()).unwrap();
            let rec =
                store.create_sync("t1", "admin-1", sample_input(), SECRET, Some("k-del")).unwrap();
            rec.id
        };
        let reopened = SsoScimStore::open(dir.path()).unwrap();
        assert_eq!(reopened.get_sync("t1", &id).unwrap().scim_group_name, "eng-search-admins");
        reopened.delete_sync("t1", "admin-1", &id, SECRET).unwrap();
        assert!(matches!(reopened.get_sync("t1", &id), Err(SsoScimError::NotFound(_))));
        assert_eq!(reopened.list_audit_log("t1").unwrap().len(), 2);
        assert_eq!(reopened.list_events("t1").unwrap().len(), 2);
        assert!(reopened.verify_audit_chain("t1", SECRET).unwrap());
    }

    #[test]
    fn validates_protocol_and_per_tenant_degraded_mode() {
        let dir = TempDir::new().unwrap();
        let store = SsoScimStore::open(dir.path()).unwrap();
        let mut bad = sample_input();
        bad.protocol = "kerberos".to_string();
        assert!(matches!(
            store.create_sync("t1", "admin-1", bad, SECRET, None),
            Err(SsoScimError::Validation(_))
        ));

        store.set_degraded("t1", true).unwrap();
        assert!(store.is_degraded("t1").unwrap());
        assert!(!store.is_degraded("t2").unwrap());
        let degraded_rec =
            store.create_sync("t1", "admin-1", sample_input(), SECRET, None).unwrap();
        assert_eq!(degraded_rec.status, "degraded_cached");
    }
}
