//! Granola `R24-F37` — Cross-Org Federated Sharing & Data Marketplace (`internal.core.v1`).
//!
//! ACID LMDB (`heed 0.23.0`) persistence for tenant-scoped cross-organization federation links
//! with capability allowlist enforcement, deterministic SHA-256 policy digests, constant-time
//! HMAC-SHA256 attestation verification, E2EE envelope negotiation, `< 50ms` handshake SLA
//! tracking, `Idempotency-Key` deduplication, optimistic locking (`expected_version` -> 409
//! Conflict), cascading deletes without resurrection, per-tenant degraded mode, and an
//! immutable CloudEvents 1.0 audit ledger.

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

pub const FEATURE_ID: &str = "R24-F37";
pub const CONTRACT_ID: &str = "internal.core.v1";
pub const CLOUDEVENT_TYPE: &str =
    "com.strataiq.r24.cross_org_federated_sharing_data_marketplace.v1";
pub const TABLE_NAME: &str = "granola_ecosystem_federation_links_f37";
pub const ALLOWED_CAPABILITIES: [&str; 5] =
    ["read_index", "federated_rag", "delta_sync", "audit_export", "e2ee_envelope"];

const MAX_LMDB_DBS: u32 = 8;
const LMDB_MAP_SIZE: usize = 64 * 1024 * 1024;
const NEGOTIATION_SLA_MS: u32 = 50;
const E2EE_CAPABILITY: &str = "e2ee_envelope";

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Error)]
pub enum FederatedSharingError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("federation link not found: {0}")]
    NotFound(String),
    #[error("version conflict: expected {expected}, actual {actual}")]
    VersionConflict { expected: u64, actual: u64 },
    #[error("capability mismatch: {0}")]
    CapabilityMismatch(String),
    #[error("attestation verification failed: {0}")]
    AttestationInvalid(String),
    #[error("storage error: {0}")]
    Storage(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CreateFederationLinkInput {
    pub partner_org_id: String,
    pub dataset_slug: String,
    pub offered_capabilities: Vec<String>,
    pub negotiation_latency_ms: u32,
    pub require_e2ee: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateFederationLinkInput {
    pub expected_version: u64,
    pub status: Option<String>,
    pub offered_capabilities: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NegotiateHandshakeInput {
    pub consumer_capabilities: Vec<String>,
    pub observed_latency_ms: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NegotiateHandshakeResult {
    pub link_id: String,
    pub partner_org_id: String,
    pub negotiated_capabilities: Vec<String>,
    pub sla_met: bool,
    pub handshake_hmac: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FederationLinkRecord {
    pub id: String,
    pub tenant_id: String,
    pub partner_org_id: String,
    pub dataset_slug: String,
    pub offered_capabilities: Vec<String>,
    pub negotiation_latency_ms: u32,
    pub sla_met: bool,
    pub require_e2ee: bool,
    pub policy_sha256: String,
    pub attestation_hmac: String,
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

pub struct FederatedSharingStore {
    env: Env<WithoutTls>,
    links: Database<'static, Str, SerdeJson<FederationLinkRecord>>,
    idempotency: Database<'static, Str, SerdeJson<String>>,
    events: Database<'static, Str, SerdeJson<CloudEventEnvelope>>,
    degraded: Database<'static, Str, SerdeJson<bool>>,
}

impl FederatedSharingStore {
    pub fn open(path: &Path) -> Result<Self, FederatedSharingError> {
        fs::create_dir_all(path).map_err(|e| FederatedSharingError::Storage(e.to_string()))?;
        let mut options = EnvOpenOptions::new().read_txn_without_tls();
        options.map_size(LMDB_MAP_SIZE).max_dbs(MAX_LMDB_DBS);
        // SAFETY: Environment is owned exclusively by this store instance with WithoutTls enabled.
        let env = unsafe { options.open(path) }
            .map_err(|e| FederatedSharingError::Storage(e.to_string()))?;
        let wtxn = env.write_txn().map_err(|e| FederatedSharingError::Storage(e.to_string()))?;
        let heed::CommitOrAbort::Commit((links, idempotency, events, degraded)) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, heed::Error> {
                let links = dbo.create_database(wtxn, Some("granola_f37_links"))?;
                let idempotency = dbo.create_database(wtxn, Some("granola_f37_idempotency"))?;
                let events = dbo.create_database(wtxn, Some("granola_f37_events"))?;
                let degraded = dbo.create_database(wtxn, Some("granola_f37_degraded"))?;
                Ok(heed::CommitOrAbort::<_, ()>::Commit((links, idempotency, events, degraded)))
            })
            .map_err(|e| FederatedSharingError::Storage(format!("lmdb init failed: {e:?}")))?
        else {
            return Err(FederatedSharingError::Storage("lmdb init aborted".to_string()));
        };
        Ok(Self { env, links, idempotency, events, degraded })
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

    fn validate_identifier(field: &str, value: &str) -> Result<(), FederatedSharingError> {
        if value.trim().is_empty() {
            return Err(FederatedSharingError::Validation(format!("{field} must not be empty")));
        }
        if value.contains('\0') {
            return Err(FederatedSharingError::Validation(format!(
                "{field} must not contain null bytes"
            )));
        }
        Ok(())
    }

    fn normalize_capabilities(
        field: &str,
        capabilities: &[String],
    ) -> Result<Vec<String>, FederatedSharingError> {
        if capabilities.is_empty() {
            return Err(FederatedSharingError::Validation(format!(
                "{field} must contain at least one capability"
            )));
        }
        let mut normalized = BTreeSet::new();
        for cap in capabilities {
            if !ALLOWED_CAPABILITIES.contains(&cap.as_str()) {
                return Err(FederatedSharingError::Validation(format!(
                    "unsupported capability in {field}: {cap}"
                )));
            }
            normalized.insert(cap.clone());
        }
        Ok(normalized.into_iter().collect())
    }

    fn compute_policy_sha256(
        tenant_id: &str,
        partner_org_id: &str,
        dataset_slug: &str,
        require_e2ee: bool,
        offered_capabilities: &[String],
    ) -> String {
        let mut hasher = Sha256::new();
        hasher.update(tenant_id.as_bytes());
        hasher.update(b"|");
        hasher.update(partner_org_id.as_bytes());
        hasher.update(b"|");
        hasher.update(dataset_slug.as_bytes());
        hasher.update(b"|");
        hasher.update(if require_e2ee { b"1" } else { b"0" });
        for cap in offered_capabilities {
            hasher.update(b"|");
            hasher.update(cap.as_bytes());
        }
        hex::encode(hasher.finalize())
    }

    fn attestation_payload(record: &FederationLinkRecord) -> String {
        format!(
            "{}|{}|{}|{}|{}|{}",
            record.tenant_id,
            record.id,
            record.partner_org_id,
            record.dataset_slug,
            record.policy_sha256,
            record.require_e2ee
        )
    }

    fn sign_hmac(signing_secret: &[u8], payload: &str) -> Result<String, FederatedSharingError> {
        if signing_secret.is_empty() {
            return Err(FederatedSharingError::Validation(
                "signing_secret must not be empty".to_string(),
            ));
        }
        let mut mac = HmacSha256::new_from_slice(signing_secret)
            .map_err(|e| FederatedSharingError::Validation(format!("hmac init failed: {e}")))?;
        mac.update(payload.as_bytes());
        Ok(hex::encode(mac.finalize().into_bytes()))
    }

    fn verify_hmac_constant_time(
        signing_secret: &[u8],
        payload: &str,
        expected_hex: &str,
    ) -> Result<(), FederatedSharingError> {
        if signing_secret.is_empty() {
            return Err(FederatedSharingError::Validation(
                "signing_secret must not be empty".to_string(),
            ));
        }
        let expected_bytes = hex::decode(expected_hex).map_err(|_| {
            FederatedSharingError::AttestationInvalid("malformed attestation hmac hex".to_string())
        })?;
        let mut mac = HmacSha256::new_from_slice(signing_secret)
            .map_err(|e| FederatedSharingError::Validation(format!("hmac init failed: {e}")))?;
        mac.update(payload.as_bytes());
        mac.verify_slice(&expected_bytes).map_err(|_| {
            FederatedSharingError::AttestationInvalid("link attestation hmac mismatch".to_string())
        })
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
            time: Self::now_secs().to_string(),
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
    ) -> Result<(), FederatedSharingError> {
        let key = format!("{}\0{:020}\0{}", event.tenant_id, Self::now_secs(), event.id);
        self.events
            .put(wtxn, &key, event)
            .map_err(|e| FederatedSharingError::Storage(e.to_string()))
    }

    pub fn create_link(
        &self,
        tenant_id: &str,
        actor_id: &str,
        idempotency_key: Option<&str>,
        signing_secret: &[u8],
        input: CreateFederationLinkInput,
    ) -> Result<(FederationLinkRecord, bool), FederatedSharingError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("actor_id", actor_id)?;
        Self::validate_identifier("partner_org_id", &input.partner_org_id)?;
        Self::validate_identifier("dataset_slug", &input.dataset_slug)?;
        if signing_secret.is_empty() {
            return Err(FederatedSharingError::Validation(
                "signing_secret must not be empty".to_string(),
            ));
        }

        let offered_capabilities =
            Self::normalize_capabilities("offered_capabilities", &input.offered_capabilities)?;

        let mut wtxn =
            self.env.write_txn().map_err(|e| FederatedSharingError::Storage(e.to_string()))?;

        if let Some(idem) = idempotency_key {
            Self::validate_identifier("idempotency_key", idem)?;
            let ikey = Self::tenant_key(tenant_id, idem);
            if let Some(existing_id) = self
                .idempotency
                .get(&wtxn, &ikey)
                .map_err(|e| FederatedSharingError::Storage(e.to_string()))?
            {
                let lkey = Self::tenant_key(tenant_id, &existing_id);
                if let Some(existing) = self
                    .links
                    .get(&wtxn, &lkey)
                    .map_err(|e| FederatedSharingError::Storage(e.to_string()))?
                {
                    return Ok((existing, true));
                }
            }
        }

        let now = Self::now_secs();
        let id = Uuid::new_v4().to_string();
        let policy_sha256 = Self::compute_policy_sha256(
            tenant_id,
            &input.partner_org_id,
            &input.dataset_slug,
            input.require_e2ee,
            &offered_capabilities,
        );
        let sla_met = input.negotiation_latency_ms < NEGOTIATION_SLA_MS;

        let mut record = FederationLinkRecord {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            partner_org_id: input.partner_org_id,
            dataset_slug: input.dataset_slug,
            offered_capabilities,
            negotiation_latency_ms: input.negotiation_latency_ms,
            sla_met,
            require_e2ee: input.require_e2ee,
            policy_sha256,
            attestation_hmac: String::new(),
            status: "active".to_string(),
            version: 1,
            created_by: actor_id.to_string(),
            updated_by: actor_id.to_string(),
            created_at: now,
            updated_at: now,
        };
        let payload = Self::attestation_payload(&record);
        record.attestation_hmac = Self::sign_hmac(signing_secret, &payload)?;

        let lkey = Self::tenant_key(tenant_id, &id);
        self.links
            .put(&mut wtxn, &lkey, &record)
            .map_err(|e| FederatedSharingError::Storage(e.to_string()))?;

        if let Some(idem) = idempotency_key {
            let ikey = Self::tenant_key(tenant_id, idem);
            self.idempotency
                .put(&mut wtxn, &ikey, &id)
                .map_err(|e| FederatedSharingError::Storage(e.to_string()))?;
        }

        let ev = Self::build_event(
            tenant_id,
            actor_id,
            &id,
            "federation_link.created",
            serde_json::json!({
                "partner_org_id": record.partner_org_id,
                "dataset_slug": record.dataset_slug,
                "sla_met": record.sla_met,
                "require_e2ee": record.require_e2ee,
                "policy_sha256": record.policy_sha256,
                "capabilities": record.offered_capabilities,
            }),
        );
        self.append_event(&mut wtxn, &ev)?;
        wtxn.commit().map_err(|e| FederatedSharingError::Storage(e.to_string()))?;
        Ok((record, false))
    }

    pub fn get_link(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<FederationLinkRecord, FederatedSharingError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("id", id)?;
        let rtxn =
            self.env.read_txn().map_err(|e| FederatedSharingError::Storage(e.to_string()))?;
        let lkey = Self::tenant_key(tenant_id, id);
        self.links
            .get(&rtxn, &lkey)
            .map_err(|e| FederatedSharingError::Storage(e.to_string()))?
            .ok_or_else(|| FederatedSharingError::NotFound(id.to_string()))
    }

    pub fn list_links(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<FederationLinkRecord>, FederatedSharingError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        let rtxn =
            self.env.read_txn().map_err(|e| FederatedSharingError::Storage(e.to_string()))?;
        let prefix = Self::tenant_prefix(tenant_id);
        let mut out = Vec::new();
        let iter = self
            .links
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| FederatedSharingError::Storage(e.to_string()))?;
        for item in iter {
            let (_, val) = item.map_err(|e| FederatedSharingError::Storage(e.to_string()))?;
            out.push(val);
        }
        Ok(out)
    }

    pub fn update_link(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        signing_secret: &[u8],
        input: UpdateFederationLinkInput,
    ) -> Result<FederationLinkRecord, FederatedSharingError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("actor_id", actor_id)?;
        Self::validate_identifier("id", id)?;
        if signing_secret.is_empty() {
            return Err(FederatedSharingError::Validation(
                "signing_secret must not be empty".to_string(),
            ));
        }

        let mut wtxn =
            self.env.write_txn().map_err(|e| FederatedSharingError::Storage(e.to_string()))?;
        let lkey = Self::tenant_key(tenant_id, id);
        let mut record = self
            .links
            .get(&wtxn, &lkey)
            .map_err(|e| FederatedSharingError::Storage(e.to_string()))?
            .ok_or_else(|| FederatedSharingError::NotFound(id.to_string()))?;

        if record.version != input.expected_version {
            return Err(FederatedSharingError::VersionConflict {
                expected: input.expected_version,
                actual: record.version,
            });
        }

        if let Some(status) = input.status {
            if !matches!(status.as_str(), "active" | "suspended" | "revoked" | "pending") {
                return Err(FederatedSharingError::Validation(format!(
                    "invalid federation link status: {status}"
                )));
            }
            record.status = status;
        }
        if let Some(caps) = input.offered_capabilities {
            record.offered_capabilities =
                Self::normalize_capabilities("offered_capabilities", &caps)?;
            record.policy_sha256 = Self::compute_policy_sha256(
                &record.tenant_id,
                &record.partner_org_id,
                &record.dataset_slug,
                record.require_e2ee,
                &record.offered_capabilities,
            );
        }

        let payload = Self::attestation_payload(&record);
        record.attestation_hmac = Self::sign_hmac(signing_secret, &payload)?;
        record.version += 1;
        record.updated_by = actor_id.to_string();
        record.updated_at = Self::now_secs();

        self.links
            .put(&mut wtxn, &lkey, &record)
            .map_err(|e| FederatedSharingError::Storage(e.to_string()))?;

        let ev = Self::build_event(
            tenant_id,
            actor_id,
            id,
            "federation_link.updated",
            serde_json::json!({
                "status": record.status,
                "version": record.version,
                "policy_sha256": record.policy_sha256,
                "capabilities": record.offered_capabilities,
            }),
        );
        self.append_event(&mut wtxn, &ev)?;
        wtxn.commit().map_err(|e| FederatedSharingError::Storage(e.to_string()))?;
        Ok(record)
    }

    pub fn delete_link(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
    ) -> Result<(), FederatedSharingError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("actor_id", actor_id)?;
        Self::validate_identifier("id", id)?;

        let mut wtxn =
            self.env.write_txn().map_err(|e| FederatedSharingError::Storage(e.to_string()))?;
        let lkey = Self::tenant_key(tenant_id, id);
        let existed = self
            .links
            .delete(&mut wtxn, &lkey)
            .map_err(|e| FederatedSharingError::Storage(e.to_string()))?;
        if !existed {
            return Err(FederatedSharingError::NotFound(id.to_string()));
        }

        // Cascade delete idempotency pointers to prevent resurrection.
        let prefix = Self::tenant_prefix(tenant_id);
        let keys_to_remove: Vec<String> = {
            let iter = self
                .idempotency
                .prefix_iter(&wtxn, &prefix)
                .map_err(|e| FederatedSharingError::Storage(e.to_string()))?;
            let mut found = Vec::new();
            for item in iter {
                let (k, v) = item.map_err(|e| FederatedSharingError::Storage(e.to_string()))?;
                if v == id {
                    found.push(k.to_string());
                }
            }
            found
        };
        for k in keys_to_remove {
            self.idempotency
                .delete(&mut wtxn, &k)
                .map_err(|e| FederatedSharingError::Storage(e.to_string()))?;
        }

        let ev = Self::build_event(
            tenant_id,
            actor_id,
            id,
            "federation_link.deleted",
            serde_json::json!({ "deleted_id": id }),
        );
        self.append_event(&mut wtxn, &ev)?;
        wtxn.commit().map_err(|e| FederatedSharingError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn negotiate_handshake(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        signing_secret: &[u8],
        input: NegotiateHandshakeInput,
    ) -> Result<NegotiateHandshakeResult, FederatedSharingError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("actor_id", actor_id)?;
        Self::validate_identifier("id", id)?;

        let consumer_caps =
            Self::normalize_capabilities("consumer_capabilities", &input.consumer_capabilities)?;

        let mut wtxn =
            self.env.write_txn().map_err(|e| FederatedSharingError::Storage(e.to_string()))?;
        let lkey = Self::tenant_key(tenant_id, id);
        let record = self
            .links
            .get(&wtxn, &lkey)
            .map_err(|e| FederatedSharingError::Storage(e.to_string()))?
            .ok_or_else(|| FederatedSharingError::NotFound(id.to_string()))?;

        let att_payload = Self::attestation_payload(&record);
        Self::verify_hmac_constant_time(signing_secret, &att_payload, &record.attestation_hmac)?;

        let offered_set: BTreeSet<&str> =
            record.offered_capabilities.iter().map(String::as_str).collect();
        let consumer_set: BTreeSet<&str> = consumer_caps.iter().map(String::as_str).collect();
        let negotiated_capabilities: Vec<String> =
            offered_set.intersection(&consumer_set).map(|cap| (*cap).to_string()).collect();

        if negotiated_capabilities.is_empty() {
            return Err(FederatedSharingError::CapabilityMismatch(
                "no common capabilities between federation link and consumer".to_string(),
            ));
        }

        if record.require_e2ee && !negotiated_capabilities.iter().any(|c| c == E2EE_CAPABILITY) {
            return Err(FederatedSharingError::CapabilityMismatch(
                "link requires e2ee_envelope capability in negotiated intersection".to_string(),
            ));
        }

        let sla_met = input.observed_latency_ms < NEGOTIATION_SLA_MS;
        let hs_payload = format!(
            "{}|{}|{}|{}|{}|{}",
            tenant_id,
            record.id,
            record.partner_org_id,
            negotiated_capabilities.join(","),
            sla_met,
            input.observed_latency_ms
        );
        let handshake_hmac = Self::sign_hmac(signing_secret, &hs_payload)?;

        let ev = Self::build_event(
            tenant_id,
            actor_id,
            id,
            "federation_link.handshake_negotiated",
            serde_json::json!({
                "partner_org_id": record.partner_org_id,
                "negotiated_capabilities": negotiated_capabilities,
                "observed_latency_ms": input.observed_latency_ms,
                "sla_met": sla_met,
            }),
        );
        self.append_event(&mut wtxn, &ev)?;
        wtxn.commit().map_err(|e| FederatedSharingError::Storage(e.to_string()))?;

        Ok(NegotiateHandshakeResult {
            link_id: record.id,
            partner_org_id: record.partner_org_id,
            negotiated_capabilities,
            sla_met,
            handshake_hmac,
        })
    }

    pub fn set_degraded_mode(
        &self,
        tenant_id: &str,
        actor_id: &str,
        enabled: bool,
    ) -> Result<bool, FederatedSharingError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("actor_id", actor_id)?;
        let mut wtxn =
            self.env.write_txn().map_err(|e| FederatedSharingError::Storage(e.to_string()))?;
        self.degraded
            .put(&mut wtxn, tenant_id, &enabled)
            .map_err(|e| FederatedSharingError::Storage(e.to_string()))?;
        let ev = Self::build_event(
            tenant_id,
            actor_id,
            tenant_id,
            "tenant.degraded_mode_updated",
            serde_json::json!({ "degraded": enabled }),
        );
        self.append_event(&mut wtxn, &ev)?;
        wtxn.commit().map_err(|e| FederatedSharingError::Storage(e.to_string()))?;
        Ok(enabled)
    }

    pub fn is_degraded(&self, tenant_id: &str) -> Result<bool, FederatedSharingError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        let rtxn =
            self.env.read_txn().map_err(|e| FederatedSharingError::Storage(e.to_string()))?;
        Ok(self
            .degraded
            .get(&rtxn, tenant_id)
            .map_err(|e| FederatedSharingError::Storage(e.to_string()))?
            .unwrap_or(false))
    }

    pub fn list_events(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<CloudEventEnvelope>, FederatedSharingError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        let rtxn =
            self.env.read_txn().map_err(|e| FederatedSharingError::Storage(e.to_string()))?;
        let prefix = Self::tenant_prefix(tenant_id);
        let mut out = Vec::new();
        let iter = self
            .events
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| FederatedSharingError::Storage(e.to_string()))?;
        for item in iter {
            let (_, ev) = item.map_err(|e| FederatedSharingError::Storage(e.to_string()))?;
            out.push(ev);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    const SECRET: &[u8] = b"f37-federated-signing-secret-32b!";

    fn sample_input() -> CreateFederationLinkInput {
        CreateFederationLinkInput {
            partner_org_id: "org-partner-acme".to_string(),
            dataset_slug: "clinical-outcomes-v2".to_string(),
            offered_capabilities: vec![
                "federated_rag".to_string(),
                "read_index".to_string(),
                "e2ee_envelope".to_string(),
            ],
            negotiation_latency_ms: 32,
            require_e2ee: true,
        }
    }

    #[test]
    fn constants_match_contract_spec() {
        assert_eq!(FEATURE_ID, "R24-F37");
        assert_eq!(CONTRACT_ID, "internal.core.v1");
        assert_eq!(
            CLOUDEVENT_TYPE,
            "com.strataiq.r24.cross_org_federated_sharing_data_marketplace.v1"
        );
        assert_eq!(TABLE_NAME, "granola_ecosystem_federation_links_f37");
        assert_eq!(ALLOWED_CAPABILITIES.len(), 5);
    }

    #[test]
    fn crud_lifecycle_and_canonical_policy_digest() {
        let dir = tempdir().unwrap();
        let store = FederatedSharingStore::open(dir.path()).unwrap();

        let (created, dedup) = store
            .create_link("tenant-a", "actor-1", Some("idem-1"), SECRET, sample_input())
            .unwrap();
        assert!(!dedup);
        assert!(created.sla_met);
        assert_eq!(created.status, "active");
        assert_eq!(created.version, 1);
        assert_eq!(created.policy_sha256.len(), 64);
        assert_eq!(created.attestation_hmac.len(), 64);
        assert_eq!(
            created.offered_capabilities,
            vec!["e2ee_envelope", "federated_rag", "read_index"]
        );

        let fetched = store.get_link("tenant-a", &created.id).unwrap();
        assert_eq!(fetched, created);
        assert_eq!(store.list_links("tenant-a").unwrap().len(), 1);

        let updated = store
            .update_link(
                "tenant-a",
                "actor-2",
                &created.id,
                SECRET,
                UpdateFederationLinkInput {
                    expected_version: 1,
                    status: Some("suspended".to_string()),
                    offered_capabilities: Some(vec![
                        "read_index".to_string(),
                        "audit_export".to_string(),
                        "e2ee_envelope".to_string(),
                    ]),
                },
            )
            .unwrap();
        assert_eq!(updated.version, 2);
        assert_eq!(updated.status, "suspended");
        assert_eq!(updated.updated_by, "actor-2");
        assert_ne!(updated.policy_sha256, created.policy_sha256);
    }

    #[test]
    fn capability_allowlist_rejects_unknown_and_empty() {
        let dir = tempdir().unwrap();
        let store = FederatedSharingStore::open(dir.path()).unwrap();

        let mut bad = sample_input();
        bad.offered_capabilities = vec!["raw_sql_dump".to_string()];
        assert!(matches!(
            store.create_link("tenant-a", "actor-1", None, SECRET, bad),
            Err(FederatedSharingError::Validation(_))
        ));

        let mut empty = sample_input();
        empty.offered_capabilities = vec![];
        assert!(matches!(
            store.create_link("tenant-a", "actor-1", None, SECRET, empty),
            Err(FederatedSharingError::Validation(_))
        ));
    }

    #[test]
    fn sla_boundary_strictly_under_50ms() {
        let dir = tempdir().unwrap();
        let store = FederatedSharingStore::open(dir.path()).unwrap();

        let mut at_limit = sample_input();
        at_limit.negotiation_latency_ms = 50;
        let (rec_limit, _) =
            store.create_link("tenant-a", "actor-1", None, SECRET, at_limit).unwrap();
        assert!(!rec_limit.sla_met);

        let mut under = sample_input();
        under.negotiation_latency_ms = 49;
        let (rec_under, _) = store.create_link("tenant-a", "actor-1", None, SECRET, under).unwrap();
        assert!(rec_under.sla_met);

        let hs_slow = store
            .negotiate_handshake(
                "tenant-a",
                "actor-1",
                &rec_under.id,
                SECRET,
                NegotiateHandshakeInput {
                    consumer_capabilities: vec![
                        "read_index".to_string(),
                        "e2ee_envelope".to_string(),
                    ],
                    observed_latency_ms: 50,
                },
            )
            .unwrap();
        assert!(!hs_slow.sla_met);
    }

    #[test]
    fn handshake_intersects_capabilities_and_signs_hmac() {
        let dir = tempdir().unwrap();
        let store = FederatedSharingStore::open(dir.path()).unwrap();

        let (link, _) =
            store.create_link("tenant-a", "actor-1", None, SECRET, sample_input()).unwrap();

        let res = store
            .negotiate_handshake(
                "tenant-a",
                "consumer-1",
                &link.id,
                SECRET,
                NegotiateHandshakeInput {
                    consumer_capabilities: vec![
                        "delta_sync".to_string(),
                        "read_index".to_string(),
                        "e2ee_envelope".to_string(),
                    ],
                    observed_latency_ms: 18,
                },
            )
            .unwrap();

        assert_eq!(res.link_id, link.id);
        assert_eq!(res.partner_org_id, "org-partner-acme");
        assert_eq!(res.negotiated_capabilities, vec!["e2ee_envelope", "read_index"]);
        assert!(res.sla_met);
        assert_eq!(res.handshake_hmac.len(), 64);
    }

    #[test]
    fn handshake_rejects_empty_intersection() {
        let dir = tempdir().unwrap();
        let store = FederatedSharingStore::open(dir.path()).unwrap();

        let (link, _) =
            store.create_link("tenant-a", "actor-1", None, SECRET, sample_input()).unwrap();

        let err = store
            .negotiate_handshake(
                "tenant-a",
                "consumer-1",
                &link.id,
                SECRET,
                NegotiateHandshakeInput {
                    consumer_capabilities: vec!["audit_export".to_string()],
                    observed_latency_ms: 10,
                },
            )
            .unwrap_err();
        assert!(matches!(err, FederatedSharingError::CapabilityMismatch(_)));
    }

    #[test]
    fn handshake_enforces_e2ee_envelope_when_required() {
        let dir = tempdir().unwrap();
        let store = FederatedSharingStore::open(dir.path()).unwrap();

        let (link, _) =
            store.create_link("tenant-a", "actor-1", None, SECRET, sample_input()).unwrap();

        // Consumer lacks e2ee_envelope while link requires it.
        let err = store
            .negotiate_handshake(
                "tenant-a",
                "consumer-1",
                &link.id,
                SECRET,
                NegotiateHandshakeInput {
                    consumer_capabilities: vec!["read_index".to_string()],
                    observed_latency_ms: 12,
                },
            )
            .unwrap_err();
        assert!(matches!(err, FederatedSharingError::CapabilityMismatch(_)));

        // When require_e2ee is false, read_index alone succeeds.
        let mut optional = sample_input();
        optional.require_e2ee = false;
        let (link_opt, _) =
            store.create_link("tenant-a", "actor-1", None, SECRET, optional).unwrap();
        let ok = store
            .negotiate_handshake(
                "tenant-a",
                "consumer-1",
                &link_opt.id,
                SECRET,
                NegotiateHandshakeInput {
                    consumer_capabilities: vec!["read_index".to_string()],
                    observed_latency_ms: 12,
                },
            )
            .unwrap();
        assert_eq!(ok.negotiated_capabilities, vec!["read_index"]);
    }

    #[test]
    fn handshake_rejects_wrong_signing_secret_in_constant_time() {
        let dir = tempdir().unwrap();
        let store = FederatedSharingStore::open(dir.path()).unwrap();

        let (link, _) =
            store.create_link("tenant-a", "actor-1", None, SECRET, sample_input()).unwrap();

        let err = store
            .negotiate_handshake(
                "tenant-a",
                "consumer-1",
                &link.id,
                b"wrong-secret-key-should-not-pass!",
                NegotiateHandshakeInput {
                    consumer_capabilities: vec![
                        "read_index".to_string(),
                        "e2ee_envelope".to_string(),
                    ],
                    observed_latency_ms: 15,
                },
            )
            .unwrap_err();
        assert!(matches!(err, FederatedSharingError::AttestationInvalid(_)));
    }

    #[test]
    fn idempotency_deduplicates_per_tenant_and_optimistic_lock_returns_conflict() {
        let dir = tempdir().unwrap();
        let store = FederatedSharingStore::open(dir.path()).unwrap();

        let (a, d1) =
            store.create_link("tenant-a", "actor-1", Some("k1"), SECRET, sample_input()).unwrap();
        let (b, d2) =
            store.create_link("tenant-a", "actor-1", Some("k1"), SECRET, sample_input()).unwrap();
        assert!(!d1);
        assert!(d2);
        assert_eq!(a.id, b.id);

        // Same key under a different tenant creates a distinct record.
        let (c, d3) =
            store.create_link("tenant-b", "actor-1", Some("k1"), SECRET, sample_input()).unwrap();
        assert!(!d3);
        assert_ne!(a.id, c.id);

        let err = store
            .update_link(
                "tenant-a",
                "actor-1",
                &a.id,
                SECRET,
                UpdateFederationLinkInput {
                    expected_version: 99,
                    status: Some("revoked".to_string()),
                    offered_capabilities: None,
                },
            )
            .unwrap_err();
        assert!(matches!(err, FederatedSharingError::VersionConflict { expected: 99, actual: 1 }));
    }

    #[test]
    fn cross_tenant_isolation_cascading_delete_and_event_survival() {
        let dir = tempdir().unwrap();
        let store = FederatedSharingStore::open(dir.path()).unwrap();

        let (created, _) = store
            .create_link("tenant-a", "actor-1", Some("idem-del"), SECRET, sample_input())
            .unwrap();
        assert!(matches!(
            store.get_link("tenant-b", &created.id),
            Err(FederatedSharingError::NotFound(_))
        ));
        assert!(matches!(
            store.delete_link("tenant-b", "actor-1", &created.id),
            Err(FederatedSharingError::NotFound(_))
        ));

        store.delete_link("tenant-a", "actor-1", &created.id).unwrap();
        assert!(matches!(
            store.get_link("tenant-a", &created.id),
            Err(FederatedSharingError::NotFound(_))
        ));

        // Re-using same idempotency key after delete creates a fresh record (no resurrection).
        let (fresh, dedup) = store
            .create_link("tenant-a", "actor-1", Some("idem-del"), SECRET, sample_input())
            .unwrap();
        assert!(!dedup);
        assert_ne!(fresh.id, created.id);

        // Immutable CloudEvents survive delete.
        let events = store.list_events("tenant-a").unwrap();
        assert!(events.len() >= 3);
        assert!(events.iter().any(|e| e.action == "federation_link.deleted"));
        assert!(events.iter().all(|e| e.contract_id == CONTRACT_ID));
    }

    #[test]
    fn degraded_mode_is_isolated_per_tenant() {
        let dir = tempdir().unwrap();
        let store = FederatedSharingStore::open(dir.path()).unwrap();

        assert!(!store.is_degraded("tenant-a").unwrap());
        assert!(!store.is_degraded("tenant-b").unwrap());

        store.set_degraded_mode("tenant-a", "actor-1", true).unwrap();
        assert!(store.is_degraded("tenant-a").unwrap());
        assert!(!store.is_degraded("tenant-b").unwrap());

        store.set_degraded_mode("tenant-a", "actor-1", false).unwrap();
        assert!(!store.is_degraded("tenant-a").unwrap());
    }
}
