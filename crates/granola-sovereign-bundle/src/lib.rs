//! Granola `R24-F31` — Air-Gapped Sovereign Docker & Helm Bundle (`internal.core.v1`).
//!
//! Provides ACID LMDB (`heed`) persistence for tenant-scoped sovereign release metadata with
//! pinned `sha256:` image digest validation, `<90s` cold-boot SLA tracking, deterministic
//! SHA-256 manifest hashing, constant-time HMAC-SHA256 attestation verification, GitOps drift
//! reconciliation, per-tenant degraded-mode state, `Idempotency-Key` deduplication, optimistic
//! locking, cascading deletes without resurrection, and an immutable CloudEvents 1.0 audit ledger.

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

pub const FEATURE_ID: &str = "R24-F31";
pub const CONTRACT_ID: &str = "internal.core.v1";
pub const CLOUDEVENT_TYPE: &str = "com.strataiq.r24.air_gapped_sovereign_docker_helm_bundle.v1";
pub const TABLE_NAME: &str = "granola_deployment_release_meta_f31";

const MAX_LMDB_DBS: u32 = 8;
const LMDB_MAP_SIZE: usize = 64 * 1024 * 1024;
const SLA_COLD_BOOT_SECONDS_LIMIT: u32 = 90;
const DIGEST_PREFIX: &str = "sha256:";
const SHA256_HEX_LEN: usize = 64;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Error)]
pub enum SovereignBundleError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("release not found: {0}")]
    NotFound(String),
    #[error("version conflict: expected {expected}, actual {actual}")]
    VersionConflict { expected: u64, actual: u64 },
    #[error("attestation verification failed: {0}")]
    AttestationFailed(String),
    #[error("storage error: {0}")]
    Storage(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ImagePin {
    pub image: String,
    pub digest_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CreateReleaseInput {
    pub release_name: String,
    pub chart_version: String,
    pub target_cluster: String,
    pub air_gapped: bool,
    pub cold_boot_seconds: u32,
    pub image_pins: Vec<ImagePin>,
    pub gitops_commit_sha: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateReleaseInput {
    pub expected_version: u64,
    pub status: Option<String>,
    pub cold_boot_seconds: Option<u32>,
    pub gitops_commit_sha: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReconcileInput {
    pub observed_gitops_sha: String,
    pub observed_digests: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReconcileResult {
    pub release_id: String,
    pub in_sync: bool,
    pub drifted_digests: Vec<String>,
    pub recommended_action: String,
    pub attestation_hmac: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SovereignReleaseRecord {
    pub id: String,
    pub tenant_id: String,
    pub release_name: String,
    pub chart_version: String,
    pub target_cluster: String,
    pub air_gapped: bool,
    pub cold_boot_seconds: u32,
    pub sla_met: bool,
    pub image_pins: Vec<ImagePin>,
    pub gitops_commit_sha: String,
    pub manifest_sha256: String,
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

pub struct SovereignBundleStore {
    env: Env<WithoutTls>,
    releases: Database<'static, Str, SerdeJson<SovereignReleaseRecord>>,
    idempotency: Database<'static, Str, SerdeJson<String>>,
    events: Database<'static, Str, SerdeJson<CloudEventEnvelope>>,
    degraded: Database<'static, Str, SerdeJson<bool>>,
}

impl SovereignBundleStore {
    pub fn open(path: &Path) -> Result<Self, SovereignBundleError> {
        fs::create_dir_all(path).map_err(|e| SovereignBundleError::Storage(e.to_string()))?;
        let mut options = EnvOpenOptions::new().read_txn_without_tls();
        options.map_size(LMDB_MAP_SIZE).max_dbs(MAX_LMDB_DBS);
        // SAFETY: Environment is owned exclusively by this store instance with WithoutTls enabled.
        let env = unsafe { options.open(path) }
            .map_err(|e| SovereignBundleError::Storage(e.to_string()))?;
        let wtxn = env.write_txn().map_err(|e| SovereignBundleError::Storage(e.to_string()))?;
        let heed::CommitOrAbort::Commit((releases, idempotency, events, degraded)) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, heed::Error> {
                let releases = dbo.create_database(wtxn, Some("granola_f31_releases"))?;
                let idempotency = dbo.create_database(wtxn, Some("granola_f31_idempotency"))?;
                let events = dbo.create_database(wtxn, Some("granola_f31_events"))?;
                let degraded = dbo.create_database(wtxn, Some("granola_f31_degraded"))?;
                Ok(heed::CommitOrAbort::<_, ()>::Commit((releases, idempotency, events, degraded)))
            })
            .map_err(|e| SovereignBundleError::Storage(format!("lmdb init failed: {e:?}")))?
        else {
            return Err(SovereignBundleError::Storage("lmdb init aborted".to_string()));
        };
        Ok(Self { env, releases, idempotency, events, degraded })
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

    fn validate_identifier(field: &str, value: &str) -> Result<(), SovereignBundleError> {
        if value.trim().is_empty() {
            return Err(SovereignBundleError::Validation(format!("{field} must not be empty")));
        }
        if value.contains('\0') {
            return Err(SovereignBundleError::Validation(format!(
                "{field} must not contain null bytes"
            )));
        }
        Ok(())
    }

    fn validate_signing_secret(secret: &[u8]) -> Result<(), SovereignBundleError> {
        if secret.is_empty() {
            return Err(SovereignBundleError::Validation(
                "signing_secret must not be empty".to_string(),
            ));
        }
        Ok(())
    }

    fn validate_digest(field: &str, digest: &str) -> Result<(), SovereignBundleError> {
        let Some(hex_part) = digest.strip_prefix(DIGEST_PREFIX) else {
            return Err(SovereignBundleError::Validation(format!(
                "{field} must start with '{DIGEST_PREFIX}'"
            )));
        };
        if hex_part.len() != SHA256_HEX_LEN || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(SovereignBundleError::Validation(format!(
                "{field} must contain {SHA256_HEX_LEN} hex characters after '{DIGEST_PREFIX}'"
            )));
        }
        Ok(())
    }

    fn validate_image_pin(pin: &ImagePin, index: usize) -> Result<(), SovereignBundleError> {
        Self::validate_identifier(&format!("image_pins[{index}].image"), &pin.image)?;
        Self::validate_digest(&format!("image_pins[{index}].digest_sha256"), &pin.digest_sha256)?;
        Ok(())
    }

    fn compute_manifest_sha256(
        release_name: &str,
        chart_version: &str,
        target_cluster: &str,
        air_gapped: bool,
        gitops_commit_sha: &str,
        image_pins: &[ImagePin],
    ) -> String {
        let mut hasher = Sha256::new();
        hasher.update(release_name.as_bytes());
        hasher.update(b"|");
        hasher.update(chart_version.as_bytes());
        hasher.update(b"|");
        hasher.update(target_cluster.as_bytes());
        hasher.update(b"|");
        hasher.update([u8::from(air_gapped)]);
        hasher.update(b"|");
        hasher.update(gitops_commit_sha.as_bytes());
        for pin in image_pins {
            hasher.update(b"|");
            hasher.update(pin.image.as_bytes());
            hasher.update(b"@");
            hasher.update(pin.digest_sha256.to_ascii_lowercase().as_bytes());
        }
        hex::encode(hasher.finalize())
    }

    fn sign_manifest(
        manifest_sha256: &str,
        signing_secret: &[u8],
    ) -> Result<String, SovereignBundleError> {
        let mut mac = HmacSha256::new_from_slice(signing_secret)
            .map_err(|e| SovereignBundleError::Storage(format!("hmac init failed: {e}")))?;
        mac.update(manifest_sha256.as_bytes());
        Ok(hex::encode(mac.finalize().into_bytes()))
    }

    fn verify_manifest_hmac(
        manifest_sha256: &str,
        attestation_hmac: &str,
        signing_secret: &[u8],
    ) -> Result<(), SovereignBundleError> {
        let expected_tag = hex::decode(attestation_hmac).map_err(|_| {
            SovereignBundleError::AttestationFailed("malformed attestation hmac hex".to_string())
        })?;
        let mut mac = HmacSha256::new_from_slice(signing_secret)
            .map_err(|e| SovereignBundleError::Storage(format!("hmac init failed: {e}")))?;
        mac.update(manifest_sha256.as_bytes());
        mac.verify_slice(&expected_tag).map_err(|_| {
            SovereignBundleError::AttestationFailed("hmac signature mismatch".to_string())
        })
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

    /// Creates a new sovereign release record.
    ///
    /// Returns `(record, replayed)`, where `replayed` is `true` if an existing record was
    /// returned for the supplied `idempotency_key`, or `false` if a new record was persisted.
    pub fn create_release(
        &self,
        tenant_id: &str,
        actor_id: &str,
        idempotency_key: Option<&str>,
        signing_secret: &[u8],
        input: CreateReleaseInput,
    ) -> Result<(SovereignReleaseRecord, bool), SovereignBundleError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("actor_id", actor_id)?;
        Self::validate_signing_secret(signing_secret)?;
        Self::validate_identifier("release_name", &input.release_name)?;
        Self::validate_identifier("chart_version", &input.chart_version)?;
        Self::validate_identifier("target_cluster", &input.target_cluster)?;
        Self::validate_identifier("gitops_commit_sha", &input.gitops_commit_sha)?;
        if input.image_pins.is_empty() {
            return Err(SovereignBundleError::Validation(
                "image_pins must contain at least one pinned image".to_string(),
            ));
        }
        for (idx, pin) in input.image_pins.iter().enumerate() {
            Self::validate_image_pin(pin, idx)?;
        }
        if let Some(key) = idempotency_key {
            Self::validate_identifier("idempotency_key", key)?;
        }

        let mut wtxn =
            self.env.write_txn().map_err(|e| SovereignBundleError::Storage(e.to_string()))?;

        if let Some(idem_key) = idempotency_key {
            let scoped_idem = Self::tenant_key(tenant_id, idem_key);
            if let Some(existing_id) = self
                .idempotency
                .get(&wtxn, &scoped_idem)
                .map_err(|e| SovereignBundleError::Storage(e.to_string()))?
            {
                let release_key = Self::tenant_key(tenant_id, &existing_id);
                if let Some(existing) = self
                    .releases
                    .get(&wtxn, &release_key)
                    .map_err(|e| SovereignBundleError::Storage(e.to_string()))?
                {
                    return Ok((existing, true));
                }
            }
        }

        let id = Uuid::new_v4().to_string();
        let now = Self::now_secs();
        let sla_met = input.cold_boot_seconds < SLA_COLD_BOOT_SECONDS_LIMIT;
        let manifest_sha256 = Self::compute_manifest_sha256(
            &input.release_name,
            &input.chart_version,
            &input.target_cluster,
            input.air_gapped,
            &input.gitops_commit_sha,
            &input.image_pins,
        );
        let attestation_hmac = Self::sign_manifest(&manifest_sha256, signing_secret)?;

        let record = SovereignReleaseRecord {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            release_name: input.release_name,
            chart_version: input.chart_version,
            target_cluster: input.target_cluster,
            air_gapped: input.air_gapped,
            cold_boot_seconds: input.cold_boot_seconds,
            sla_met,
            image_pins: input.image_pins,
            gitops_commit_sha: input.gitops_commit_sha,
            manifest_sha256,
            attestation_hmac,
            status: "staged".to_string(),
            version: 1,
            created_by: actor_id.to_string(),
            updated_by: actor_id.to_string(),
            created_at: now,
            updated_at: now,
        };

        let storage_key = Self::tenant_key(tenant_id, &id);
        self.releases
            .put(&mut wtxn, &storage_key, &record)
            .map_err(|e| SovereignBundleError::Storage(e.to_string()))?;

        if let Some(idem_key) = idempotency_key {
            let scoped_idem = Self::tenant_key(tenant_id, idem_key);
            self.idempotency
                .put(&mut wtxn, &scoped_idem, &id)
                .map_err(|e| SovereignBundleError::Storage(e.to_string()))?;
        }

        let event = Self::build_event(
            tenant_id,
            actor_id,
            &id,
            "release.created",
            now,
            serde_json::json!({
                "release_id": record.id,
                "release_name": record.release_name,
                "chart_version": record.chart_version,
                "target_cluster": record.target_cluster,
                "air_gapped": record.air_gapped,
                "cold_boot_seconds": record.cold_boot_seconds,
                "sla_met": record.sla_met,
                "gitops_commit_sha": record.gitops_commit_sha,
                "manifest_sha256": record.manifest_sha256,
                "status": record.status,
                "version": record.version,
                "table": TABLE_NAME,
            }),
        );
        let event_key = Self::tenant_key(tenant_id, &event.id);
        self.events
            .put(&mut wtxn, &event_key, &event)
            .map_err(|e| SovereignBundleError::Storage(e.to_string()))?;

        wtxn.commit().map_err(|e| SovereignBundleError::Storage(e.to_string()))?;
        Ok((record, false))
    }

    pub fn get_release(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<SovereignReleaseRecord, SovereignBundleError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("id", id)?;

        let rtxn = self.env.read_txn().map_err(|e| SovereignBundleError::Storage(e.to_string()))?;
        let key = Self::tenant_key(tenant_id, id);
        self.releases
            .get(&rtxn, &key)
            .map_err(|e| SovereignBundleError::Storage(e.to_string()))?
            .ok_or_else(|| SovereignBundleError::NotFound(id.to_string()))
    }

    pub fn list_releases(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<SovereignReleaseRecord>, SovereignBundleError> {
        Self::validate_identifier("tenant_id", tenant_id)?;

        let rtxn = self.env.read_txn().map_err(|e| SovereignBundleError::Storage(e.to_string()))?;
        let prefix = Self::tenant_prefix(tenant_id);
        let mut results = Vec::new();
        for item in self
            .releases
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| SovereignBundleError::Storage(e.to_string()))?
        {
            let (_, record) = item.map_err(|e| SovereignBundleError::Storage(e.to_string()))?;
            results.push(record);
        }
        Ok(results)
    }

    pub fn update_release(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        signing_secret: &[u8],
        input: UpdateReleaseInput,
    ) -> Result<SovereignReleaseRecord, SovereignBundleError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("actor_id", actor_id)?;
        Self::validate_identifier("id", id)?;
        Self::validate_signing_secret(signing_secret)?;
        if let Some(ref status) = input.status {
            Self::validate_identifier("status", status)?;
        }
        if let Some(ref sha) = input.gitops_commit_sha {
            Self::validate_identifier("gitops_commit_sha", sha)?;
        }

        let mut wtxn =
            self.env.write_txn().map_err(|e| SovereignBundleError::Storage(e.to_string()))?;
        let key = Self::tenant_key(tenant_id, id);
        let mut record = self
            .releases
            .get(&wtxn, &key)
            .map_err(|e| SovereignBundleError::Storage(e.to_string()))?
            .ok_or_else(|| SovereignBundleError::NotFound(id.to_string()))?;

        if record.version != input.expected_version {
            return Err(SovereignBundleError::VersionConflict {
                expected: input.expected_version,
                actual: record.version,
            });
        }

        let mut manifest_changed = false;
        if let Some(status) = input.status {
            record.status = status;
        }
        if let Some(cold_boot_seconds) = input.cold_boot_seconds {
            record.cold_boot_seconds = cold_boot_seconds;
            record.sla_met = cold_boot_seconds < SLA_COLD_BOOT_SECONDS_LIMIT;
        }
        if let Some(gitops_commit_sha) = input.gitops_commit_sha {
            record.gitops_commit_sha = gitops_commit_sha;
            manifest_changed = true;
        }
        if manifest_changed {
            record.manifest_sha256 = Self::compute_manifest_sha256(
                &record.release_name,
                &record.chart_version,
                &record.target_cluster,
                record.air_gapped,
                &record.gitops_commit_sha,
                &record.image_pins,
            );
            record.attestation_hmac = Self::sign_manifest(&record.manifest_sha256, signing_secret)?;
        }

        let now = Self::now_secs();
        record.version += 1;
        record.updated_at = now;
        record.updated_by = actor_id.to_string();

        self.releases
            .put(&mut wtxn, &key, &record)
            .map_err(|e| SovereignBundleError::Storage(e.to_string()))?;

        let event = Self::build_event(
            tenant_id,
            actor_id,
            id,
            "release.updated",
            now,
            serde_json::json!({
                "release_id": record.id,
                "status": record.status,
                "cold_boot_seconds": record.cold_boot_seconds,
                "sla_met": record.sla_met,
                "gitops_commit_sha": record.gitops_commit_sha,
                "manifest_sha256": record.manifest_sha256,
                "version": record.version,
                "table": TABLE_NAME,
            }),
        );
        let event_key = Self::tenant_key(tenant_id, &event.id);
        self.events
            .put(&mut wtxn, &event_key, &event)
            .map_err(|e| SovereignBundleError::Storage(e.to_string()))?;

        wtxn.commit().map_err(|e| SovereignBundleError::Storage(e.to_string()))?;
        Ok(record)
    }

    pub fn delete_release(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
    ) -> Result<(), SovereignBundleError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("actor_id", actor_id)?;
        Self::validate_identifier("id", id)?;

        let mut wtxn =
            self.env.write_txn().map_err(|e| SovereignBundleError::Storage(e.to_string()))?;
        let key = Self::tenant_key(tenant_id, id);
        let existing = self
            .releases
            .get(&wtxn, &key)
            .map_err(|e| SovereignBundleError::Storage(e.to_string()))?
            .ok_or_else(|| SovereignBundleError::NotFound(id.to_string()))?;

        self.releases
            .delete(&mut wtxn, &key)
            .map_err(|e| SovereignBundleError::Storage(e.to_string()))?;

        let prefix = Self::tenant_prefix(tenant_id);
        let mut stale_idem_keys = Vec::new();
        for item in self
            .idempotency
            .prefix_iter(&wtxn, &prefix)
            .map_err(|e| SovereignBundleError::Storage(e.to_string()))?
        {
            let (idem_key, target_id) =
                item.map_err(|e| SovereignBundleError::Storage(e.to_string()))?;
            if target_id == id {
                stale_idem_keys.push(idem_key.to_string());
            }
        }
        for stale_key in stale_idem_keys {
            self.idempotency
                .delete(&mut wtxn, &stale_key)
                .map_err(|e| SovereignBundleError::Storage(e.to_string()))?;
        }

        let now = Self::now_secs();
        let event = Self::build_event(
            tenant_id,
            actor_id,
            id,
            "release.deleted",
            now,
            serde_json::json!({
                "release_id": existing.id,
                "release_name": existing.release_name,
                "version": existing.version,
                "table": TABLE_NAME,
            }),
        );
        let event_key = Self::tenant_key(tenant_id, &event.id);
        self.events
            .put(&mut wtxn, &event_key, &event)
            .map_err(|e| SovereignBundleError::Storage(e.to_string()))?;

        wtxn.commit().map_err(|e| SovereignBundleError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn reconcile_gitops(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        signing_secret: &[u8],
        input: ReconcileInput,
    ) -> Result<ReconcileResult, SovereignBundleError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("actor_id", actor_id)?;
        Self::validate_identifier("id", id)?;
        Self::validate_signing_secret(signing_secret)?;
        Self::validate_identifier("observed_gitops_sha", &input.observed_gitops_sha)?;
        for (idx, digest) in input.observed_digests.iter().enumerate() {
            Self::validate_digest(&format!("observed_digests[{idx}]"), digest)?;
        }

        let mut wtxn =
            self.env.write_txn().map_err(|e| SovereignBundleError::Storage(e.to_string()))?;
        let key = Self::tenant_key(tenant_id, id);
        let record = self
            .releases
            .get(&wtxn, &key)
            .map_err(|e| SovereignBundleError::Storage(e.to_string()))?
            .ok_or_else(|| SovereignBundleError::NotFound(id.to_string()))?;

        Self::verify_manifest_hmac(
            &record.manifest_sha256,
            &record.attestation_hmac,
            signing_secret,
        )?;

        let expected_set: BTreeSet<String> =
            record.image_pins.iter().map(|p| p.digest_sha256.to_ascii_lowercase()).collect();
        let observed_set: BTreeSet<String> =
            input.observed_digests.iter().map(|d| d.to_ascii_lowercase()).collect();

        let mut drifted_digests: Vec<String> =
            expected_set.symmetric_difference(&observed_set).cloned().collect();
        drifted_digests.sort();

        let sha_matches = record.gitops_commit_sha == input.observed_gitops_sha;
        let in_sync = sha_matches && drifted_digests.is_empty();
        let recommended_action = if in_sync {
            "none".to_string()
        } else if !sha_matches && !drifted_digests.is_empty() {
            "sync_gitops_and_reapply_pinned_images".to_string()
        } else if !sha_matches {
            "sync_gitops_commit".to_string()
        } else {
            "reapply_pinned_images".to_string()
        };

        let result = ReconcileResult {
            release_id: record.id.clone(),
            in_sync,
            drifted_digests: drifted_digests.clone(),
            recommended_action: recommended_action.clone(),
            attestation_hmac: record.attestation_hmac.clone(),
        };

        let now = Self::now_secs();
        let event = Self::build_event(
            tenant_id,
            actor_id,
            id,
            "release.reconciled",
            now,
            serde_json::json!({
                "release_id": record.id,
                "expected_gitops_sha": record.gitops_commit_sha,
                "observed_gitops_sha": input.observed_gitops_sha,
                "in_sync": in_sync,
                "drifted_digests": drifted_digests,
                "recommended_action": recommended_action,
                "table": TABLE_NAME,
            }),
        );
        let event_key = Self::tenant_key(tenant_id, &event.id);
        self.events
            .put(&mut wtxn, &event_key, &event)
            .map_err(|e| SovereignBundleError::Storage(e.to_string()))?;

        wtxn.commit().map_err(|e| SovereignBundleError::Storage(e.to_string()))?;
        Ok(result)
    }

    pub fn set_degraded_mode(
        &self,
        tenant_id: &str,
        actor_id: &str,
        enabled: bool,
    ) -> Result<bool, SovereignBundleError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("actor_id", actor_id)?;

        let mut wtxn =
            self.env.write_txn().map_err(|e| SovereignBundleError::Storage(e.to_string()))?;
        let key = Self::tenant_key(tenant_id, "mode");
        self.degraded
            .put(&mut wtxn, &key, &enabled)
            .map_err(|e| SovereignBundleError::Storage(e.to_string()))?;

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
            .map_err(|e| SovereignBundleError::Storage(e.to_string()))?;

        wtxn.commit().map_err(|e| SovereignBundleError::Storage(e.to_string()))?;
        Ok(enabled)
    }

    pub fn is_degraded(&self, tenant_id: &str) -> Result<bool, SovereignBundleError> {
        Self::validate_identifier("tenant_id", tenant_id)?;

        let rtxn = self.env.read_txn().map_err(|e| SovereignBundleError::Storage(e.to_string()))?;
        let key = Self::tenant_key(tenant_id, "mode");
        Ok(self
            .degraded
            .get(&rtxn, &key)
            .map_err(|e| SovereignBundleError::Storage(e.to_string()))?
            .unwrap_or(false))
    }

    pub fn list_events(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<CloudEventEnvelope>, SovereignBundleError> {
        Self::validate_identifier("tenant_id", tenant_id)?;

        let rtxn = self.env.read_txn().map_err(|e| SovereignBundleError::Storage(e.to_string()))?;
        let prefix = Self::tenant_prefix(tenant_id);
        let mut results = Vec::new();
        for item in self
            .events
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| SovereignBundleError::Storage(e.to_string()))?
        {
            let (_, event) = item.map_err(|e| SovereignBundleError::Storage(e.to_string()))?;
            results.push(event);
        }
        Ok(results)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    const SECRET: &[u8] = b"sovereign-signing-secret-f31";
    const DIGEST_A: &str =
        "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const DIGEST_B: &str =
        "sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
    const DIGEST_DRIFT: &str =
        "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn sample_input(cold_boot_seconds: u32) -> CreateReleaseInput {
        CreateReleaseInput {
            release_name: "granola-core".to_string(),
            chart_version: "1.58.0".to_string(),
            target_cluster: "eu-sovereign-01".to_string(),
            air_gapped: true,
            cold_boot_seconds,
            image_pins: vec![
                ImagePin {
                    image: "registry.internal/granola/api".to_string(),
                    digest_sha256: DIGEST_A.to_string(),
                },
                ImagePin {
                    image: "registry.internal/granola/worker".to_string(),
                    digest_sha256: DIGEST_B.to_string(),
                },
            ],
            gitops_commit_sha: "abc123def456".to_string(),
        }
    }

    #[test]
    fn crud_lifecycle_works() {
        let dir = tempdir().expect("tempdir");
        let store = SovereignBundleStore::open(dir.path()).expect("open");

        let (created, replayed) = store
            .create_release("tenant-a", "actor-1", None, SECRET, sample_input(65))
            .expect("create");
        assert!(!replayed);
        assert_eq!(created.version, 1);
        assert_eq!(created.status, "staged");
        assert!(created.sla_met);
        assert_eq!(created.manifest_sha256.len(), 64);
        assert_eq!(created.attestation_hmac.len(), 64);
        assert_eq!(created.created_by, "actor-1");

        let fetched = store.get_release("tenant-a", &created.id).expect("get");
        assert_eq!(fetched, created);

        let listed = store.list_releases("tenant-a").expect("list");
        assert_eq!(listed.len(), 1);

        let updated = store
            .update_release(
                "tenant-a",
                "actor-2",
                &created.id,
                SECRET,
                UpdateReleaseInput {
                    expected_version: 1,
                    status: Some("deployed".to_string()),
                    cold_boot_seconds: Some(95),
                    gitops_commit_sha: Some("deadbeef0001".to_string()),
                },
            )
            .expect("update");
        assert_eq!(updated.version, 2);
        assert_eq!(updated.status, "deployed");
        assert!(!updated.sla_met);
        assert_eq!(updated.updated_by, "actor-2");
        assert_ne!(updated.manifest_sha256, created.manifest_sha256);
        assert_ne!(updated.attestation_hmac, created.attestation_hmac);

        store.delete_release("tenant-a", "actor-2", &created.id).expect("delete");
        assert!(matches!(
            store.get_release("tenant-a", &created.id),
            Err(SovereignBundleError::NotFound(_))
        ));
    }

    #[test]
    fn image_pin_validation_rejects_malformed_digests() {
        let dir = tempdir().expect("tempdir");
        let store = SovereignBundleStore::open(dir.path()).expect("open");

        let mut no_prefix = sample_input(45);
        no_prefix.image_pins[0].digest_sha256 =
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string();
        assert!(matches!(
            store.create_release("t1", "a1", None, SECRET, no_prefix),
            Err(SovereignBundleError::Validation(_))
        ));

        let mut wrong_len = sample_input(45);
        wrong_len.image_pins[0].digest_sha256 = "sha256:abcd1234".to_string();
        assert!(matches!(
            store.create_release("t1", "a1", None, SECRET, wrong_len),
            Err(SovereignBundleError::Validation(_))
        ));

        let mut non_hex = sample_input(45);
        non_hex.image_pins[0].digest_sha256 = format!("sha256:{}", "z".repeat(64));
        assert!(matches!(
            store.create_release("t1", "a1", None, SECRET, non_hex),
            Err(SovereignBundleError::Validation(_))
        ));

        let mut empty_pins = sample_input(45);
        empty_pins.image_pins.clear();
        assert!(matches!(
            store.create_release("t1", "a1", None, SECRET, empty_pins),
            Err(SovereignBundleError::Validation(_))
        ));
    }

    #[test]
    fn empty_signing_secret_is_rejected() {
        let dir = tempdir().expect("tempdir");
        let store = SovereignBundleStore::open(dir.path()).expect("open");

        assert!(matches!(
            store.create_release("t1", "a1", None, b"", sample_input(45)),
            Err(SovereignBundleError::Validation(_))
        ));

        let (created, _) =
            store.create_release("t1", "a1", None, SECRET, sample_input(45)).expect("create");
        assert!(matches!(
            store.update_release(
                "t1",
                "a1",
                &created.id,
                b"",
                UpdateReleaseInput {
                    expected_version: 1,
                    status: Some("deployed".to_string()),
                    cold_boot_seconds: None,
                    gitops_commit_sha: None,
                },
            ),
            Err(SovereignBundleError::Validation(_))
        ));
        assert!(matches!(
            store.reconcile_gitops(
                "t1",
                "a1",
                &created.id,
                b"",
                ReconcileInput {
                    observed_gitops_sha: created.gitops_commit_sha,
                    observed_digests: vec![DIGEST_A.to_string(), DIGEST_B.to_string()],
                },
            ),
            Err(SovereignBundleError::Validation(_))
        ));
    }

    #[test]
    fn cold_boot_sla_threshold_enforced_at_90_seconds() {
        let dir = tempdir().expect("tempdir");
        let store = SovereignBundleStore::open(dir.path()).expect("open");

        let (under, _) =
            store.create_release("t1", "a1", None, SECRET, sample_input(89)).expect("under");
        assert!(under.sla_met);

        let (at_limit, _) =
            store.create_release("t1", "a1", None, SECRET, sample_input(90)).expect("at limit");
        assert!(!at_limit.sla_met);

        let (over, _) =
            store.create_release("t1", "a1", None, SECRET, sample_input(120)).expect("over");
        assert!(!over.sla_met);
    }

    #[test]
    fn idempotency_key_deduplicates_without_duplicate_events() {
        let dir = tempdir().expect("tempdir");
        let store = SovereignBundleStore::open(dir.path()).expect("open");

        let (first, replayed_first) = store
            .create_release("t1", "a1", Some("req-001"), SECRET, sample_input(50))
            .expect("first");
        let (second, replayed_second) = store
            .create_release("t1", "a1", Some("req-001"), SECRET, sample_input(70))
            .expect("second");

        assert!(!replayed_first);
        assert!(replayed_second);
        assert_eq!(first, second);
        assert_eq!(store.list_releases("t1").expect("list").len(), 1);
        assert_eq!(store.list_events("t1").expect("events").len(), 1);
    }

    #[test]
    fn optimistic_locking_returns_version_conflict() {
        let dir = tempdir().expect("tempdir");
        let store = SovereignBundleStore::open(dir.path()).expect("open");

        let (created, _) =
            store.create_release("t1", "a1", None, SECRET, sample_input(55)).expect("create");

        let err = store
            .update_release(
                "t1",
                "a1",
                &created.id,
                SECRET,
                UpdateReleaseInput {
                    expected_version: 99,
                    status: Some("deployed".to_string()),
                    cold_boot_seconds: None,
                    gitops_commit_sha: None,
                },
            )
            .expect_err("expected conflict");
        assert!(matches!(err, SovereignBundleError::VersionConflict { expected: 99, actual: 1 }));
    }

    #[test]
    fn reconcile_gitops_in_sync_verifies_hmac_attestation() {
        let dir = tempdir().expect("tempdir");
        let store = SovereignBundleStore::open(dir.path()).expect("open");

        let (created, _) =
            store.create_release("t1", "a1", None, SECRET, sample_input(42)).expect("create");

        let result = store
            .reconcile_gitops(
                "t1",
                "reconciler-1",
                &created.id,
                SECRET,
                ReconcileInput {
                    observed_gitops_sha: "abc123def456".to_string(),
                    observed_digests: vec![
                        DIGEST_B.to_string(),
                        format!(
                            "sha256:{}",
                            DIGEST_A.trim_start_matches("sha256:").to_ascii_uppercase()
                        ),
                    ],
                },
            )
            .expect("reconcile");
        assert!(result.in_sync);
        assert!(result.drifted_digests.is_empty());
        assert_eq!(result.recommended_action, "none");
        assert_eq!(result.attestation_hmac, created.attestation_hmac);

        let events = store.list_events("t1").expect("events");
        assert_eq!(events.len(), 2);
        assert!(events.iter().any(|e| e.action == "release.reconciled"));
    }

    #[test]
    fn reconcile_gitops_detects_sha_and_digest_drift() {
        let dir = tempdir().expect("tempdir");
        let store = SovereignBundleStore::open(dir.path()).expect("open");

        let (created, _) =
            store.create_release("t1", "a1", None, SECRET, sample_input(42)).expect("create");

        let digest_drift = store
            .reconcile_gitops(
                "t1",
                "reconciler-1",
                &created.id,
                SECRET,
                ReconcileInput {
                    observed_gitops_sha: "abc123def456".to_string(),
                    observed_digests: vec![DIGEST_A.to_string(), DIGEST_DRIFT.to_string()],
                },
            )
            .expect("digest drift");
        assert!(!digest_drift.in_sync);
        assert_eq!(
            digest_drift.drifted_digests,
            vec![DIGEST_DRIFT.to_string(), DIGEST_B.to_string()]
        );
        assert_eq!(digest_drift.recommended_action, "reapply_pinned_images");

        let both_drift = store
            .reconcile_gitops(
                "t1",
                "reconciler-1",
                &created.id,
                SECRET,
                ReconcileInput {
                    observed_gitops_sha: "other-sha".to_string(),
                    observed_digests: vec![DIGEST_DRIFT.to_string()],
                },
            )
            .expect("both drift");
        assert!(!both_drift.in_sync);
        assert_eq!(both_drift.recommended_action, "sync_gitops_and_reapply_pinned_images");
    }

    #[test]
    fn reconcile_gitops_rejects_wrong_signing_secret() {
        let dir = tempdir().expect("tempdir");
        let store = SovereignBundleStore::open(dir.path()).expect("open");

        let (created, _) =
            store.create_release("t1", "a1", None, SECRET, sample_input(42)).expect("create");

        let err = store
            .reconcile_gitops(
                "t1",
                "reconciler-1",
                &created.id,
                b"wrong-secret",
                ReconcileInput {
                    observed_gitops_sha: "abc123def456".to_string(),
                    observed_digests: vec![DIGEST_A.to_string(), DIGEST_B.to_string()],
                },
            )
            .expect_err("expected attestation failure");
        assert!(matches!(err, SovereignBundleError::AttestationFailed(_)));
    }

    #[test]
    fn cross_tenant_isolation_blocks_unauthorized_reads_and_mutations() {
        let dir = tempdir().expect("tempdir");
        let store = SovereignBundleStore::open(dir.path()).expect("open");

        let (created, _) = store
            .create_release("tenant-alpha", "a1", None, SECRET, sample_input(40))
            .expect("create");

        assert!(matches!(
            store.get_release("tenant-beta", &created.id),
            Err(SovereignBundleError::NotFound(_))
        ));
        assert!(store.list_releases("tenant-beta").expect("list beta").is_empty());
        assert!(matches!(
            store.update_release(
                "tenant-beta",
                "a2",
                &created.id,
                SECRET,
                UpdateReleaseInput {
                    expected_version: 1,
                    status: Some("compromised".to_string()),
                    cold_boot_seconds: None,
                    gitops_commit_sha: None,
                },
            ),
            Err(SovereignBundleError::NotFound(_))
        ));
        assert!(matches!(
            store.delete_release("tenant-beta", "a2", &created.id),
            Err(SovereignBundleError::NotFound(_))
        ));
        assert!(store.list_events("tenant-beta").expect("events beta").is_empty());
    }

    #[test]
    fn delete_cascades_idempotency_without_resurrection_and_preserves_events() {
        let dir = tempdir().expect("tempdir");
        let store = SovereignBundleStore::open(dir.path()).expect("open");

        let (created, replayed) = store
            .create_release("t1", "a1", Some("idem-del"), SECRET, sample_input(50))
            .expect("create");
        assert!(!replayed);

        store.delete_release("t1", "a1", &created.id).expect("delete");
        assert!(matches!(
            store.get_release("t1", &created.id),
            Err(SovereignBundleError::NotFound(_))
        ));

        let (recreated, replayed_after_delete) = store
            .create_release("t1", "a1", Some("idem-del"), SECRET, sample_input(50))
            .expect("recreate");
        assert!(!replayed_after_delete);
        assert_ne!(recreated.id, created.id);

        let events = store.list_events("t1").expect("events");
        assert_eq!(events.len(), 3);
        assert!(events.iter().any(|e| e.action == "release.deleted"));
        assert_eq!(events.iter().filter(|e| e.action == "release.created").count(), 2);
    }

    #[test]
    fn per_tenant_degraded_mode_persists_across_restart() {
        let dir = tempdir().expect("tempdir");
        {
            let store = SovereignBundleStore::open(dir.path()).expect("open 1");
            assert!(!store.is_degraded("tenant-a").expect("default a"));
            assert!(!store.is_degraded("tenant-b").expect("default b"));
            assert!(store.set_degraded_mode("tenant-a", "ops-1", true).expect("enable a"));
            assert!(store.is_degraded("tenant-a").expect("is degraded a"));
            assert!(!store.is_degraded("tenant-b").expect("still false b"));
        }

        let reopened = SovereignBundleStore::open(dir.path()).expect("open 2");
        assert!(reopened.is_degraded("tenant-a").expect("persisted a"));
        assert!(!reopened.is_degraded("tenant-b").expect("persisted b"));
        assert_eq!(reopened.list_events("tenant-a").expect("events a").len(), 1);
    }
}
