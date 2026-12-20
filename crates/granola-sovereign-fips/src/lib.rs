//! R24-F74: Sovereign Air-Gapped Appliance & FIPS 140-3 Build.
//!
//! ACID LMDB-backed store for tenant-scoped sovereign appliance profiles,
//! FIPS 140-3 cipher allowlist enforcement, SHA-256 SBOM/artifact verification,
//! HMAC-SHA256 offline readiness attestation, optimistic locking, idempotency,
//! per-tenant degraded-mode gating, and immutable CloudEvents 1.0 audit logs.

use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use heed::{types::Str, CommitOrAbort, Database, Env, EnvOpenOptions, WithoutTls};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub const FEATURE_ID: &str = "R24-F74";
pub const SCHEMA_VERSION: &str = "v1";
pub const EVENT_SOURCE: &str = "granola://sovereign-fips/r24-f74";

const DB_APPLIANCES: &str = "appliances";
const DB_IDEMPOTENCY: &str = "idempotency";
const DB_DEGRADED: &str = "degraded";
const DB_EVENTS: &str = "events";
const DB_META: &str = "meta";
const META_KEY_SCHEMA_VERSION: &str = "schema_version";

const APPROVED_FIPS_LEVELS: &[&str] = &["FIPS-140-3-L1", "FIPS-140-3-L2", "FIPS-140-3-L3"];

pub const APPROVED_CIPHERS: &[&str] = &[
    "AES-256-GCM",
    "AES-128-GCM",
    "SHA-256",
    "SHA-384",
    "SHA-512",
    "HMAC-SHA256",
    "HMAC-SHA384",
    "ECDSA-P256",
    "ECDSA-P384",
    "RSA-PSS-2048",
    "RSA-PSS-3072",
    "TLS_AES_256_GCM_SHA384",
    "TLS_AES_128_GCM_SHA256",
];

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Error)]
pub enum SovereignFipsError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("non-FIPS algorithm rejected: {0}")]
    NonFipsAlgorithm(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("version conflict: expected {expected}, actual {actual}")]
    VersionConflict { expected: u64, actual: u64 },
    #[error("degraded mode active for tenant: {0}")]
    DegradedMode(String),
    #[error("storage error: {0}")]
    Storage(String),
    #[error("serialization error: {0}")]
    Serialization(String),
}

impl From<heed::Error> for SovereignFipsError {
    fn from(err: heed::Error) -> Self {
        Self::Storage(err.to_string())
    }
}

impl From<serde_json::Error> for SovereignFipsError {
    fn from(err: serde_json::Error) -> Self {
        Self::Serialization(err.to_string())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundledModelArtifact {
    pub model_id: String,
    pub format: String,
    pub sha256_digest: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplianceProfile {
    pub id: String,
    pub tenant_id: String,
    pub name: String,
    pub fips_level: String,
    pub approved_ciphers: Vec<String>,
    pub air_gapped: bool,
    pub egress_blocked: bool,
    pub aes_ni_enabled: bool,
    pub bundled_models: Vec<BundledModelArtifact>,
    pub sbom_sha256: String,
    pub version: u64,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateApplianceRequest {
    pub name: String,
    pub fips_level: String,
    pub approved_ciphers: Vec<String>,
    pub air_gapped: bool,
    pub egress_blocked: bool,
    pub aes_ni_enabled: bool,
    pub bundled_models: Vec<BundledModelArtifact>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpdateApplianceRequest {
    pub expected_version: u64,
    pub name: Option<String>,
    pub fips_level: Option<String>,
    pub approved_ciphers: Option<Vec<String>>,
    pub air_gapped: Option<bool>,
    pub egress_blocked: Option<bool>,
    pub aes_ni_enabled: Option<bool>,
    pub bundled_models: Option<Vec<BundledModelArtifact>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfflineAuditResult {
    pub appliance_id: String,
    pub offline_ready: bool,
    pub fips_compliant: bool,
    pub egress_isolated: bool,
    pub sbom_sha256: String,
    pub hmac_attestation: String,
    pub findings: Vec<String>,
    pub score: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Serialize, Deserialize)]
struct IdempotencyRecord {
    appliance_id: String,
    request_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DegradedRecord {
    enabled: bool,
    actor: String,
    updated_at_ms: u64,
}

pub struct SovereignFipsStore {
    env: Env<WithoutTls>,
    appliances: Database<'static, Str, Str>,
    idempotency: Database<'static, Str, Str>,
    degraded: Database<'static, Str, Str>,
    events: Database<'static, Str, Str>,
    meta: Database<'static, Str, Str>,
}

impl SovereignFipsStore {
    pub fn open(path: &Path) -> Result<Self, SovereignFipsError> {
        fs::create_dir_all(path).map_err(|e| SovereignFipsError::Storage(e.to_string()))?;

        let env = unsafe {
            EnvOpenOptions::new()
                .read_txn_without_tls()
                .map_size(64 * 1024 * 1024)
                .max_dbs(8)
                .open(path)?
        };

        let wtxn = env.write_txn()?;
        let CommitOrAbort::Commit((appliances, idempotency, degraded, events, meta)) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, heed::Error> {
                let appliances = dbo.create_database::<Str, Str>(wtxn, Some(DB_APPLIANCES))?;
                let idempotency = dbo.create_database::<Str, Str>(wtxn, Some(DB_IDEMPOTENCY))?;
                let degraded = dbo.create_database::<Str, Str>(wtxn, Some(DB_DEGRADED))?;
                let events = dbo.create_database::<Str, Str>(wtxn, Some(DB_EVENTS))?;
                let meta = dbo.create_database::<Str, Str>(wtxn, Some(DB_META))?;
                Ok(CommitOrAbort::<_, ()>::Commit((
                    appliances,
                    idempotency,
                    degraded,
                    events,
                    meta,
                )))
            })
            .map_err(|e| SovereignFipsError::Storage(format!("lmdb init failed: {e:?}")))?
        else {
            return Err(SovereignFipsError::Storage("aborted db init".to_string()));
        };

        let mut wtxn = env.write_txn()?;
        match meta.get(&wtxn, META_KEY_SCHEMA_VERSION)? {
            Some(existing) if existing != SCHEMA_VERSION => {
                return Err(SovereignFipsError::Storage(format!(
                    "incompatible schema version: expected {SCHEMA_VERSION}, found {existing}"
                )));
            }
            Some(_) => {}
            None => {
                meta.put(&mut wtxn, META_KEY_SCHEMA_VERSION, SCHEMA_VERSION)?;
            }
        }
        wtxn.commit()?;

        Ok(Self { env, appliances, idempotency, degraded, events, meta })
    }

    pub fn schema_version(&self) -> Result<String, SovereignFipsError> {
        let rtxn = self.env.read_txn()?;
        let version = self
            .meta
            .get(&rtxn, META_KEY_SCHEMA_VERSION)?
            .ok_or_else(|| SovereignFipsError::Storage("missing schema version".to_string()))?;
        Ok(version.to_string())
    }

    pub fn create_appliance(
        &self,
        tenant_id: &str,
        actor: &str,
        idempotency_key: Option<&str>,
        req: CreateApplianceRequest,
    ) -> Result<(ApplianceProfile, bool), SovereignFipsError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(actor, "actor")?;

        let name = req.name.trim().to_string();
        validate_non_empty(&name, "name")?;

        let fips_level = validate_fips_level(&req.fips_level)?;
        let approved_ciphers = validate_ciphers(&req.approved_ciphers)?;
        let bundled_models = validate_bundled_models(&req.bundled_models)?;

        let clean_idemp = idempotency_key.map(str::trim).filter(|s| !s.is_empty());
        let request_hash = compute_sha256_hex(
            serde_json::json!({
                "name": name,
                "fips_level": fips_level,
                "approved_ciphers": approved_ciphers,
                "air_gapped": req.air_gapped,
                "egress_blocked": req.egress_blocked,
                "aes_ni_enabled": req.aes_ni_enabled,
                "bundled_models": bundled_models,
            })
            .to_string()
            .as_bytes(),
        );

        let mut wtxn = self.env.write_txn()?;
        self.ensure_not_degraded(&wtxn, tenant_id)?;

        if let Some(idemp_key) = clean_idemp {
            let scoped_idemp_key = tenant_key(tenant_id, idemp_key);
            if let Some(raw_rec) = self.idempotency.get(&wtxn, &scoped_idemp_key)? {
                let rec: IdempotencyRecord = serde_json::from_str(raw_rec)?;
                if rec.request_hash != request_hash {
                    return Err(SovereignFipsError::Validation(format!(
                        "idempotency key '{idemp_key}' reused with different payload"
                    )));
                }
                let app_key = tenant_key(tenant_id, &rec.appliance_id);
                if let Some(raw_profile) = self.appliances.get(&wtxn, &app_key)? {
                    let profile: ApplianceProfile = serde_json::from_str(raw_profile)?;
                    return Ok((profile, false));
                }
            }
        }

        let now = now_ms();
        let id = Uuid::new_v4().to_string();
        let sbom_sha256 = compute_sbom_sha256(
            &name,
            &fips_level,
            &approved_ciphers,
            req.air_gapped,
            req.egress_blocked,
            req.aes_ni_enabled,
            &bundled_models,
        );

        let profile = ApplianceProfile {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            name,
            fips_level,
            approved_ciphers,
            air_gapped: req.air_gapped,
            egress_blocked: req.egress_blocked,
            aes_ni_enabled: req.aes_ni_enabled,
            bundled_models,
            sbom_sha256,
            version: 1,
            created_at_ms: now,
            updated_at_ms: now,
        };

        let app_key = tenant_key(tenant_id, &id);
        let serialized_profile = serde_json::to_string(&profile)?;
        self.appliances.put(&mut wtxn, &app_key, &serialized_profile)?;

        if let Some(idemp_key) = clean_idemp {
            let scoped_idemp_key = tenant_key(tenant_id, idemp_key);
            let rec = IdempotencyRecord { appliance_id: id.clone(), request_hash };
            self.idempotency.put(&mut wtxn, &scoped_idemp_key, &serde_json::to_string(&rec)?)?;
        }

        self.append_event(
            &mut wtxn,
            tenant_id,
            "granola.sovereign_fips.appliance.created.v1",
            &id,
            now,
            serde_json::json!({
                "actor": actor,
                "appliance_id": id,
                "fips_level": profile.fips_level,
                "sbom_sha256": profile.sbom_sha256,
                "version": profile.version,
            }),
        )?;

        wtxn.commit()?;
        Ok((profile, true))
    }

    pub fn list_appliances(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<ApplianceProfile>, SovereignFipsError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        let rtxn = self.env.read_txn()?;
        let prefix = tenant_prefix(tenant_id);
        let mut out = Vec::new();
        for item in self.appliances.prefix_iter(&rtxn, &prefix)? {
            let (_key, val) = item?;
            let profile: ApplianceProfile = serde_json::from_str(val)?;
            out.push(profile);
        }
        out.sort_by(|a, b| a.created_at_ms.cmp(&b.created_at_ms).then_with(|| a.id.cmp(&b.id)));
        Ok(out)
    }

    pub fn get_appliance(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<ApplianceProfile, SovereignFipsError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(id, "id")?;
        let rtxn = self.env.read_txn()?;
        let key = tenant_key(tenant_id, id);
        let raw = self
            .appliances
            .get(&rtxn, &key)?
            .ok_or_else(|| SovereignFipsError::NotFound(format!("appliance {id}")))?;
        Ok(serde_json::from_str(raw)?)
    }

    pub fn update_appliance(
        &self,
        tenant_id: &str,
        actor: &str,
        id: &str,
        req: UpdateApplianceRequest,
    ) -> Result<ApplianceProfile, SovereignFipsError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(actor, "actor")?;
        validate_non_empty(id, "id")?;

        let mut wtxn = self.env.write_txn()?;
        self.ensure_not_degraded(&wtxn, tenant_id)?;

        let key = tenant_key(tenant_id, id);
        let raw = self
            .appliances
            .get(&wtxn, &key)?
            .ok_or_else(|| SovereignFipsError::NotFound(format!("appliance {id}")))?;
        let mut profile: ApplianceProfile = serde_json::from_str(raw)?;

        if profile.version != req.expected_version {
            return Err(SovereignFipsError::VersionConflict {
                expected: req.expected_version,
                actual: profile.version,
            });
        }

        if let Some(name) = req.name {
            let trimmed = name.trim().to_string();
            validate_non_empty(&trimmed, "name")?;
            profile.name = trimmed;
        }
        if let Some(fips_level) = req.fips_level {
            profile.fips_level = validate_fips_level(&fips_level)?;
        }
        if let Some(ciphers) = req.approved_ciphers {
            profile.approved_ciphers = validate_ciphers(&ciphers)?;
        }
        if let Some(air_gapped) = req.air_gapped {
            profile.air_gapped = air_gapped;
        }
        if let Some(egress_blocked) = req.egress_blocked {
            profile.egress_blocked = egress_blocked;
        }
        if let Some(aes_ni_enabled) = req.aes_ni_enabled {
            profile.aes_ni_enabled = aes_ni_enabled;
        }
        if let Some(models) = req.bundled_models {
            profile.bundled_models = validate_bundled_models(&models)?;
        }

        let now = now_ms();
        profile.sbom_sha256 = compute_sbom_sha256(
            &profile.name,
            &profile.fips_level,
            &profile.approved_ciphers,
            profile.air_gapped,
            profile.egress_blocked,
            profile.aes_ni_enabled,
            &profile.bundled_models,
        );
        profile.version = profile.version.saturating_add(1);
        profile.updated_at_ms = now;

        self.appliances.put(&mut wtxn, &key, &serde_json::to_string(&profile)?)?;

        self.append_event(
            &mut wtxn,
            tenant_id,
            "granola.sovereign_fips.appliance.updated.v1",
            id,
            now,
            serde_json::json!({
                "actor": actor,
                "appliance_id": id,
                "fips_level": profile.fips_level,
                "sbom_sha256": profile.sbom_sha256,
                "version": profile.version,
            }),
        )?;

        wtxn.commit()?;
        Ok(profile)
    }

    pub fn delete_appliance(
        &self,
        tenant_id: &str,
        actor: &str,
        id: &str,
    ) -> Result<bool, SovereignFipsError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(actor, "actor")?;
        validate_non_empty(id, "id")?;

        let mut wtxn = self.env.write_txn()?;
        self.ensure_not_degraded(&wtxn, tenant_id)?;

        let key = tenant_key(tenant_id, id);
        let existed = self.appliances.delete(&mut wtxn, &key)?;
        if !existed {
            return Ok(false);
        }

        // Cascade delete idempotency entries referencing this appliance for this tenant.
        let idemp_prefix = tenant_prefix(tenant_id);
        let mut keys_to_remove = Vec::new();
        for item in self.idempotency.prefix_iter(&wtxn, &idemp_prefix)? {
            let (k, v) = item?;
            let rec: IdempotencyRecord = serde_json::from_str(v)?;
            if rec.appliance_id == id {
                keys_to_remove.push(k.to_string());
            }
        }
        for k in keys_to_remove {
            self.idempotency.delete(&mut wtxn, &k)?;
        }

        let now = now_ms();
        self.append_event(
            &mut wtxn,
            tenant_id,
            "granola.sovereign_fips.appliance.deleted.v1",
            id,
            now,
            serde_json::json!({
                "actor": actor,
                "appliance_id": id,
            }),
        )?;

        wtxn.commit()?;
        Ok(true)
    }

    pub fn audit_appliance(
        &self,
        tenant_id: &str,
        actor: &str,
        id: &str,
        signing_key: &[u8],
    ) -> Result<OfflineAuditResult, SovereignFipsError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(actor, "actor")?;
        validate_non_empty(id, "id")?;

        if signing_key.is_empty() {
            return Err(SovereignFipsError::Validation(
                "signing_key must not be empty".to_string(),
            ));
        }

        let mut wtxn = self.env.write_txn()?;
        self.ensure_not_degraded(&wtxn, tenant_id)?;

        let key = tenant_key(tenant_id, id);
        let raw = self
            .appliances
            .get(&wtxn, &key)?
            .ok_or_else(|| SovereignFipsError::NotFound(format!("appliance {id}")))?;
        let profile: ApplianceProfile = serde_json::from_str(raw)?;

        let mut findings = Vec::new();
        let mut score: u32 = 0;

        let fips_compliant = validate_fips_level(&profile.fips_level).is_ok()
            && validate_ciphers(&profile.approved_ciphers).is_ok();
        if fips_compliant {
            score += 35;
        } else {
            findings.push("FIPS 140-3 level or cipher suite check failed".to_string());
        }

        if profile.air_gapped {
            score += 25;
        } else {
            findings.push("Appliance is not configured as air-gapped".to_string());
        }

        let egress_isolated = profile.egress_blocked;
        if egress_isolated {
            score += 20;
        } else {
            findings.push("Network egress is not blocked".to_string());
        }

        if profile.aes_ni_enabled {
            score += 10;
        } else {
            findings.push("AES-NI hardware acceleration is disabled".to_string());
        }

        if !profile.bundled_models.is_empty()
            && validate_bundled_models(&profile.bundled_models).is_ok()
        {
            score += 10;
        } else if profile.bundled_models.is_empty() {
            findings.push("No bundled offline model artifacts declared".to_string());
        } else {
            findings.push("One or more bundled model digests are invalid".to_string());
        }

        let offline_ready = fips_compliant && profile.air_gapped && egress_isolated;

        let payload = format!(
            "{}{}{}{}{}",
            profile.id,
            profile.sbom_sha256,
            profile.fips_level,
            profile.air_gapped,
            profile.egress_blocked
        );
        let hmac_attestation = compute_hmac_sha256_hex(signing_key, payload.as_bytes())?;

        let result = OfflineAuditResult {
            appliance_id: profile.id.clone(),
            offline_ready,
            fips_compliant,
            egress_isolated,
            sbom_sha256: profile.sbom_sha256.clone(),
            hmac_attestation,
            findings,
            score: score.min(100),
        };

        let now = now_ms();
        self.append_event(
            &mut wtxn,
            tenant_id,
            "granola.sovereign_fips.appliance.audited.v1",
            id,
            now,
            serde_json::json!({
                "actor": actor,
                "appliance_id": id,
                "offline_ready": result.offline_ready,
                "fips_compliant": result.fips_compliant,
                "egress_isolated": result.egress_isolated,
                "score": result.score,
                "hmac_attestation": result.hmac_attestation,
            }),
        )?;

        wtxn.commit()?;
        Ok(result)
    }

    pub fn set_degraded_mode(
        &self,
        tenant_id: &str,
        actor: &str,
        enabled: bool,
    ) -> Result<bool, SovereignFipsError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(actor, "actor")?;

        let mut wtxn = self.env.write_txn()?;
        let now = now_ms();
        let rec = DegradedRecord { enabled, actor: actor.to_string(), updated_at_ms: now };
        let key = tenant_key(tenant_id, "state");
        self.degraded.put(&mut wtxn, &key, &serde_json::to_string(&rec)?)?;

        self.append_event(
            &mut wtxn,
            tenant_id,
            "granola.sovereign_fips.degraded_mode.changed.v1",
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

    pub fn is_degraded(&self, tenant_id: &str) -> Result<bool, SovereignFipsError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        let rtxn = self.env.read_txn()?;
        self.check_degraded_in_txn(&rtxn, tenant_id)
    }

    pub fn list_events(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<CloudEventRecord>, SovereignFipsError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        let rtxn = self.env.read_txn()?;
        let prefix = tenant_prefix(tenant_id);
        let mut out = Vec::new();
        for item in self.events.prefix_iter(&rtxn, &prefix)? {
            let (_key, val) = item?;
            let event: CloudEventRecord = serde_json::from_str(val)?;
            out.push(event);
        }
        out.sort_by(|a, b| a.time_ms.cmp(&b.time_ms).then_with(|| a.id.cmp(&b.id)));
        Ok(out)
    }

    fn check_degraded_in_txn(
        &self,
        txn: &heed::RoTxn<'_>,
        tenant_id: &str,
    ) -> Result<bool, SovereignFipsError> {
        let key = tenant_key(tenant_id, "state");
        match self.degraded.get(txn, &key)? {
            Some(raw) => {
                let rec: DegradedRecord = serde_json::from_str(raw)?;
                Ok(rec.enabled)
            }
            None => Ok(false),
        }
    }

    fn ensure_not_degraded(
        &self,
        wtxn: &heed::RwTxn<'_>,
        tenant_id: &str,
    ) -> Result<(), SovereignFipsError> {
        if self.check_degraded_in_txn(wtxn, tenant_id)? {
            return Err(SovereignFipsError::DegradedMode(tenant_id.to_string()));
        }
        Ok(())
    }

    fn append_event(
        &self,
        wtxn: &mut heed::RwTxn<'_>,
        tenant_id: &str,
        event_type: &str,
        subject: &str,
        time_ms: u64,
        data: serde_json::Value,
    ) -> Result<(), SovereignFipsError> {
        let event_id = Uuid::new_v4().to_string();
        let event = CloudEventRecord {
            specversion: "1.0".to_string(),
            id: event_id.clone(),
            source: EVENT_SOURCE.to_string(),
            event_type: event_type.to_string(),
            tenant_id: tenant_id.to_string(),
            subject: subject.to_string(),
            time_ms,
            data,
        };
        let key = tenant_key(tenant_id, &format!("{time_ms:020}-{event_id}"));
        self.events.put(wtxn, &key, &serde_json::to_string(&event)?)?;
        Ok(())
    }
}

fn tenant_prefix(tenant_id: &str) -> String {
    format!("{tenant_id}::")
}

fn tenant_key(tenant_id: &str, id: &str) -> String {
    format!("{tenant_id}::{id}")
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

fn validate_non_empty(value: &str, field: &str) -> Result<(), SovereignFipsError> {
    if value.trim().is_empty() {
        return Err(SovereignFipsError::Validation(format!("{field} must not be empty")));
    }
    Ok(())
}

fn validate_fips_level(level: &str) -> Result<String, SovereignFipsError> {
    let trimmed = level.trim();
    if APPROVED_FIPS_LEVELS.contains(&trimmed) {
        Ok(trimmed.to_string())
    } else {
        Err(SovereignFipsError::Validation(format!("unsupported fips_level '{trimmed}'")))
    }
}

fn validate_ciphers(ciphers: &[String]) -> Result<Vec<String>, SovereignFipsError> {
    if ciphers.is_empty() {
        return Err(SovereignFipsError::Validation(
            "approved_ciphers must not be empty".to_string(),
        ));
    }

    let allowlist: HashSet<&str> = APPROVED_CIPHERS.iter().copied().collect();
    let mut seen = HashSet::new();
    let mut normalized = Vec::with_capacity(ciphers.len());

    for raw in ciphers {
        let cipher = raw.trim();
        if cipher.is_empty() {
            return Err(SovereignFipsError::Validation(
                "cipher name must not be empty".to_string(),
            ));
        }
        if !allowlist.contains(cipher) {
            return Err(SovereignFipsError::NonFipsAlgorithm(cipher.to_string()));
        }
        if seen.insert(cipher.to_string()) {
            normalized.push(cipher.to_string());
        }
    }

    Ok(normalized)
}

fn validate_bundled_models(
    models: &[BundledModelArtifact],
) -> Result<Vec<BundledModelArtifact>, SovereignFipsError> {
    let mut out = Vec::with_capacity(models.len());
    for m in models {
        let model_id = m.model_id.trim();
        validate_non_empty(model_id, "bundled_models.model_id")?;
        let format = m.format.trim();
        validate_non_empty(format, "bundled_models.format")?;
        let digest = m.sha256_digest.trim().to_ascii_lowercase();
        if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(SovereignFipsError::Validation(format!(
                "invalid sha256_digest for model '{model_id}': must be 64 hex characters"
            )));
        }
        out.push(BundledModelArtifact {
            model_id: model_id.to_string(),
            format: format.to_string(),
            sha256_digest: digest,
            size_bytes: m.size_bytes,
        });
    }
    Ok(out)
}

fn compute_sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn compute_hmac_sha256_hex(key: &[u8], payload: &[u8]) -> Result<String, SovereignFipsError> {
    let mut mac = HmacSha256::new_from_slice(key)
        .map_err(|e| SovereignFipsError::Validation(format!("invalid signing key: {e}")))?;
    mac.update(payload);
    Ok(hex::encode(mac.finalize().into_bytes()))
}

fn compute_sbom_sha256(
    name: &str,
    fips_level: &str,
    approved_ciphers: &[String],
    air_gapped: bool,
    egress_blocked: bool,
    aes_ni_enabled: bool,
    bundled_models: &[BundledModelArtifact],
) -> String {
    let canonical = serde_json::json!({
        "name": name,
        "fips_level": fips_level,
        "approved_ciphers": approved_ciphers,
        "air_gapped": air_gapped,
        "egress_blocked": egress_blocked,
        "aes_ni_enabled": aes_ni_enabled,
        "bundled_models": bundled_models,
    });
    compute_sha256_hex(canonical.to_string().as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn sample_model() -> BundledModelArtifact {
        BundledModelArtifact {
            model_id: "whisper-large-v3".to_string(),
            format: "onnx".to_string(),
            sha256_digest: "a".repeat(64),
            size_bytes: 1_500_000_000,
        }
    }

    fn sample_request() -> CreateApplianceRequest {
        CreateApplianceRequest {
            name: "sovereign-node-01".to_string(),
            fips_level: "FIPS-140-3-L2".to_string(),
            approved_ciphers: vec![
                "AES-256-GCM".to_string(),
                "SHA-256".to_string(),
                "HMAC-SHA256".to_string(),
                "TLS_AES_256_GCM_SHA384".to_string(),
            ],
            air_gapped: true,
            egress_blocked: true,
            aes_ni_enabled: true,
            bundled_models: vec![sample_model()],
        }
    }

    #[test]
    fn test_crud_lifecycle_and_schema_version() {
        let dir = tempdir().unwrap();
        let store = SovereignFipsStore::open(dir.path()).unwrap();
        assert_eq!(store.schema_version().unwrap(), "v1");

        let (created, was_new) =
            store.create_appliance("tenant-a", "admin", None, sample_request()).unwrap();
        assert!(was_new);
        assert_eq!(created.version, 1);
        assert_eq!(created.sbom_sha256.len(), 64);

        let fetched = store.get_appliance("tenant-a", &created.id).unwrap();
        assert_eq!(fetched, created);

        let listed = store.list_appliances("tenant-a").unwrap();
        assert_eq!(listed.len(), 1);

        let updated = store
            .update_appliance(
                "tenant-a",
                "admin",
                &created.id,
                UpdateApplianceRequest {
                    expected_version: 1,
                    name: Some("sovereign-node-01-prod".to_string()),
                    fips_level: Some("FIPS-140-3-L3".to_string()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(updated.version, 2);
        assert_eq!(updated.name, "sovereign-node-01-prod");
        assert_eq!(updated.fips_level, "FIPS-140-3-L3");
        assert_ne!(updated.sbom_sha256, created.sbom_sha256);

        let deleted = store.delete_appliance("tenant-a", "admin", &created.id).unwrap();
        assert!(deleted);
        assert!(matches!(
            store.get_appliance("tenant-a", &created.id),
            Err(SovereignFipsError::NotFound(_))
        ));

        let events = store.list_events("tenant-a").unwrap();
        assert_eq!(events.len(), 3);
    }

    #[test]
    fn test_idempotency_replay_and_payload_mismatch() {
        let dir = tempdir().unwrap();
        let store = SovereignFipsStore::open(dir.path()).unwrap();

        let (first, created_first) =
            store.create_appliance("tenant-a", "admin", Some("idem-1"), sample_request()).unwrap();
        assert!(created_first);

        let (second, created_second) =
            store.create_appliance("tenant-a", "admin", Some("idem-1"), sample_request()).unwrap();
        assert!(!created_second);
        assert_eq!(first.id, second.id);

        let mut changed = sample_request();
        changed.name = "different-name".to_string();
        let err = store.create_appliance("tenant-a", "admin", Some("idem-1"), changed).unwrap_err();
        assert!(matches!(err, SovereignFipsError::Validation(_)));
    }

    #[test]
    fn test_version_conflict() {
        let dir = tempdir().unwrap();
        let store = SovereignFipsStore::open(dir.path()).unwrap();

        let (created, _) =
            store.create_appliance("tenant-a", "admin", None, sample_request()).unwrap();

        let err = store
            .update_appliance(
                "tenant-a",
                "admin",
                &created.id,
                UpdateApplianceRequest {
                    expected_version: 99,
                    name: Some("stale-update".to_string()),
                    ..Default::default()
                },
            )
            .unwrap_err();

        assert!(matches!(err, SovereignFipsError::VersionConflict { expected: 99, actual: 1 }));
    }

    #[test]
    fn test_tenant_isolation() {
        let dir = tempdir().unwrap();
        let store = SovereignFipsStore::open(dir.path()).unwrap();

        let (created, _) =
            store.create_appliance("tenant-a", "admin", None, sample_request()).unwrap();

        assert!(store.list_appliances("tenant-b").unwrap().is_empty());
        assert!(matches!(
            store.get_appliance("tenant-b", &created.id),
            Err(SovereignFipsError::NotFound(_))
        ));
        assert!(matches!(
            store.audit_appliance("tenant-b", "admin", &created.id, b"test-key"),
            Err(SovereignFipsError::NotFound(_))
        ));
        assert!(store.list_events("tenant-b").unwrap().is_empty());
        assert!(!store.delete_appliance("tenant-b", "admin", &created.id).unwrap());
    }

    #[test]
    fn test_degraded_mode_gates_mutations_and_audit() {
        let dir = tempdir().unwrap();
        let store = SovereignFipsStore::open(dir.path()).unwrap();

        let (created, _) =
            store.create_appliance("tenant-a", "admin", None, sample_request()).unwrap();
        assert!(!store.is_degraded("tenant-a").unwrap());

        store.set_degraded_mode("tenant-a", "sre", true).unwrap();
        assert!(store.is_degraded("tenant-a").unwrap());

        assert!(matches!(
            store.create_appliance("tenant-a", "admin", None, sample_request()),
            Err(SovereignFipsError::DegradedMode(_))
        ));
        assert!(matches!(
            store.update_appliance(
                "tenant-a",
                "admin",
                &created.id,
                UpdateApplianceRequest {
                    expected_version: 1,
                    name: Some("blocked".to_string()),
                    ..Default::default()
                },
            ),
            Err(SovereignFipsError::DegradedMode(_))
        ));
        assert!(matches!(
            store.delete_appliance("tenant-a", "admin", &created.id),
            Err(SovereignFipsError::DegradedMode(_))
        ));
        assert!(matches!(
            store.audit_appliance("tenant-a", "admin", &created.id, b"secret-key"),
            Err(SovereignFipsError::DegradedMode(_))
        ));

        // Reads still work in degraded mode.
        assert_eq!(store.get_appliance("tenant-a", &created.id).unwrap().id, created.id);

        store.set_degraded_mode("tenant-a", "sre", false).unwrap();
        assert!(!store.is_degraded("tenant-a").unwrap());
        assert!(store.audit_appliance("tenant-a", "admin", &created.id, b"secret-key").is_ok());
    }

    #[test]
    fn test_cascading_delete_clears_idempotency_record() {
        let dir = tempdir().unwrap();
        let store = SovereignFipsStore::open(dir.path()).unwrap();

        let (first, was_new_first) = store
            .create_appliance("tenant-a", "admin", Some("idem-cascade"), sample_request())
            .unwrap();
        assert!(was_new_first);

        let deleted = store.delete_appliance("tenant-a", "admin", &first.id).unwrap();
        assert!(deleted);

        // Deleting again returns false.
        let deleted_again = store.delete_appliance("tenant-a", "admin", &first.id).unwrap();
        assert!(!deleted_again);

        // Reusing the same idempotency key after cascading delete creates a brand new record.
        let (recreated, was_new_second) = store
            .create_appliance("tenant-a", "admin", Some("idem-cascade"), sample_request())
            .unwrap();
        assert!(was_new_second);
        assert_ne!(recreated.id, first.id);
    }

    #[test]
    fn test_non_fips_cipher_and_invalid_model_digest_rejected() {
        let dir = tempdir().unwrap();
        let store = SovereignFipsStore::open(dir.path()).unwrap();

        for banned in ["MD5", "SHA1", "RC4", "DES", "3DES", "CHACHA20"] {
            let mut req = sample_request();
            req.approved_ciphers.push(banned.to_string());
            let err = store.create_appliance("tenant-a", "admin", None, req).unwrap_err();
            assert!(
                matches!(err, SovereignFipsError::NonFipsAlgorithm(ref alg) if alg == banned),
                "expected NonFipsAlgorithm for {banned}, got {err:?}"
            );
        }

        let mut bad_digest = sample_request();
        bad_digest.bundled_models[0].sha256_digest = "not-a-valid-sha256".to_string();
        assert!(matches!(
            store.create_appliance("tenant-a", "admin", None, bad_digest),
            Err(SovereignFipsError::Validation(_))
        ));
    }

    #[test]
    fn test_hmac_sha256_offline_readiness_attestation() {
        let dir = tempdir().unwrap();
        let store = SovereignFipsStore::open(dir.path()).unwrap();

        let (full, _) =
            store.create_appliance("tenant-a", "admin", None, sample_request()).unwrap();

        let signing_key = b"unit-test-ephemeral-signing-key-32b";
        let audit = store.audit_appliance("tenant-a", "auditor", &full.id, signing_key).unwrap();
        assert!(audit.offline_ready);
        assert!(audit.fips_compliant);
        assert!(audit.egress_isolated);
        assert_eq!(audit.score, 100);
        assert!(audit.findings.is_empty());

        let expected_payload = format!(
            "{}{}{}{}{}",
            full.id, full.sbom_sha256, full.fips_level, full.air_gapped, full.egress_blocked
        );
        let mut mac = HmacSha256::new_from_slice(signing_key).unwrap();
        mac.update(expected_payload.as_bytes());
        let expected_hex = hex::encode(mac.finalize().into_bytes());
        assert_eq!(audit.hmac_attestation, expected_hex);

        // Empty signing key is rejected.
        assert!(matches!(
            store.audit_appliance("tenant-a", "auditor", &full.id, &[]),
            Err(SovereignFipsError::Validation(_))
        ));

        // Partial posture deducts score and reports findings.
        let mut partial_req = sample_request();
        partial_req.air_gapped = false;
        partial_req.egress_blocked = false;
        partial_req.aes_ni_enabled = false;
        partial_req.bundled_models = Vec::new();
        let (partial, _) = store.create_appliance("tenant-a", "admin", None, partial_req).unwrap();
        let partial_audit =
            store.audit_appliance("tenant-a", "auditor", &partial.id, signing_key).unwrap();
        assert!(!partial_audit.offline_ready);
        assert!(partial_audit.fips_compliant);
        assert!(!partial_audit.egress_isolated);
        assert_eq!(partial_audit.score, 35);
        assert_eq!(partial_audit.findings.len(), 4);
    }
}
