//! Granola `R24-F25` — R16 Feature Flags & Controlled Rollout SDK (`contracts.telemetry.otel.v1`).
//!
//! Provides ACID LMDB (`heed`) persistence for tenant-scoped feature flags with deterministic
//! SHA-256 sticky bucketing, kill-switch overrides, per-tenant `[SES-2]` degraded-mode fallback,
//! `Idempotency-Key` deduplication, optimistic locking, cascading deletes without resurrection,
//! an immutable exposure assignment ledger (`granola_experiment_assignments_f25`), and an
//! immutable CloudEvents 1.0 audit ledger.

use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use heed::types::{SerdeJson, Str};
use heed::{Database, Env, EnvOpenOptions, WithoutTls};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub const FEATURE_ID: &str = "R24-F25";
pub const CONTRACT_ID: &str = "contracts.telemetry.otel.v1";
pub const CLOUDEVENT_TYPE: &str = "com.strataiq.r24.r16_feature_flags_controlled_rollout_sdk.v1";
pub const TABLE_NAME: &str = "granola_experiment_assignments_f25";

const MAX_LMDB_DBS: u32 = 8;
const LMDB_MAP_SIZE: usize = 64 * 1024 * 1024;
const MAX_BPS: u32 = 10_000;
const CONTROL_VARIANT: &str = "control";
const DEFAULT_TREATMENT_VARIANT: &str = "treatment";

#[derive(Debug, Error)]
pub enum FeatureFlagError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("feature flag not found: {0}")]
    NotFound(String),
    #[error("version conflict: expected {expected}, actual {actual}")]
    VersionConflict { expected: u64, actual: u64 },
    #[error("storage error: {0}")]
    Storage(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FlagVariant {
    pub name: String,
    pub weight_bps: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CreateFlagInput {
    pub flag_key: String,
    pub salt: String,
    pub enabled: bool,
    pub kill_switch: bool,
    pub rollout_bps: u32,
    pub variants: Vec<FlagVariant>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateFlagInput {
    pub expected_version: u64,
    pub enabled: Option<bool>,
    pub kill_switch: Option<bool>,
    pub rollout_bps: Option<u32>,
    pub variants: Option<Vec<FlagVariant>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EvaluateFlagInput {
    pub subject_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FeatureFlagRecord {
    pub id: String,
    pub tenant_id: String,
    pub flag_key: String,
    pub salt: String,
    pub enabled: bool,
    pub kill_switch: bool,
    pub rollout_bps: u32,
    pub variants: Vec<FlagVariant>,
    pub version: u64,
    pub created_at: u64,
    pub updated_at: u64,
    pub created_by: String,
    pub updated_by: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FlagEvaluationResult {
    pub flag_id: String,
    pub flag_key: String,
    pub tenant_id: String,
    pub subject_id: String,
    pub served: bool,
    pub variant: String,
    pub bucket_bps: u32,
    pub reason: String,
    pub degraded: bool,
    pub flag_version: u64,
    pub assignment_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AssignmentLedgerEntry {
    pub assignment_id: String,
    pub tenant_id: String,
    pub flag_id: String,
    pub flag_key: String,
    pub subject_id: String,
    pub actor_id: String,
    pub served: bool,
    pub variant: String,
    pub bucket_bps: u32,
    pub reason: String,
    pub degraded: bool,
    pub flag_version: u64,
    pub recorded_at: u64,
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

pub struct FeatureFlagStore {
    env: Env<WithoutTls>,
    flags: Database<'static, Str, SerdeJson<FeatureFlagRecord>>,
    assignments: Database<'static, Str, SerdeJson<AssignmentLedgerEntry>>,
    idempotency: Database<'static, Str, SerdeJson<String>>,
    events: Database<'static, Str, SerdeJson<CloudEventEnvelope>>,
    degraded: Database<'static, Str, SerdeJson<bool>>,
}

impl FeatureFlagStore {
    pub fn open(path: &Path) -> Result<Self, FeatureFlagError> {
        fs::create_dir_all(path).map_err(|e| FeatureFlagError::Storage(e.to_string()))?;
        let mut options = EnvOpenOptions::new().read_txn_without_tls();
        options.map_size(LMDB_MAP_SIZE).max_dbs(MAX_LMDB_DBS);
        // SAFETY: Environment is owned exclusively by this store instance with WithoutTls enabled.
        let env =
            unsafe { options.open(path) }.map_err(|e| FeatureFlagError::Storage(e.to_string()))?;
        let wtxn = env.write_txn().map_err(|e| FeatureFlagError::Storage(e.to_string()))?;
        let heed::CommitOrAbort::Commit((flags, assignments, idempotency, events, degraded)) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, heed::Error> {
                let flags = dbo.create_database(wtxn, Some("granola_f25_flags"))?;
                let assignments = dbo.create_database(wtxn, Some("granola_f25_assignments"))?;
                let idempotency = dbo.create_database(wtxn, Some("granola_f25_idempotency"))?;
                let events = dbo.create_database(wtxn, Some("granola_f25_events"))?;
                let degraded = dbo.create_database(wtxn, Some("granola_f25_degraded"))?;
                Ok(heed::CommitOrAbort::<_, ()>::Commit((
                    flags,
                    assignments,
                    idempotency,
                    events,
                    degraded,
                )))
            })
            .map_err(|e| FeatureFlagError::Storage(format!("lmdb init failed: {e:?}")))?
        else {
            return Err(FeatureFlagError::Storage("lmdb init aborted".to_string()));
        };
        Ok(Self { env, flags, assignments, idempotency, events, degraded })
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

    fn validate_identifier(field: &str, value: &str) -> Result<(), FeatureFlagError> {
        let trimmed = value.trim();
        if trimmed.is_empty() {
            return Err(FeatureFlagError::Validation(format!("{field} must not be empty")));
        }
        if value.contains('\0') {
            return Err(FeatureFlagError::Validation(format!(
                "{field} must not contain null bytes"
            )));
        }
        Ok(())
    }

    fn validate_rollout_bps(rollout_bps: u32) -> Result<(), FeatureFlagError> {
        if rollout_bps > MAX_BPS {
            return Err(FeatureFlagError::Validation(format!(
                "rollout_bps must be <= {MAX_BPS}, got {rollout_bps}"
            )));
        }
        Ok(())
    }

    fn validate_variants(variants: &[FlagVariant]) -> Result<(), FeatureFlagError> {
        if variants.is_empty() {
            return Ok(());
        }
        let mut seen = HashSet::with_capacity(variants.len());
        let mut total_bps: u64 = 0;
        for variant in variants {
            Self::validate_identifier("variant.name", &variant.name)?;
            if !seen.insert(variant.name.clone()) {
                return Err(FeatureFlagError::Validation(format!(
                    "duplicate variant name: {}",
                    variant.name
                )));
            }
            total_bps += u64::from(variant.weight_bps);
        }
        if total_bps != u64::from(MAX_BPS) {
            return Err(FeatureFlagError::Validation(format!(
                "variants weight_bps sum must equal {MAX_BPS}, got {total_bps}"
            )));
        }
        Ok(())
    }

    fn compute_digest(tenant_id: &str, flag_key: &str, salt: &str, subject_id: &str) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(tenant_id.as_bytes());
        hasher.update(b"|");
        hasher.update(flag_key.as_bytes());
        hasher.update(b"|");
        hasher.update(salt.as_bytes());
        hasher.update(b"|");
        hasher.update(subject_id.as_bytes());
        let digest = hasher.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        out
    }

    fn bucket_from_digest(digest: &[u8; 32]) -> u32 {
        u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]) % MAX_BPS
    }

    fn select_variant(variants: &[FlagVariant], digest: &[u8; 32]) -> String {
        if variants.is_empty() {
            return DEFAULT_TREATMENT_VARIANT.to_string();
        }
        let variant_bucket =
            u32::from_be_bytes([digest[4], digest[5], digest[6], digest[7]]) % MAX_BPS;
        let mut cumulative: u32 = 0;
        for variant in variants {
            cumulative = cumulative.saturating_add(variant.weight_bps);
            if variant_bucket < cumulative {
                return variant.name.clone();
            }
        }
        variants.last().map(|v| v.name.clone()).unwrap_or_else(|| CONTROL_VARIANT.to_string())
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

    pub fn create_flag(
        &self,
        tenant_id: &str,
        actor_id: &str,
        input: CreateFlagInput,
        idempotency_key: Option<&str>,
    ) -> Result<FeatureFlagRecord, FeatureFlagError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("actor_id", actor_id)?;
        Self::validate_identifier("flag_key", &input.flag_key)?;
        Self::validate_identifier("salt", &input.salt)?;
        Self::validate_rollout_bps(input.rollout_bps)?;
        Self::validate_variants(&input.variants)?;
        if let Some(key) = idempotency_key {
            Self::validate_identifier("idempotency_key", key)?;
        }

        let mut wtxn =
            self.env.write_txn().map_err(|e| FeatureFlagError::Storage(e.to_string()))?;

        if let Some(idem_key) = idempotency_key {
            let scoped_idem = Self::tenant_key(tenant_id, idem_key);
            if let Some(existing_id) = self
                .idempotency
                .get(&wtxn, &scoped_idem)
                .map_err(|e| FeatureFlagError::Storage(e.to_string()))?
            {
                let flag_key = Self::tenant_key(tenant_id, &existing_id);
                if let Some(existing) = self
                    .flags
                    .get(&wtxn, &flag_key)
                    .map_err(|e| FeatureFlagError::Storage(e.to_string()))?
                {
                    return Ok(existing);
                }
            }
        }

        let id = Uuid::new_v4().to_string();
        let now = Self::now_secs();
        let record = FeatureFlagRecord {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            flag_key: input.flag_key,
            salt: input.salt,
            enabled: input.enabled,
            kill_switch: input.kill_switch,
            rollout_bps: input.rollout_bps,
            variants: input.variants,
            version: 1,
            created_at: now,
            updated_at: now,
            created_by: actor_id.to_string(),
            updated_by: actor_id.to_string(),
        };

        let storage_key = Self::tenant_key(tenant_id, &id);
        self.flags
            .put(&mut wtxn, &storage_key, &record)
            .map_err(|e| FeatureFlagError::Storage(e.to_string()))?;

        if let Some(idem_key) = idempotency_key {
            let scoped_idem = Self::tenant_key(tenant_id, idem_key);
            self.idempotency
                .put(&mut wtxn, &scoped_idem, &id)
                .map_err(|e| FeatureFlagError::Storage(e.to_string()))?;
        }

        let event = Self::build_event(
            tenant_id,
            actor_id,
            &id,
            "flag.created",
            now,
            serde_json::json!({
                "flag_id": record.id,
                "flag_key": record.flag_key,
                "version": record.version,
                "enabled": record.enabled,
                "kill_switch": record.kill_switch,
                "rollout_bps": record.rollout_bps,
                "table": TABLE_NAME,
            }),
        );
        let event_key = Self::tenant_key(tenant_id, &event.id);
        self.events
            .put(&mut wtxn, &event_key, &event)
            .map_err(|e| FeatureFlagError::Storage(e.to_string()))?;

        wtxn.commit().map_err(|e| FeatureFlagError::Storage(e.to_string()))?;
        Ok(record)
    }

    pub fn get_flag(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<FeatureFlagRecord, FeatureFlagError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("id", id)?;

        let rtxn = self.env.read_txn().map_err(|e| FeatureFlagError::Storage(e.to_string()))?;
        let key = Self::tenant_key(tenant_id, id);
        self.flags
            .get(&rtxn, &key)
            .map_err(|e| FeatureFlagError::Storage(e.to_string()))?
            .ok_or_else(|| FeatureFlagError::NotFound(id.to_string()))
    }

    pub fn list_flags(&self, tenant_id: &str) -> Result<Vec<FeatureFlagRecord>, FeatureFlagError> {
        Self::validate_identifier("tenant_id", tenant_id)?;

        let rtxn = self.env.read_txn().map_err(|e| FeatureFlagError::Storage(e.to_string()))?;
        let prefix = Self::tenant_prefix(tenant_id);
        let mut results = Vec::new();
        for item in self
            .flags
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| FeatureFlagError::Storage(e.to_string()))?
        {
            let (_, record) = item.map_err(|e| FeatureFlagError::Storage(e.to_string()))?;
            results.push(record);
        }
        Ok(results)
    }

    pub fn update_flag(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        input: UpdateFlagInput,
    ) -> Result<FeatureFlagRecord, FeatureFlagError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("actor_id", actor_id)?;
        Self::validate_identifier("id", id)?;
        if let Some(rollout_bps) = input.rollout_bps {
            Self::validate_rollout_bps(rollout_bps)?;
        }
        if let Some(ref variants) = input.variants {
            Self::validate_variants(variants)?;
        }

        let mut wtxn =
            self.env.write_txn().map_err(|e| FeatureFlagError::Storage(e.to_string()))?;
        let key = Self::tenant_key(tenant_id, id);
        let mut record = self
            .flags
            .get(&wtxn, &key)
            .map_err(|e| FeatureFlagError::Storage(e.to_string()))?
            .ok_or_else(|| FeatureFlagError::NotFound(id.to_string()))?;

        if record.version != input.expected_version {
            return Err(FeatureFlagError::VersionConflict {
                expected: input.expected_version,
                actual: record.version,
            });
        }

        if let Some(enabled) = input.enabled {
            record.enabled = enabled;
        }
        if let Some(kill_switch) = input.kill_switch {
            record.kill_switch = kill_switch;
        }
        if let Some(rollout_bps) = input.rollout_bps {
            record.rollout_bps = rollout_bps;
        }
        if let Some(variants) = input.variants {
            record.variants = variants;
        }

        let now = Self::now_secs();
        record.version += 1;
        record.updated_at = now;
        record.updated_by = actor_id.to_string();

        self.flags
            .put(&mut wtxn, &key, &record)
            .map_err(|e| FeatureFlagError::Storage(e.to_string()))?;

        let event = Self::build_event(
            tenant_id,
            actor_id,
            id,
            "flag.updated",
            now,
            serde_json::json!({
                "flag_id": record.id,
                "flag_key": record.flag_key,
                "version": record.version,
                "enabled": record.enabled,
                "kill_switch": record.kill_switch,
                "rollout_bps": record.rollout_bps,
                "table": TABLE_NAME,
            }),
        );
        let event_key = Self::tenant_key(tenant_id, &event.id);
        self.events
            .put(&mut wtxn, &event_key, &event)
            .map_err(|e| FeatureFlagError::Storage(e.to_string()))?;

        wtxn.commit().map_err(|e| FeatureFlagError::Storage(e.to_string()))?;
        Ok(record)
    }

    pub fn delete_flag(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
    ) -> Result<(), FeatureFlagError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("actor_id", actor_id)?;
        Self::validate_identifier("id", id)?;

        let mut wtxn =
            self.env.write_txn().map_err(|e| FeatureFlagError::Storage(e.to_string()))?;
        let key = Self::tenant_key(tenant_id, id);
        let existing = self
            .flags
            .get(&wtxn, &key)
            .map_err(|e| FeatureFlagError::Storage(e.to_string()))?
            .ok_or_else(|| FeatureFlagError::NotFound(id.to_string()))?;

        self.flags.delete(&mut wtxn, &key).map_err(|e| FeatureFlagError::Storage(e.to_string()))?;

        // Cascade delete idempotency pointers referencing this deleted flag to prevent resurrection.
        let prefix = Self::tenant_prefix(tenant_id);
        let mut stale_idem_keys = Vec::new();
        for item in self
            .idempotency
            .prefix_iter(&wtxn, &prefix)
            .map_err(|e| FeatureFlagError::Storage(e.to_string()))?
        {
            let (idem_key, target_id) =
                item.map_err(|e| FeatureFlagError::Storage(e.to_string()))?;
            if target_id == id {
                stale_idem_keys.push(idem_key.to_string());
            }
        }
        for stale_key in stale_idem_keys {
            self.idempotency
                .delete(&mut wtxn, &stale_key)
                .map_err(|e| FeatureFlagError::Storage(e.to_string()))?;
        }

        let now = Self::now_secs();
        let event = Self::build_event(
            tenant_id,
            actor_id,
            id,
            "flag.deleted",
            now,
            serde_json::json!({
                "flag_id": existing.id,
                "flag_key": existing.flag_key,
                "version": existing.version,
                "table": TABLE_NAME,
            }),
        );
        let event_key = Self::tenant_key(tenant_id, &event.id);
        self.events
            .put(&mut wtxn, &event_key, &event)
            .map_err(|e| FeatureFlagError::Storage(e.to_string()))?;

        wtxn.commit().map_err(|e| FeatureFlagError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn evaluate_flag(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        input: EvaluateFlagInput,
    ) -> Result<FlagEvaluationResult, FeatureFlagError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("actor_id", actor_id)?;
        Self::validate_identifier("id", id)?;
        Self::validate_identifier("subject_id", &input.subject_id)?;

        let mut wtxn =
            self.env.write_txn().map_err(|e| FeatureFlagError::Storage(e.to_string()))?;
        let key = Self::tenant_key(tenant_id, id);
        let flag = self
            .flags
            .get(&wtxn, &key)
            .map_err(|e| FeatureFlagError::Storage(e.to_string()))?
            .ok_or_else(|| FeatureFlagError::NotFound(id.to_string()))?;

        let degraded = self
            .degraded
            .get(&wtxn, tenant_id)
            .map_err(|e| FeatureFlagError::Storage(e.to_string()))?
            .unwrap_or(false);

        let digest = Self::compute_digest(tenant_id, &flag.flag_key, &flag.salt, &input.subject_id);
        let bucket_bps = Self::bucket_from_digest(&digest);
        let hash_prefix = hex::encode(&digest[..8]);

        let (served, variant, reason) = if degraded {
            (false, CONTROL_VARIANT.to_string(), "degraded".to_string())
        } else if flag.kill_switch {
            (false, CONTROL_VARIANT.to_string(), "kill_switch".to_string())
        } else if !flag.enabled {
            (false, CONTROL_VARIANT.to_string(), "disabled".to_string())
        } else if bucket_bps >= flag.rollout_bps {
            (false, CONTROL_VARIANT.to_string(), "rollout_excluded".to_string())
        } else {
            let chosen = Self::select_variant(&flag.variants, &digest);
            (true, chosen, "rollout_included".to_string())
        };

        let now = Self::now_secs();
        let assignment_id = Uuid::new_v4().to_string();
        let ledger_entry = AssignmentLedgerEntry {
            assignment_id: assignment_id.clone(),
            tenant_id: tenant_id.to_string(),
            flag_id: flag.id.clone(),
            flag_key: flag.flag_key.clone(),
            subject_id: input.subject_id.clone(),
            actor_id: actor_id.to_string(),
            served,
            variant: variant.clone(),
            bucket_bps,
            reason: reason.clone(),
            degraded,
            flag_version: flag.version,
            recorded_at: now,
        };
        let assignment_key = Self::tenant_key(tenant_id, &assignment_id);
        self.assignments
            .put(&mut wtxn, &assignment_key, &ledger_entry)
            .map_err(|e| FeatureFlagError::Storage(e.to_string()))?;

        let event = Self::build_event(
            tenant_id,
            actor_id,
            &flag.id,
            "flag.evaluated",
            now,
            serde_json::json!({
                "assignment_id": assignment_id,
                "flag_id": flag.id,
                "flag_key": flag.flag_key,
                "subject_id": input.subject_id,
                "served": served,
                "variant": variant,
                "bucket_bps": bucket_bps,
                "hash_prefix": hash_prefix,
                "reason": reason,
                "degraded": degraded,
                "flag_version": flag.version,
                "table": TABLE_NAME,
            }),
        );
        let event_key = Self::tenant_key(tenant_id, &event.id);
        self.events
            .put(&mut wtxn, &event_key, &event)
            .map_err(|e| FeatureFlagError::Storage(e.to_string()))?;

        wtxn.commit().map_err(|e| FeatureFlagError::Storage(e.to_string()))?;

        Ok(FlagEvaluationResult {
            flag_id: flag.id,
            flag_key: flag.flag_key,
            tenant_id: tenant_id.to_string(),
            subject_id: input.subject_id,
            served,
            variant,
            bucket_bps,
            reason,
            degraded,
            flag_version: flag.version,
            assignment_id,
        })
    }

    pub fn list_assignments(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<AssignmentLedgerEntry>, FeatureFlagError> {
        Self::validate_identifier("tenant_id", tenant_id)?;

        let rtxn = self.env.read_txn().map_err(|e| FeatureFlagError::Storage(e.to_string()))?;
        let prefix = Self::tenant_prefix(tenant_id);
        let mut results = Vec::new();
        for item in self
            .assignments
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| FeatureFlagError::Storage(e.to_string()))?
        {
            let (_, entry) = item.map_err(|e| FeatureFlagError::Storage(e.to_string()))?;
            results.push(entry);
        }
        Ok(results)
    }

    pub fn set_degraded(&self, tenant_id: &str, degraded: bool) -> Result<(), FeatureFlagError> {
        Self::validate_identifier("tenant_id", tenant_id)?;

        let mut wtxn =
            self.env.write_txn().map_err(|e| FeatureFlagError::Storage(e.to_string()))?;
        self.degraded
            .put(&mut wtxn, tenant_id, &degraded)
            .map_err(|e| FeatureFlagError::Storage(e.to_string()))?;
        wtxn.commit().map_err(|e| FeatureFlagError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn is_degraded(&self, tenant_id: &str) -> Result<bool, FeatureFlagError> {
        Self::validate_identifier("tenant_id", tenant_id)?;

        let rtxn = self.env.read_txn().map_err(|e| FeatureFlagError::Storage(e.to_string()))?;
        Ok(self
            .degraded
            .get(&rtxn, tenant_id)
            .map_err(|e| FeatureFlagError::Storage(e.to_string()))?
            .unwrap_or(false))
    }

    pub fn list_events(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<CloudEventEnvelope>, FeatureFlagError> {
        Self::validate_identifier("tenant_id", tenant_id)?;

        let rtxn = self.env.read_txn().map_err(|e| FeatureFlagError::Storage(e.to_string()))?;
        let prefix = Self::tenant_prefix(tenant_id);
        let mut results = Vec::new();
        for item in self
            .events
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| FeatureFlagError::Storage(e.to_string()))?
        {
            let (_, event) = item.map_err(|e| FeatureFlagError::Storage(e.to_string()))?;
            results.push(event);
        }
        Ok(results)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn sample_variants() -> Vec<FlagVariant> {
        vec![
            FlagVariant { name: "variant_a".to_string(), weight_bps: 5_000 },
            FlagVariant { name: "variant_b".to_string(), weight_bps: 5_000 },
        ]
    }

    fn open_temp_store() -> (TempDir, FeatureFlagStore) {
        let dir = TempDir::new().expect("create tempdir");
        let store = FeatureFlagStore::open(dir.path()).expect("open store");
        (dir, store)
    }

    #[test]
    fn crud_lifecycle() {
        let (_dir, store) = open_temp_store();
        let created = store
            .create_flag(
                "tenant-a",
                "actor-1",
                CreateFlagInput {
                    flag_key: "smart_summary".to_string(),
                    salt: "v1-salt".to_string(),
                    enabled: true,
                    kill_switch: false,
                    rollout_bps: 5_000,
                    variants: sample_variants(),
                },
                None,
            )
            .expect("create flag");

        assert_eq!(created.version, 1);
        assert_eq!(created.rollout_bps, 5_000);

        let fetched = store.get_flag("tenant-a", &created.id).expect("get flag");
        assert_eq!(fetched, created);

        let listed = store.list_flags("tenant-a").expect("list flags");
        assert_eq!(listed.len(), 1);

        let updated = store
            .update_flag(
                "tenant-a",
                "actor-2",
                &created.id,
                UpdateFlagInput {
                    expected_version: 1,
                    enabled: Some(true),
                    kill_switch: Some(false),
                    rollout_bps: Some(10_000),
                    variants: None,
                },
            )
            .expect("update flag");
        assert_eq!(updated.version, 2);
        assert_eq!(updated.rollout_bps, 10_000);

        store.delete_flag("tenant-a", "actor-2", &created.id).expect("delete flag");
        assert!(matches!(
            store.get_flag("tenant-a", &created.id),
            Err(FeatureFlagError::NotFound(_))
        ));
    }

    #[test]
    fn sticky_sha256_bucketing_determinism() {
        let (_dir, store) = open_temp_store();
        let flag = store
            .create_flag(
                "tenant-a",
                "actor-1",
                CreateFlagInput {
                    flag_key: "live_notes".to_string(),
                    salt: "salt-2026".to_string(),
                    enabled: true,
                    kill_switch: false,
                    rollout_bps: 10_000,
                    variants: sample_variants(),
                },
                None,
            )
            .expect("create flag");

        let mut hasher = Sha256::new();
        hasher.update(b"tenant-a|live_notes|salt-2026|user-42");
        let digest = hasher.finalize();
        let expected_bucket =
            u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]) % 10_000;

        let eval1 = store
            .evaluate_flag(
                "tenant-a",
                "sdk-1",
                &flag.id,
                EvaluateFlagInput { subject_id: "user-42".to_string() },
            )
            .expect("eval 1");
        let eval2 = store
            .evaluate_flag(
                "tenant-a",
                "sdk-1",
                &flag.id,
                EvaluateFlagInput { subject_id: "user-42".to_string() },
            )
            .expect("eval 2");

        assert_eq!(eval1.bucket_bps, expected_bucket);
        assert_eq!(eval1.bucket_bps, eval2.bucket_bps);
        assert_eq!(eval1.variant, eval2.variant);
        assert_eq!(eval1.served, eval2.served);
    }

    #[test]
    fn rollout_percentage_and_variant_weights() {
        let (_dir, store) = open_temp_store();
        let flag = store
            .create_flag(
                "tenant-a",
                "actor-1",
                CreateFlagInput {
                    flag_key: "exp_rollout".to_string(),
                    salt: "salt-r".to_string(),
                    enabled: true,
                    kill_switch: false,
                    rollout_bps: 5_000,
                    variants: vec![
                        FlagVariant { name: "blue".to_string(), weight_bps: 7_000 },
                        FlagVariant { name: "green".to_string(), weight_bps: 3_000 },
                    ],
                },
                None,
            )
            .expect("create flag");

        let mut served_count = 0usize;
        let mut blue_count = 0usize;
        let mut green_count = 0usize;
        for idx in 0..200 {
            let res = store
                .evaluate_flag(
                    "tenant-a",
                    "sdk-1",
                    &flag.id,
                    EvaluateFlagInput { subject_id: format!("subj-{idx}") },
                )
                .expect("evaluate");
            if res.served {
                served_count += 1;
                assert_eq!(res.reason, "rollout_included");
                if res.variant == "blue" {
                    blue_count += 1;
                } else if res.variant == "green" {
                    green_count += 1;
                }
            } else {
                assert_eq!(res.variant, "control");
                assert_eq!(res.reason, "rollout_excluded");
            }
        }

        assert!(served_count > 60 && served_count < 140);
        assert!(blue_count > 0 && green_count > 0);
        assert!(blue_count > green_count);
    }

    #[test]
    fn kill_switch_override() {
        let (_dir, store) = open_temp_store();
        let flag = store
            .create_flag(
                "tenant-a",
                "actor-1",
                CreateFlagInput {
                    flag_key: "kill_test".to_string(),
                    salt: "salt-k".to_string(),
                    enabled: true,
                    kill_switch: true,
                    rollout_bps: 10_000,
                    variants: sample_variants(),
                },
                None,
            )
            .expect("create flag");

        let res = store
            .evaluate_flag(
                "tenant-a",
                "sdk-1",
                &flag.id,
                EvaluateFlagInput { subject_id: "user-1".to_string() },
            )
            .expect("evaluate");
        assert!(!res.served);
        assert_eq!(res.variant, "control");
        assert_eq!(res.reason, "kill_switch");
        assert!(!res.degraded);
    }

    #[test]
    fn disabled_flag_returns_control() {
        let (_dir, store) = open_temp_store();
        let flag = store
            .create_flag(
                "tenant-a",
                "actor-1",
                CreateFlagInput {
                    flag_key: "disabled_test".to_string(),
                    salt: "salt-d".to_string(),
                    enabled: false,
                    kill_switch: false,
                    rollout_bps: 10_000,
                    variants: vec![],
                },
                None,
            )
            .expect("create flag");

        let res = store
            .evaluate_flag(
                "tenant-a",
                "sdk-1",
                &flag.id,
                EvaluateFlagInput { subject_id: "user-9".to_string() },
            )
            .expect("evaluate");
        assert!(!res.served);
        assert_eq!(res.variant, "control");
        assert_eq!(res.reason, "disabled");
    }

    #[test]
    fn degraded_mode_safe_fallback() {
        let (_dir, store) = open_temp_store();
        let flag = store
            .create_flag(
                "tenant-a",
                "actor-1",
                CreateFlagInput {
                    flag_key: "degraded_test".to_string(),
                    salt: "salt-deg".to_string(),
                    enabled: true,
                    kill_switch: false,
                    rollout_bps: 10_000,
                    variants: sample_variants(),
                },
                None,
            )
            .expect("create flag");

        assert!(!store.is_degraded("tenant-a").expect("check degraded"));
        store.set_degraded("tenant-a", true).expect("set degraded");
        assert!(store.is_degraded("tenant-a").expect("check degraded true"));
        assert!(!store.is_degraded("tenant-b").expect("tenant b unaffected"));

        let res = store
            .evaluate_flag(
                "tenant-a",
                "sdk-1",
                &flag.id,
                EvaluateFlagInput { subject_id: "user-1".to_string() },
            )
            .expect("evaluate degraded");
        assert!(!res.served);
        assert_eq!(res.variant, "control");
        assert_eq!(res.reason, "degraded");
        assert!(res.degraded);
    }

    #[test]
    fn validation_errors() {
        let (_dir, store) = open_temp_store();
        let bad_rollout = store.create_flag(
            "tenant-a",
            "actor-1",
            CreateFlagInput {
                flag_key: "bad_rollout".to_string(),
                salt: "s1".to_string(),
                enabled: true,
                kill_switch: false,
                rollout_bps: 10_001,
                variants: vec![],
            },
            None,
        );
        assert!(matches!(bad_rollout, Err(FeatureFlagError::Validation(_))));

        let bad_weights = store.create_flag(
            "tenant-a",
            "actor-1",
            CreateFlagInput {
                flag_key: "bad_weights".to_string(),
                salt: "s1".to_string(),
                enabled: true,
                kill_switch: false,
                rollout_bps: 5_000,
                variants: vec![
                    FlagVariant { name: "a".to_string(), weight_bps: 4_000 },
                    FlagVariant { name: "b".to_string(), weight_bps: 5_000 },
                ],
            },
            None,
        );
        assert!(matches!(bad_weights, Err(FeatureFlagError::Validation(_))));

        let empty_key = store.create_flag(
            "tenant-a",
            "actor-1",
            CreateFlagInput {
                flag_key: "   ".to_string(),
                salt: "s1".to_string(),
                enabled: true,
                kill_switch: false,
                rollout_bps: 5_000,
                variants: vec![],
            },
            None,
        );
        assert!(matches!(empty_key, Err(FeatureFlagError::Validation(_))));

        let dup_variants = store.create_flag(
            "tenant-a",
            "actor-1",
            CreateFlagInput {
                flag_key: "dup".to_string(),
                salt: "s1".to_string(),
                enabled: true,
                kill_switch: false,
                rollout_bps: 5_000,
                variants: vec![
                    FlagVariant { name: "a".to_string(), weight_bps: 5_000 },
                    FlagVariant { name: "a".to_string(), weight_bps: 5_000 },
                ],
            },
            None,
        );
        assert!(matches!(dup_variants, Err(FeatureFlagError::Validation(_))));
    }

    #[test]
    fn restart_persistence() {
        let dir = TempDir::new().expect("create tempdir");
        let created_id: String;
        {
            let store = FeatureFlagStore::open(dir.path()).expect("open store 1");
            let flag = store
                .create_flag(
                    "tenant-a",
                    "actor-1",
                    CreateFlagInput {
                        flag_key: "persist_flag".to_string(),
                        salt: "salt-p".to_string(),
                        enabled: true,
                        kill_switch: false,
                        rollout_bps: 8_000,
                        variants: sample_variants(),
                    },
                    Some("idem-persist-1"),
                )
                .expect("create flag");
            created_id = flag.id;
            store.set_degraded("tenant-a", true).expect("set degraded");
            store
                .evaluate_flag(
                    "tenant-a",
                    "sdk-1",
                    &created_id,
                    EvaluateFlagInput { subject_id: "u-1".to_string() },
                )
                .expect("evaluate");
        }

        let reopened = FeatureFlagStore::open(dir.path()).expect("reopen store");
        let flag = reopened.get_flag("tenant-a", &created_id).expect("get persisted flag");
        assert_eq!(flag.flag_key, "persist_flag");
        assert!(reopened.is_degraded("tenant-a").expect("persisted degraded"));
        assert_eq!(reopened.list_assignments("tenant-a").expect("assignments").len(), 1);
        assert_eq!(reopened.list_events("tenant-a").expect("events").len(), 2);
    }

    #[test]
    fn idempotency_replay_deduplicates() {
        let (_dir, store) = open_temp_store();
        let input = CreateFlagInput {
            flag_key: "idem_flag".to_string(),
            salt: "salt-i".to_string(),
            enabled: true,
            kill_switch: false,
            rollout_bps: 3_000,
            variants: sample_variants(),
        };

        let first = store
            .create_flag("tenant-a", "actor-1", input.clone(), Some("req-abc"))
            .expect("first create");
        let replay = store
            .create_flag("tenant-a", "actor-1", input, Some("req-abc"))
            .expect("replay create");

        assert_eq!(first, replay);
        assert_eq!(store.list_flags("tenant-a").expect("list").len(), 1);
        assert_eq!(store.list_events("tenant-a").expect("events").len(), 1);
    }

    #[test]
    fn optimistic_lock_version_conflict() {
        let (_dir, store) = open_temp_store();
        let flag = store
            .create_flag(
                "tenant-a",
                "actor-1",
                CreateFlagInput {
                    flag_key: "lock_flag".to_string(),
                    salt: "salt-l".to_string(),
                    enabled: true,
                    kill_switch: false,
                    rollout_bps: 2_000,
                    variants: vec![],
                },
                None,
            )
            .expect("create flag");

        let conflict = store.update_flag(
            "tenant-a",
            "actor-2",
            &flag.id,
            UpdateFlagInput {
                expected_version: 9,
                enabled: None,
                kill_switch: Some(true),
                rollout_bps: None,
                variants: None,
            },
        );
        assert!(matches!(
            conflict,
            Err(FeatureFlagError::VersionConflict { expected: 9, actual: 1 })
        ));
    }

    #[test]
    fn tenant_isolation_prevents_idor() {
        let (_dir, store) = open_temp_store();
        let flag_a = store
            .create_flag(
                "tenant-a",
                "actor-a",
                CreateFlagInput {
                    flag_key: "private_flag".to_string(),
                    salt: "salt-a".to_string(),
                    enabled: true,
                    kill_switch: false,
                    rollout_bps: 10_000,
                    variants: vec![],
                },
                Some("shared-idem"),
            )
            .expect("create flag a");

        assert!(matches!(
            store.get_flag("tenant-b", &flag_a.id),
            Err(FeatureFlagError::NotFound(_))
        ));
        assert!(matches!(
            store.update_flag(
                "tenant-b",
                "actor-b",
                &flag_a.id,
                UpdateFlagInput {
                    expected_version: 1,
                    enabled: Some(false),
                    kill_switch: None,
                    rollout_bps: None,
                    variants: None,
                },
            ),
            Err(FeatureFlagError::NotFound(_))
        ));
        assert!(matches!(
            store.delete_flag("tenant-b", "actor-b", &flag_a.id),
            Err(FeatureFlagError::NotFound(_))
        ));
        assert!(matches!(
            store.evaluate_flag(
                "tenant-b",
                "actor-b",
                &flag_a.id,
                EvaluateFlagInput { subject_id: "u-b".to_string() },
            ),
            Err(FeatureFlagError::NotFound(_))
        ));
        assert!(store.list_flags("tenant-b").expect("list b").is_empty());
        assert!(store.list_assignments("tenant-b").expect("assign b").is_empty());
        assert!(store.list_events("tenant-b").expect("events b").is_empty());
    }

    #[test]
    fn cascading_delete_preserves_assignment_and_event_ledgers() {
        let (_dir, store) = open_temp_store();
        let flag = store
            .create_flag(
                "tenant-a",
                "actor-1",
                CreateFlagInput {
                    flag_key: "cascade_flag".to_string(),
                    salt: "salt-c".to_string(),
                    enabled: true,
                    kill_switch: false,
                    rollout_bps: 10_000,
                    variants: sample_variants(),
                },
                Some("idem-cascade"),
            )
            .expect("create flag");

        store
            .evaluate_flag(
                "tenant-a",
                "sdk-1",
                &flag.id,
                EvaluateFlagInput { subject_id: "user-100".to_string() },
            )
            .expect("evaluate");

        store.delete_flag("tenant-a", "actor-1", &flag.id).expect("delete flag");

        assert!(matches!(store.get_flag("tenant-a", &flag.id), Err(FeatureFlagError::NotFound(_))));

        // Replaying the same idempotency key after deletion must NOT resurrect the deleted flag.
        let recreated = store
            .create_flag(
                "tenant-a",
                "actor-1",
                CreateFlagInput {
                    flag_key: "cascade_flag".to_string(),
                    salt: "salt-c".to_string(),
                    enabled: true,
                    kill_switch: false,
                    rollout_bps: 10_000,
                    variants: sample_variants(),
                },
                Some("idem-cascade"),
            )
            .expect("recreate after delete");
        assert_ne!(recreated.id, flag.id);

        // Immutable exposure assignment ledger and CloudEvents 1.0 audit ledger survive deletion.
        let assignments = store.list_assignments("tenant-a").expect("list assignments");
        assert_eq!(assignments.len(), 1);
        assert_eq!(assignments[0].flag_id, flag.id);

        let events = store.list_events("tenant-a").expect("list events");
        assert_eq!(events.len(), 4);
        assert!(events.iter().any(|e| e.action == "flag.deleted"));
        assert!(events.iter().all(|e| {
            e.specversion == "1.0"
                && e.event_type == CLOUDEVENT_TYPE
                && e.contract_id == CONTRACT_ID
        }));
    }
}
