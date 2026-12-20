//! Granola `R24-F33` — Full i18n, RTL & Regional Compliance Pack (`internal.core.v1`).
//!
//! Provides ACID LMDB (`heed`) persistence for tenant-scoped i18n override bundles with
//! automatic RTL direction detection, regional compliance regime validation, ICU message
//! syntax validation and placeholder extraction, `<15KB` gzipped bundle SLA tracking,
//! deterministic SHA-256 hashing, message rendering, per-tenant degraded-mode state,
//! `Idempotency-Key` deduplication, optimistic locking, cascading deletes without
//! resurrection, and an immutable CloudEvents 1.0 audit ledger.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use heed::types::{SerdeJson, Str};
use heed::{Database, Env, EnvOpenOptions, WithoutTls};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub const FEATURE_ID: &str = "R24-F33";
pub const CONTRACT_ID: &str = "internal.core.v1";
pub const CLOUDEVENT_TYPE: &str = "com.strataiq.r24.full_i18n_rtl_regional_compliance_pack.v1";
pub const TABLE_NAME: &str = "granola_i18n_override_bundles_f33";

const MAX_LMDB_DBS: u32 = 8;
const LMDB_MAP_SIZE: usize = 64 * 1024 * 1024;
const SLA_GZIP_BYTES_LIMIT: u32 = 15360;
const RTL_PRIMARY_SUBTAGS: [&str; 8] = ["ar", "he", "fa", "ur", "ps", "yi", "dv", "ku"];
const ALLOWED_COMPLIANCE_REGIMES: [&str; 7] =
    ["GDPR", "DPDP", "CCPA", "LGPD", "PIPL", "PDPA", "APPI"];

#[derive(Debug, Error)]
pub enum I18nPackError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("i18n bundle not found: {0}")]
    NotFound(String),
    #[error("version conflict: expected {expected}, actual {actual}")]
    VersionConflict { expected: u64, actual: u64 },
    #[error("storage error: {0}")]
    Storage(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CreateI18nBundleInput {
    pub locale: String,
    pub compliance_regime: String,
    pub data_residency_region: String,
    pub messages: BTreeMap<String, String>,
    pub gzip_bytes: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct UpdateI18nBundleInput {
    pub expected_version: u64,
    pub messages: Option<BTreeMap<String, String>>,
    pub gzip_bytes: Option<u32>,
    pub status: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RenderMessageInput {
    pub key: String,
    pub params: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RenderMessageResult {
    pub bundle_id: String,
    pub locale: String,
    pub direction: String,
    pub rendered: String,
    pub missing_placeholders: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct I18nBundleRecord {
    pub id: String,
    pub tenant_id: String,
    pub locale: String,
    pub direction: String,
    pub compliance_regime: String,
    pub data_residency_region: String,
    pub messages: BTreeMap<String, String>,
    pub extracted_placeholders: Vec<String>,
    pub gzip_bytes: u32,
    pub sla_met: bool,
    pub bundle_sha256: String,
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

pub struct I18nPackStore {
    env: Env<WithoutTls>,
    bundles: Database<'static, Str, SerdeJson<I18nBundleRecord>>,
    idempotency: Database<'static, Str, SerdeJson<String>>,
    events: Database<'static, Str, SerdeJson<CloudEventEnvelope>>,
    degraded: Database<'static, Str, SerdeJson<bool>>,
}

impl I18nPackStore {
    pub fn open(path: &Path) -> Result<Self, I18nPackError> {
        fs::create_dir_all(path).map_err(|e| I18nPackError::Storage(e.to_string()))?;
        let mut options = EnvOpenOptions::new().read_txn_without_tls();
        options.map_size(LMDB_MAP_SIZE).max_dbs(MAX_LMDB_DBS);
        // SAFETY: Environment is owned exclusively by this store instance with WithoutTls enabled.
        let env =
            unsafe { options.open(path) }.map_err(|e| I18nPackError::Storage(e.to_string()))?;
        let wtxn = env.write_txn().map_err(|e| I18nPackError::Storage(e.to_string()))?;
        let heed::CommitOrAbort::Commit((bundles, idempotency, events, degraded)) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, heed::Error> {
                let bundles = dbo.create_database(wtxn, Some("granola_f33_bundles"))?;
                let idempotency = dbo.create_database(wtxn, Some("granola_f33_idempotency"))?;
                let events = dbo.create_database(wtxn, Some("granola_f33_events"))?;
                let degraded = dbo.create_database(wtxn, Some("granola_f33_degraded"))?;
                Ok(heed::CommitOrAbort::<_, ()>::Commit((bundles, idempotency, events, degraded)))
            })
            .map_err(|e| I18nPackError::Storage(format!("lmdb init failed: {e:?}")))?
        else {
            return Err(I18nPackError::Storage("lmdb init aborted".to_string()));
        };
        Ok(Self { env, bundles, idempotency, events, degraded })
    }

    pub fn detect_direction(locale: &str) -> &'static str {
        let primary = locale.split(['-', '_']).next().unwrap_or("").trim().to_ascii_lowercase();
        if RTL_PRIMARY_SUBTAGS.contains(&primary.as_str()) {
            "rtl"
        } else {
            "ltr"
        }
    }

    pub fn validate_compliance_regime(regime: &str) -> Result<(), I18nPackError> {
        if ALLOWED_COMPLIANCE_REGIMES.contains(&regime) {
            Ok(())
        } else {
            Err(I18nPackError::Validation(format!(
                "unsupported compliance_regime '{regime}'; allowed: {}",
                ALLOWED_COMPLIANCE_REGIMES.join(", ")
            )))
        }
    }

    pub fn validate_and_extract_placeholders(
        messages: &BTreeMap<String, String>,
    ) -> Result<Vec<String>, I18nPackError> {
        let mut placeholders = BTreeSet::new();
        for (key, template) in messages {
            if key.trim().is_empty() {
                return Err(I18nPackError::Validation("message key must not be empty".to_string()));
            }
            let key_placeholders = Self::extract_message_placeholders(key, template)?;
            placeholders.extend(key_placeholders);
        }
        Ok(placeholders.into_iter().collect())
    }

    fn extract_message_placeholders(
        key: &str,
        template: &str,
    ) -> Result<Vec<String>, I18nPackError> {
        let mut depth: usize = 0;
        let mut current = String::new();
        let mut extracted = BTreeSet::new();

        for ch in template.chars() {
            match ch {
                '{' => {
                    if depth == 0 {
                        current.clear();
                    } else {
                        current.push(ch);
                    }
                    depth += 1;
                }
                '}' => {
                    if depth == 0 {
                        return Err(I18nPackError::Validation(format!(
                            "unbalanced braces in message '{key}': unexpected '}}'"
                        )));
                    }
                    depth -= 1;
                    if depth == 0 {
                        let name = current.split(',').next().unwrap_or("").trim();
                        if name.is_empty() {
                            return Err(I18nPackError::Validation(format!(
                                "empty placeholder in message '{key}'"
                            )));
                        }
                        extracted.insert(format!("{{{name}}}"));
                        current.clear();
                    } else {
                        current.push(ch);
                    }
                }
                _ => {
                    if depth > 0 {
                        current.push(ch);
                    }
                }
            }
        }

        if depth != 0 {
            return Err(I18nPackError::Validation(format!(
                "unbalanced braces in message '{key}': unclosed '{{'"
            )));
        }

        Ok(extracted.into_iter().collect())
    }

    pub fn compute_bundle_sha256(
        locale: &str,
        compliance_regime: &str,
        messages: &BTreeMap<String, String>,
    ) -> String {
        let mut hasher = Sha256::new();
        hasher.update(locale.as_bytes());
        hasher.update(b"|");
        hasher.update(compliance_regime.as_bytes());
        for (key, value) in messages {
            hasher.update(b"|");
            hasher.update(key.as_bytes());
            hasher.update(b"=");
            hasher.update(value.as_bytes());
        }
        hex::encode(hasher.finalize())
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

    fn validate_identifier(field: &str, value: &str) -> Result<(), I18nPackError> {
        if value.trim().is_empty() {
            return Err(I18nPackError::Validation(format!("{field} must not be empty")));
        }
        if value.contains('\0') {
            return Err(I18nPackError::Validation(format!("{field} must not contain null bytes")));
        }
        Ok(())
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

    /// Creates a new i18n bundle record.
    ///
    /// Returns `(record, true)` when newly created, or `(existing, false)` when replayed
    /// from an active `idempotency_key`.
    pub fn create_bundle(
        &self,
        tenant_id: &str,
        actor_id: &str,
        idempotency_key: Option<&str>,
        input: CreateI18nBundleInput,
    ) -> Result<(I18nBundleRecord, bool), I18nPackError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("actor_id", actor_id)?;
        Self::validate_identifier("locale", &input.locale)?;
        Self::validate_identifier("compliance_regime", &input.compliance_regime)?;
        Self::validate_identifier("data_residency_region", &input.data_residency_region)?;
        Self::validate_compliance_regime(&input.compliance_regime)?;
        let extracted_placeholders = Self::validate_and_extract_placeholders(&input.messages)?;
        if let Some(key) = idempotency_key {
            Self::validate_identifier("idempotency_key", key)?;
        }

        let mut wtxn = self.env.write_txn().map_err(|e| I18nPackError::Storage(e.to_string()))?;

        if let Some(idem_key) = idempotency_key {
            let scoped_idem = Self::tenant_key(tenant_id, idem_key);
            if let Some(existing_id) = self
                .idempotency
                .get(&wtxn, &scoped_idem)
                .map_err(|e| I18nPackError::Storage(e.to_string()))?
            {
                let bundle_key = Self::tenant_key(tenant_id, &existing_id);
                if let Some(existing) = self
                    .bundles
                    .get(&wtxn, &bundle_key)
                    .map_err(|e| I18nPackError::Storage(e.to_string()))?
                {
                    return Ok((existing, false));
                }
            }
        }

        let id = Uuid::new_v4().to_string();
        let now = Self::now_secs();
        let direction = Self::detect_direction(&input.locale).to_string();
        let sla_met = input.gzip_bytes < SLA_GZIP_BYTES_LIMIT;
        let bundle_sha256 =
            Self::compute_bundle_sha256(&input.locale, &input.compliance_regime, &input.messages);

        let record = I18nBundleRecord {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            locale: input.locale,
            direction,
            compliance_regime: input.compliance_regime,
            data_residency_region: input.data_residency_region,
            messages: input.messages,
            extracted_placeholders,
            gzip_bytes: input.gzip_bytes,
            sla_met,
            bundle_sha256,
            status: "active".to_string(),
            version: 1,
            created_by: actor_id.to_string(),
            updated_by: actor_id.to_string(),
            created_at: now,
            updated_at: now,
        };

        let storage_key = Self::tenant_key(tenant_id, &id);
        self.bundles
            .put(&mut wtxn, &storage_key, &record)
            .map_err(|e| I18nPackError::Storage(e.to_string()))?;

        if let Some(idem_key) = idempotency_key {
            let scoped_idem = Self::tenant_key(tenant_id, idem_key);
            self.idempotency
                .put(&mut wtxn, &scoped_idem, &id)
                .map_err(|e| I18nPackError::Storage(e.to_string()))?;
        }

        let event = Self::build_event(
            tenant_id,
            actor_id,
            &id,
            "bundle.created",
            now,
            serde_json::json!({
                "bundle_id": record.id,
                "locale": record.locale,
                "direction": record.direction,
                "compliance_regime": record.compliance_regime,
                "data_residency_region": record.data_residency_region,
                "gzip_bytes": record.gzip_bytes,
                "sla_met": record.sla_met,
                "bundle_sha256": record.bundle_sha256,
                "status": record.status,
                "version": record.version,
                "table": TABLE_NAME,
            }),
        );
        let event_key = Self::tenant_key(tenant_id, &event.id);
        self.events
            .put(&mut wtxn, &event_key, &event)
            .map_err(|e| I18nPackError::Storage(e.to_string()))?;

        wtxn.commit().map_err(|e| I18nPackError::Storage(e.to_string()))?;
        Ok((record, true))
    }

    pub fn get_bundle(&self, tenant_id: &str, id: &str) -> Result<I18nBundleRecord, I18nPackError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("id", id)?;

        let rtxn = self.env.read_txn().map_err(|e| I18nPackError::Storage(e.to_string()))?;
        let key = Self::tenant_key(tenant_id, id);
        self.bundles
            .get(&rtxn, &key)
            .map_err(|e| I18nPackError::Storage(e.to_string()))?
            .ok_or_else(|| I18nPackError::NotFound(id.to_string()))
    }

    pub fn list_bundles(&self, tenant_id: &str) -> Result<Vec<I18nBundleRecord>, I18nPackError> {
        Self::validate_identifier("tenant_id", tenant_id)?;

        let rtxn = self.env.read_txn().map_err(|e| I18nPackError::Storage(e.to_string()))?;
        let prefix = Self::tenant_prefix(tenant_id);
        let mut results = Vec::new();
        for item in self
            .bundles
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| I18nPackError::Storage(e.to_string()))?
        {
            let (_, record) = item.map_err(|e| I18nPackError::Storage(e.to_string()))?;
            results.push(record);
        }
        Ok(results)
    }

    pub fn update_bundle(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        input: UpdateI18nBundleInput,
    ) -> Result<I18nBundleRecord, I18nPackError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("actor_id", actor_id)?;
        Self::validate_identifier("id", id)?;
        if let Some(ref status) = input.status {
            Self::validate_identifier("status", status)?;
        }

        let validated_placeholders = if let Some(ref messages) = input.messages {
            Some(Self::validate_and_extract_placeholders(messages)?)
        } else {
            None
        };

        let mut wtxn = self.env.write_txn().map_err(|e| I18nPackError::Storage(e.to_string()))?;
        let key = Self::tenant_key(tenant_id, id);
        let mut record = self
            .bundles
            .get(&wtxn, &key)
            .map_err(|e| I18nPackError::Storage(e.to_string()))?
            .ok_or_else(|| I18nPackError::NotFound(id.to_string()))?;

        if record.version != input.expected_version {
            return Err(I18nPackError::VersionConflict {
                expected: input.expected_version,
                actual: record.version,
            });
        }

        if let Some(messages) = input.messages {
            record.messages = messages;
            record.extracted_placeholders = validated_placeholders.unwrap_or_default();
            record.bundle_sha256 = Self::compute_bundle_sha256(
                &record.locale,
                &record.compliance_regime,
                &record.messages,
            );
        }
        if let Some(gzip_bytes) = input.gzip_bytes {
            record.gzip_bytes = gzip_bytes;
            record.sla_met = gzip_bytes < SLA_GZIP_BYTES_LIMIT;
        }
        if let Some(status) = input.status {
            record.status = status;
        }

        let now = Self::now_secs();
        record.version += 1;
        record.updated_at = now;
        record.updated_by = actor_id.to_string();

        self.bundles
            .put(&mut wtxn, &key, &record)
            .map_err(|e| I18nPackError::Storage(e.to_string()))?;

        let event = Self::build_event(
            tenant_id,
            actor_id,
            id,
            "bundle.updated",
            now,
            serde_json::json!({
                "bundle_id": record.id,
                "locale": record.locale,
                "gzip_bytes": record.gzip_bytes,
                "sla_met": record.sla_met,
                "bundle_sha256": record.bundle_sha256,
                "status": record.status,
                "version": record.version,
                "table": TABLE_NAME,
            }),
        );
        let event_key = Self::tenant_key(tenant_id, &event.id);
        self.events
            .put(&mut wtxn, &event_key, &event)
            .map_err(|e| I18nPackError::Storage(e.to_string()))?;

        wtxn.commit().map_err(|e| I18nPackError::Storage(e.to_string()))?;
        Ok(record)
    }

    pub fn delete_bundle(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
    ) -> Result<(), I18nPackError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("actor_id", actor_id)?;
        Self::validate_identifier("id", id)?;

        let mut wtxn = self.env.write_txn().map_err(|e| I18nPackError::Storage(e.to_string()))?;
        let key = Self::tenant_key(tenant_id, id);
        let existing = self
            .bundles
            .get(&wtxn, &key)
            .map_err(|e| I18nPackError::Storage(e.to_string()))?
            .ok_or_else(|| I18nPackError::NotFound(id.to_string()))?;

        self.bundles.delete(&mut wtxn, &key).map_err(|e| I18nPackError::Storage(e.to_string()))?;

        let prefix = Self::tenant_prefix(tenant_id);
        let mut stale_idem_keys = Vec::new();
        for item in self
            .idempotency
            .prefix_iter(&wtxn, &prefix)
            .map_err(|e| I18nPackError::Storage(e.to_string()))?
        {
            let (idem_key, target_id) = item.map_err(|e| I18nPackError::Storage(e.to_string()))?;
            if target_id == id {
                stale_idem_keys.push(idem_key.to_string());
            }
        }
        for stale_key in stale_idem_keys {
            self.idempotency
                .delete(&mut wtxn, &stale_key)
                .map_err(|e| I18nPackError::Storage(e.to_string()))?;
        }

        let now = Self::now_secs();
        let event = Self::build_event(
            tenant_id,
            actor_id,
            id,
            "bundle.deleted",
            now,
            serde_json::json!({
                "bundle_id": existing.id,
                "locale": existing.locale,
                "compliance_regime": existing.compliance_regime,
                "version": existing.version,
                "table": TABLE_NAME,
            }),
        );
        let event_key = Self::tenant_key(tenant_id, &event.id);
        self.events
            .put(&mut wtxn, &event_key, &event)
            .map_err(|e| I18nPackError::Storage(e.to_string()))?;

        wtxn.commit().map_err(|e| I18nPackError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn render_message(
        &self,
        tenant_id: &str,
        id: &str,
        input: RenderMessageInput,
    ) -> Result<RenderMessageResult, I18nPackError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("id", id)?;
        Self::validate_identifier("key", &input.key)?;

        let bundle = self.get_bundle(tenant_id, id)?;
        let template = bundle.messages.get(&input.key).ok_or_else(|| {
            I18nPackError::NotFound(format!("message key '{}' in bundle '{}'", input.key, id))
        })?;

        let placeholders = Self::extract_message_placeholders(&input.key, template)?;
        let mut rendered = template.clone();
        let mut missing_placeholders = Vec::new();

        for placeholder in placeholders {
            let param_name = placeholder.trim_start_matches('{').trim_end_matches('}');
            if let Some(value) = input.params.get(param_name) {
                rendered = rendered.replace(&placeholder, value);
            } else {
                missing_placeholders.push(placeholder);
            }
        }

        Ok(RenderMessageResult {
            bundle_id: bundle.id,
            locale: bundle.locale,
            direction: bundle.direction,
            rendered,
            missing_placeholders,
        })
    }

    pub fn set_degraded_mode(
        &self,
        tenant_id: &str,
        actor_id: &str,
        enabled: bool,
    ) -> Result<bool, I18nPackError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("actor_id", actor_id)?;

        let mut wtxn = self.env.write_txn().map_err(|e| I18nPackError::Storage(e.to_string()))?;
        let key = Self::tenant_key(tenant_id, "mode");
        self.degraded
            .put(&mut wtxn, &key, &enabled)
            .map_err(|e| I18nPackError::Storage(e.to_string()))?;

        let now = Self::now_secs();
        let event = Self::build_event(
            tenant_id,
            actor_id,
            tenant_id,
            "tenant.degraded_mode_changed",
            now,
            serde_json::json!({
                "enabled": enabled,
                "table": TABLE_NAME,
            }),
        );
        let event_key = Self::tenant_key(tenant_id, &event.id);
        self.events
            .put(&mut wtxn, &event_key, &event)
            .map_err(|e| I18nPackError::Storage(e.to_string()))?;

        wtxn.commit().map_err(|e| I18nPackError::Storage(e.to_string()))?;
        Ok(enabled)
    }

    pub fn is_degraded(&self, tenant_id: &str) -> Result<bool, I18nPackError> {
        Self::validate_identifier("tenant_id", tenant_id)?;

        let rtxn = self.env.read_txn().map_err(|e| I18nPackError::Storage(e.to_string()))?;
        let key = Self::tenant_key(tenant_id, "mode");
        Ok(self
            .degraded
            .get(&rtxn, &key)
            .map_err(|e| I18nPackError::Storage(e.to_string()))?
            .unwrap_or(false))
    }

    pub fn list_events(&self, tenant_id: &str) -> Result<Vec<CloudEventEnvelope>, I18nPackError> {
        Self::validate_identifier("tenant_id", tenant_id)?;

        let rtxn = self.env.read_txn().map_err(|e| I18nPackError::Storage(e.to_string()))?;
        let prefix = Self::tenant_prefix(tenant_id);
        let mut results = Vec::new();
        for item in self
            .events
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| I18nPackError::Storage(e.to_string()))?
        {
            let (_, event) = item.map_err(|e| I18nPackError::Storage(e.to_string()))?;
            results.push(event);
        }
        Ok(results)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn sample_messages() -> BTreeMap<String, String> {
        let mut map = BTreeMap::new();
        map.insert(
            "greeting".to_string(),
            "Hello {user_name}, you have {count} updates.".to_string(),
        );
        map.insert("farewell".to_string(), "Goodbye {user_name}!".to_string());
        map
    }

    fn sample_input(locale: &str, regime: &str, gzip_bytes: u32) -> CreateI18nBundleInput {
        CreateI18nBundleInput {
            locale: locale.to_string(),
            compliance_regime: regime.to_string(),
            data_residency_region: "eu-central-1".to_string(),
            messages: sample_messages(),
            gzip_bytes,
        }
    }

    #[test]
    fn crud_lifecycle_works() {
        let dir = tempdir().expect("tempdir");
        let store = I18nPackStore::open(dir.path()).expect("open");

        let (created, is_new) = store
            .create_bundle("tenant-a", "actor-1", None, sample_input("en-US", "GDPR", 8192))
            .expect("create");
        assert!(is_new);
        assert_eq!(created.version, 1);
        assert_eq!(created.direction, "ltr");
        assert_eq!(created.status, "active");
        assert!(created.sla_met);
        assert_eq!(created.created_by, "actor-1");
        assert_eq!(created.bundle_sha256.len(), 64);
        assert_eq!(
            created.extracted_placeholders,
            vec!["{count}".to_string(), "{user_name}".to_string()]
        );

        let fetched = store.get_bundle("tenant-a", &created.id).expect("get");
        assert_eq!(fetched, created);

        let listed = store.list_bundles("tenant-a").expect("list");
        assert_eq!(listed.len(), 1);

        let mut updated_msgs = sample_messages();
        updated_msgs.insert("banner".to_string(), "Region: {region}".to_string());
        let updated = store
            .update_bundle(
                "tenant-a",
                "actor-2",
                &created.id,
                UpdateI18nBundleInput {
                    expected_version: 1,
                    messages: Some(updated_msgs),
                    gzip_bytes: Some(16000),
                    status: Some("published".to_string()),
                },
            )
            .expect("update");
        assert_eq!(updated.version, 2);
        assert_eq!(updated.status, "published");
        assert!(!updated.sla_met);
        assert_eq!(updated.updated_by, "actor-2");
        assert_ne!(updated.bundle_sha256, created.bundle_sha256);
        assert_eq!(
            updated.extracted_placeholders,
            vec!["{count}".to_string(), "{region}".to_string(), "{user_name}".to_string()]
        );

        store.delete_bundle("tenant-a", "actor-2", &created.id).expect("delete");
        assert!(matches!(
            store.get_bundle("tenant-a", &created.id),
            Err(I18nPackError::NotFound(_))
        ));
    }

    #[test]
    fn rtl_auto_detection_covers_rtl_and_ltr_locales() {
        for rtl_locale in ["ar-SA", "ar", "he-IL", "fa-IR", "ur-PK", "ps-AF", "yi", "dv-MV", "ku"] {
            assert_eq!(I18nPackStore::detect_direction(rtl_locale), "rtl", "locale={rtl_locale}");
        }
        for ltr_locale in ["en-US", "fr-FR", "hi-IN", "ja-JP", "zh-CN", "de_DE"] {
            assert_eq!(I18nPackStore::detect_direction(ltr_locale), "ltr", "locale={ltr_locale}");
        }

        let dir = tempdir().expect("tempdir");
        let store = I18nPackStore::open(dir.path()).expect("open");
        let (ar_bundle, _) = store
            .create_bundle("t1", "a1", None, sample_input("ar-SA", "PDPA", 4096))
            .expect("create ar");
        let (en_bundle, _) = store
            .create_bundle("t1", "a1", None, sample_input("en-US", "CCPA", 4096))
            .expect("create en");
        assert_eq!(ar_bundle.direction, "rtl");
        assert_eq!(en_bundle.direction, "ltr");
    }

    #[test]
    fn icu_unbalanced_braces_are_rejected() {
        let dir = tempdir().expect("tempdir");
        let store = I18nPackStore::open(dir.path()).expect("open");

        let mut unclosed = sample_input("en-US", "GDPR", 2048);
        unclosed.messages.insert("bad".to_string(), "Hello {user_name".to_string());
        assert!(matches!(
            store.create_bundle("t1", "a1", None, unclosed),
            Err(I18nPackError::Validation(_))
        ));

        let mut stray_close = sample_input("en-US", "GDPR", 2048);
        stray_close.messages.insert("bad".to_string(), "Hello user_name}".to_string());
        assert!(matches!(
            store.create_bundle("t1", "a1", None, stray_close),
            Err(I18nPackError::Validation(_))
        ));

        let mut empty_placeholder = sample_input("en-US", "GDPR", 2048);
        empty_placeholder.messages.insert("bad".to_string(), "Hello {}".to_string());
        assert!(matches!(
            store.create_bundle("t1", "a1", None, empty_placeholder),
            Err(I18nPackError::Validation(_))
        ));
    }

    #[test]
    fn placeholder_extraction_and_message_rendering_work() {
        let dir = tempdir().expect("tempdir");
        let store = I18nPackStore::open(dir.path()).expect("open");

        let mut input = sample_input("ar-SA", "DPDP", 5000);
        input.messages.insert(
            "items".to_string(),
            "{count, plural, one {# item for {user_name}} other {# items for {user_name}}}"
                .to_string(),
        );
        let (bundle, _) = store.create_bundle("t1", "a1", None, input).expect("create");
        assert_eq!(
            bundle.extracted_placeholders,
            vec!["{count}".to_string(), "{user_name}".to_string()]
        );

        let mut params = BTreeMap::new();
        params.insert("user_name".to_string(), "Amina".to_string());
        params.insert("count".to_string(), "3".to_string());
        let full = store
            .render_message(
                "t1",
                &bundle.id,
                RenderMessageInput { key: "greeting".to_string(), params },
            )
            .expect("render full");
        assert_eq!(full.direction, "rtl");
        assert_eq!(full.rendered, "Hello Amina, you have 3 updates.");
        assert!(full.missing_placeholders.is_empty());

        let mut partial_params = BTreeMap::new();
        partial_params.insert("user_name".to_string(), "Amina".to_string());
        let partial = store
            .render_message(
                "t1",
                &bundle.id,
                RenderMessageInput { key: "greeting".to_string(), params: partial_params },
            )
            .expect("render partial");
        assert_eq!(partial.rendered, "Hello Amina, you have {count} updates.");
        assert_eq!(partial.missing_placeholders, vec!["{count}".to_string()]);
    }

    #[test]
    fn gzip_bundle_size_sla_threshold_is_enforced() {
        let dir = tempdir().expect("tempdir");
        let store = I18nPackStore::open(dir.path()).expect("open");

        let (under, _) = store
            .create_bundle("t1", "a1", None, sample_input("en-US", "GDPR", 15359))
            .expect("create under");
        assert!(under.sla_met);

        let (at_limit, _) = store
            .create_bundle("t1", "a1", None, sample_input("en-US", "GDPR", 15360))
            .expect("create at limit");
        assert!(!at_limit.sla_met);
    }

    #[test]
    fn compliance_regime_validation_accepts_allowed_and_rejects_unknown() {
        let dir = tempdir().expect("tempdir");
        let store = I18nPackStore::open(dir.path()).expect("open");

        for regime in ["GDPR", "DPDP", "CCPA", "LGPD", "PIPL", "PDPA", "APPI"] {
            let (bundle, _) = store
                .create_bundle("t1", "a1", None, sample_input("en-US", regime, 1024))
                .expect("valid regime");
            assert_eq!(bundle.compliance_regime, regime);
        }

        assert!(matches!(
            store.create_bundle("t1", "a1", None, sample_input("en-US", "UNKNOWN_REGIME", 1024)),
            Err(I18nPackError::Validation(_))
        ));
    }

    #[test]
    fn idempotency_key_deduplicates_creation_without_duplicate_events() {
        let dir = tempdir().expect("tempdir");
        let store = I18nPackStore::open(dir.path()).expect("open");

        let (first, created_first) = store
            .create_bundle(
                "tenant-idem",
                "actor-1",
                Some("idem-001"),
                sample_input("en-US", "GDPR", 2048),
            )
            .expect("first create");
        let (second, created_second) = store
            .create_bundle(
                "tenant-idem",
                "actor-1",
                Some("idem-001"),
                sample_input("fr-FR", "CCPA", 9999),
            )
            .expect("second create");

        assert!(created_first);
        assert!(!created_second);
        assert_eq!(first, second);
        assert_eq!(store.list_bundles("tenant-idem").expect("list").len(), 1);
        assert_eq!(store.list_events("tenant-idem").expect("events").len(), 1);
    }

    #[test]
    fn optimistic_locking_returns_version_conflict() {
        let dir = tempdir().expect("tempdir");
        let store = I18nPackStore::open(dir.path()).expect("open");

        let (created, _) = store
            .create_bundle("t1", "a1", None, sample_input("en-US", "GDPR", 2048))
            .expect("create");
        let err = store
            .update_bundle(
                "t1",
                "a2",
                &created.id,
                UpdateI18nBundleInput {
                    expected_version: 99,
                    messages: None,
                    gzip_bytes: Some(3000),
                    status: None,
                },
            )
            .expect_err("should conflict");
        assert!(matches!(err, I18nPackError::VersionConflict { expected: 99, actual: 1 }));
    }

    #[test]
    fn cross_tenant_isolation_is_strictly_enforced() {
        let dir = tempdir().expect("tempdir");
        let store = I18nPackStore::open(dir.path()).expect("open");

        let (bundle_a, _) = store
            .create_bundle("tenant-a", "actor-a", None, sample_input("en-US", "GDPR", 2048))
            .expect("create a");
        store.set_degraded_mode("tenant-a", "actor-a", true).expect("degrade a");

        assert!(matches!(
            store.get_bundle("tenant-b", &bundle_a.id),
            Err(I18nPackError::NotFound(_))
        ));
        assert!(store.list_bundles("tenant-b").expect("list b").is_empty());
        assert!(store.list_events("tenant-b").expect("events b").is_empty());
        assert!(!store.is_degraded("tenant-b").expect("degraded b"));
        assert!(matches!(
            store.delete_bundle("tenant-b", "actor-b", &bundle_a.id),
            Err(I18nPackError::NotFound(_))
        ));
    }

    #[test]
    fn cascading_delete_cleans_idempotency_and_preserves_immutable_events() {
        let dir = tempdir().expect("tempdir");
        let store = I18nPackStore::open(dir.path()).expect("open");

        let (created, _) = store
            .create_bundle(
                "tenant-del",
                "actor-1",
                Some("idem-del"),
                sample_input("he-IL", "GDPR", 3000),
            )
            .expect("create");
        store.delete_bundle("tenant-del", "actor-2", &created.id).expect("delete");

        assert!(matches!(
            store.get_bundle("tenant-del", &created.id),
            Err(I18nPackError::NotFound(_))
        ));

        let events = store.list_events("tenant-del").expect("events");
        assert_eq!(events.len(), 2);
        assert!(events.iter().any(|e| e.action == "bundle.created"));
        assert!(events.iter().any(|e| e.action == "bundle.deleted"));

        let (recreated, is_new) = store
            .create_bundle(
                "tenant-del",
                "actor-3",
                Some("idem-del"),
                sample_input("he-IL", "GDPR", 3000),
            )
            .expect("recreate");
        assert!(is_new);
        assert_ne!(recreated.id, created.id);
    }

    #[test]
    fn degraded_mode_persists_per_tenant_across_reopen() {
        let dir = tempdir().expect("tempdir");
        {
            let store = I18nPackStore::open(dir.path()).expect("open 1");
            assert!(!store.is_degraded("tenant-x").expect("default false"));
            let enabled = store.set_degraded_mode("tenant-x", "ops-1", true).expect("enable");
            assert!(enabled);
            assert!(store.is_degraded("tenant-x").expect("enabled"));
        }
        let reopened = I18nPackStore::open(dir.path()).expect("open 2");
        assert!(reopened.is_degraded("tenant-x").expect("persisted true"));
        assert!(!reopened.is_degraded("tenant-y").expect("other false"));
        assert_eq!(reopened.list_events("tenant-x").expect("events").len(), 1);
    }

    #[test]
    fn bundle_sha256_is_deterministic_across_insertion_order() {
        let mut msgs1 = BTreeMap::new();
        msgs1.insert("alpha".to_string(), "A".to_string());
        msgs1.insert("beta".to_string(), "B".to_string());

        let mut msgs2 = BTreeMap::new();
        msgs2.insert("beta".to_string(), "B".to_string());
        msgs2.insert("alpha".to_string(), "A".to_string());

        let hash1 = I18nPackStore::compute_bundle_sha256("en-US", "GDPR", &msgs1);
        let hash2 = I18nPackStore::compute_bundle_sha256("en-US", "GDPR", &msgs2);
        assert_eq!(hash1, hash2);
        assert_eq!(hash1.len(), 64);
    }
}
