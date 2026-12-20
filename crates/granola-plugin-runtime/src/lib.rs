//! Granola `R24-F32` — Sandboxed Plugin & Marketplace Hook Runtime (`internal.core.v1`).
//!
//! Provides ACID LMDB (`heed`) persistence for tenant-scoped sandboxed plugins with strict
//! capability-manifest and hook-point allowlists, constant-time HMAC-SHA256 manifest
//! verification, `<20ms` cold-start SLA tracking, SHA-256 + HMAC-SHA256 execution attestation,
//! per-tenant degraded-mode state, `Idempotency-Key` deduplication, optimistic locking,
//! cascading deletes without resurrection, and an immutable CloudEvents 1.0 audit ledger.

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

pub const FEATURE_ID: &str = "R24-F32";
pub const CONTRACT_ID: &str = "internal.core.v1";
pub const CLOUDEVENT_TYPE: &str = "com.strataiq.r24.sandboxed_plugin_marketplace_hook_runtime.v1";
pub const TABLE_NAME: &str = "granola_installed_extensions_f32";

pub const ALLOWED_CAPABILITIES: &[&str] = &[
    "read_docs",
    "transform_query",
    "emit_metric",
    "format_snippet",
    "webhook_egress_allowlisted",
];

pub const ALLOWED_HOOK_POINTS: &[&str] = &["pre_index", "post_search", "on_ingest", "on_webhook"];

const MAX_LMDB_DBS: u32 = 8;
const LMDB_MAP_SIZE: usize = 64 * 1024 * 1024;
const COLD_START_SLA_MS_LIMIT: u32 = 20;
const MAX_MEMORY_LIMIT_MB: u32 = 256;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Error)]
pub enum PluginRuntimeError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("plugin not found: {0}")]
    NotFound(String),
    #[error("version conflict: expected {expected}, actual {actual}")]
    VersionConflict { expected: u64, actual: u64 },
    #[error("capability denied for plugin {plugin_id}: {capability}")]
    CapabilityDenied { plugin_id: String, capability: String },
    #[error("signature verification failed: {0}")]
    SignatureInvalid(String),
    #[error("storage error: {0}")]
    Storage(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CreatePluginInput {
    pub plugin_slug: String,
    pub semver: String,
    pub hook_point: String,
    pub capabilities: Vec<String>,
    pub wasm_sha256: String,
    pub cold_start_ms: u32,
    pub memory_limit_mb: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdatePluginInput {
    pub expected_version: u64,
    pub status: Option<String>,
    pub cold_start_ms: Option<u32>,
    pub capabilities: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ExecuteHookInput {
    pub requested_capability: String,
    pub payload_json: serde_json::Value,
    pub observed_cold_start_ms: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExecuteHookResult {
    pub plugin_id: String,
    pub hook_point: String,
    pub allowed: bool,
    pub sla_met: bool,
    pub execution_signature_hmac: String,
    pub output_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InstalledPluginRecord {
    pub id: String,
    pub tenant_id: String,
    pub plugin_slug: String,
    pub semver: String,
    pub hook_point: String,
    pub capabilities: Vec<String>,
    pub wasm_sha256: String,
    pub manifest_signature_hmac: String,
    pub cold_start_ms: u32,
    pub sla_met: bool,
    pub memory_limit_mb: u32,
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

pub struct PluginRuntimeStore {
    env: Env<WithoutTls>,
    plugins: Database<'static, Str, SerdeJson<InstalledPluginRecord>>,
    idempotency: Database<'static, Str, SerdeJson<String>>,
    events: Database<'static, Str, SerdeJson<CloudEventEnvelope>>,
    degraded: Database<'static, Str, SerdeJson<bool>>,
}

impl PluginRuntimeStore {
    pub fn open(path: &Path) -> Result<Self, PluginRuntimeError> {
        fs::create_dir_all(path).map_err(|e| PluginRuntimeError::Storage(e.to_string()))?;
        let mut options = EnvOpenOptions::new().read_txn_without_tls();
        options.map_size(LMDB_MAP_SIZE).max_dbs(MAX_LMDB_DBS);
        // SAFETY: Environment is owned exclusively by this store instance with WithoutTls enabled.
        let env = unsafe { options.open(path) }
            .map_err(|e| PluginRuntimeError::Storage(e.to_string()))?;
        let wtxn = env.write_txn().map_err(|e| PluginRuntimeError::Storage(e.to_string()))?;
        let heed::CommitOrAbort::Commit((plugins, idempotency, events, degraded)) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, heed::Error> {
                let plugins = dbo.create_database(wtxn, Some("granola_f32_plugins"))?;
                let idempotency = dbo.create_database(wtxn, Some("granola_f32_idempotency"))?;
                let events = dbo.create_database(wtxn, Some("granola_f32_events"))?;
                let degraded = dbo.create_database(wtxn, Some("granola_f32_degraded"))?;
                Ok(heed::CommitOrAbort::<_, ()>::Commit((plugins, idempotency, events, degraded)))
            })
            .map_err(|e| PluginRuntimeError::Storage(format!("lmdb init failed: {e:?}")))?
        else {
            return Err(PluginRuntimeError::Storage("lmdb init aborted".to_string()));
        };
        Ok(Self { env, plugins, idempotency, events, degraded })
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

    fn validate_identifier(field: &str, value: &str) -> Result<(), PluginRuntimeError> {
        if value.trim().is_empty() {
            return Err(PluginRuntimeError::Validation(format!("{field} must not be empty")));
        }
        if value.contains('\0') {
            return Err(PluginRuntimeError::Validation(format!(
                "{field} must not contain null bytes"
            )));
        }
        Ok(())
    }

    fn validate_signing_secret(secret: &[u8]) -> Result<(), PluginRuntimeError> {
        if secret.is_empty() {
            return Err(PluginRuntimeError::Validation(
                "signing_secret must not be empty".to_string(),
            ));
        }
        Ok(())
    }

    fn validate_hook_point(hook_point: &str) -> Result<(), PluginRuntimeError> {
        if !ALLOWED_HOOK_POINTS.contains(&hook_point) {
            return Err(PluginRuntimeError::Validation(format!(
                "unsupported hook_point: {hook_point}"
            )));
        }
        Ok(())
    }

    fn validate_and_normalize_capabilities(
        capabilities: &[String],
    ) -> Result<Vec<String>, PluginRuntimeError> {
        if capabilities.is_empty() {
            return Err(PluginRuntimeError::Validation(
                "capabilities must not be empty".to_string(),
            ));
        }
        let mut normalized = BTreeSet::new();
        for cap in capabilities {
            if !ALLOWED_CAPABILITIES.contains(&cap.as_str()) {
                return Err(PluginRuntimeError::Validation(format!(
                    "disallowed or forbidden capability: {cap}"
                )));
            }
            normalized.insert(cap.clone());
        }
        Ok(normalized.into_iter().collect())
    }

    fn validate_and_normalize_wasm_sha256(hash: &str) -> Result<String, PluginRuntimeError> {
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(PluginRuntimeError::Validation(
                "wasm_sha256 must be a 64-character hex string".to_string(),
            ));
        }
        Ok(hash.to_ascii_lowercase())
    }

    fn validate_memory_limit_mb(memory_limit_mb: u32) -> Result<(), PluginRuntimeError> {
        if !(1..=MAX_MEMORY_LIMIT_MB).contains(&memory_limit_mb) {
            return Err(PluginRuntimeError::Validation(format!(
                "memory_limit_mb must be within 1..={MAX_MEMORY_LIMIT_MB}, got {memory_limit_mb}"
            )));
        }
        Ok(())
    }

    fn canonical_manifest_payload(record: &InstalledPluginRecord) -> String {
        let mut sorted_caps = record.capabilities.clone();
        sorted_caps.sort();
        sorted_caps.dedup();
        format!(
            "{}|{}|{}|{}|{}|{}|{}",
            record.tenant_id,
            record.plugin_slug,
            record.semver,
            record.hook_point,
            sorted_caps.join(","),
            record.wasm_sha256,
            record.memory_limit_mb,
        )
    }

    fn compute_manifest_hmac(
        record: &InstalledPluginRecord,
        signing_secret: &[u8],
    ) -> Result<String, PluginRuntimeError> {
        let mut mac = HmacSha256::new_from_slice(signing_secret)
            .map_err(|e| PluginRuntimeError::SignatureInvalid(e.to_string()))?;
        let payload = Self::canonical_manifest_payload(record);
        mac.update(payload.as_bytes());
        Ok(hex::encode(mac.finalize().into_bytes()))
    }

    fn verify_manifest_hmac(
        record: &InstalledPluginRecord,
        signing_secret: &[u8],
    ) -> Result<(), PluginRuntimeError> {
        let expected_bytes = hex::decode(&record.manifest_signature_hmac).map_err(|_| {
            PluginRuntimeError::SignatureInvalid("stored manifest HMAC is invalid hex".to_string())
        })?;
        let mut mac = HmacSha256::new_from_slice(signing_secret)
            .map_err(|e| PluginRuntimeError::SignatureInvalid(e.to_string()))?;
        let payload = Self::canonical_manifest_payload(record);
        mac.update(payload.as_bytes());
        mac.verify_slice(&expected_bytes).map_err(|_| {
            PluginRuntimeError::SignatureInvalid("manifest HMAC verification failed".to_string())
        })
    }

    fn compute_output_sha256(
        plugin_id: &str,
        hook_point: &str,
        requested_capability: &str,
        payload_json: &serde_json::Value,
        observed_cold_start_ms: u32,
    ) -> String {
        let mut hasher = Sha256::new();
        hasher.update(plugin_id.as_bytes());
        hasher.update(b"|");
        hasher.update(hook_point.as_bytes());
        hasher.update(b"|");
        hasher.update(requested_capability.as_bytes());
        hasher.update(b"|");
        hasher.update(payload_json.to_string().as_bytes());
        hasher.update(b"|");
        hasher.update(observed_cold_start_ms.to_be_bytes());
        hex::encode(hasher.finalize())
    }

    fn compute_execution_hmac(
        actor_id: &str,
        plugin: &InstalledPluginRecord,
        requested_capability: &str,
        output_sha256: &str,
        sla_met: bool,
        signing_secret: &[u8],
    ) -> Result<String, PluginRuntimeError> {
        let mut mac = HmacSha256::new_from_slice(signing_secret)
            .map_err(|e| PluginRuntimeError::SignatureInvalid(e.to_string()))?;
        let message = format!(
            "{}|{}|{}|{}|{}|{}|{}",
            plugin.tenant_id,
            actor_id,
            plugin.id,
            plugin.hook_point,
            requested_capability,
            output_sha256,
            sla_met,
        );
        mac.update(message.as_bytes());
        Ok(hex::encode(mac.finalize().into_bytes()))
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

    pub fn install_plugin(
        &self,
        tenant_id: &str,
        actor_id: &str,
        idempotency_key: Option<&str>,
        signing_secret: &[u8],
        input: CreatePluginInput,
    ) -> Result<(InstalledPluginRecord, bool), PluginRuntimeError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("actor_id", actor_id)?;
        Self::validate_signing_secret(signing_secret)?;
        Self::validate_identifier("plugin_slug", &input.plugin_slug)?;
        Self::validate_identifier("semver", &input.semver)?;
        Self::validate_hook_point(&input.hook_point)?;
        let capabilities = Self::validate_and_normalize_capabilities(&input.capabilities)?;
        let wasm_sha256 = Self::validate_and_normalize_wasm_sha256(&input.wasm_sha256)?;
        Self::validate_memory_limit_mb(input.memory_limit_mb)?;
        if let Some(key) = idempotency_key {
            Self::validate_identifier("idempotency_key", key)?;
        }

        let mut wtxn =
            self.env.write_txn().map_err(|e| PluginRuntimeError::Storage(e.to_string()))?;

        if let Some(idem_key) = idempotency_key {
            let scoped_idem = Self::tenant_key(tenant_id, idem_key);
            if let Some(existing_id) = self
                .idempotency
                .get(&wtxn, &scoped_idem)
                .map_err(|e| PluginRuntimeError::Storage(e.to_string()))?
            {
                let plugin_key = Self::tenant_key(tenant_id, &existing_id);
                if let Some(existing) = self
                    .plugins
                    .get(&wtxn, &plugin_key)
                    .map_err(|e| PluginRuntimeError::Storage(e.to_string()))?
                {
                    return Ok((existing, false));
                }
            }
        }

        let id = Uuid::new_v4().to_string();
        let now = Self::now_secs();
        let sla_met = input.cold_start_ms < COLD_START_SLA_MS_LIMIT;

        let mut record = InstalledPluginRecord {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            plugin_slug: input.plugin_slug,
            semver: input.semver,
            hook_point: input.hook_point,
            capabilities,
            wasm_sha256,
            manifest_signature_hmac: String::new(),
            cold_start_ms: input.cold_start_ms,
            sla_met,
            memory_limit_mb: input.memory_limit_mb,
            status: "active".to_string(),
            version: 1,
            created_by: actor_id.to_string(),
            updated_by: actor_id.to_string(),
            created_at: now,
            updated_at: now,
        };
        record.manifest_signature_hmac = Self::compute_manifest_hmac(&record, signing_secret)?;

        let storage_key = Self::tenant_key(tenant_id, &id);
        self.plugins
            .put(&mut wtxn, &storage_key, &record)
            .map_err(|e| PluginRuntimeError::Storage(e.to_string()))?;

        if let Some(idem_key) = idempotency_key {
            let scoped_idem = Self::tenant_key(tenant_id, idem_key);
            self.idempotency
                .put(&mut wtxn, &scoped_idem, &id)
                .map_err(|e| PluginRuntimeError::Storage(e.to_string()))?;
        }

        let event = Self::build_event(
            tenant_id,
            actor_id,
            &id,
            "plugin.installed",
            now,
            serde_json::json!({
                "plugin_id": record.id,
                "plugin_slug": record.plugin_slug,
                "semver": record.semver,
                "hook_point": record.hook_point,
                "capabilities": record.capabilities,
                "wasm_sha256": record.wasm_sha256,
                "manifest_signature_hmac": record.manifest_signature_hmac,
                "cold_start_ms": record.cold_start_ms,
                "sla_met": record.sla_met,
                "memory_limit_mb": record.memory_limit_mb,
                "status": record.status,
                "version": record.version,
                "table": TABLE_NAME,
            }),
        );
        let event_key = Self::tenant_key(tenant_id, &event.id);
        self.events
            .put(&mut wtxn, &event_key, &event)
            .map_err(|e| PluginRuntimeError::Storage(e.to_string()))?;

        wtxn.commit().map_err(|e| PluginRuntimeError::Storage(e.to_string()))?;
        Ok((record, true))
    }

    pub fn get_plugin(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<InstalledPluginRecord, PluginRuntimeError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("id", id)?;

        let rtxn = self.env.read_txn().map_err(|e| PluginRuntimeError::Storage(e.to_string()))?;
        let key = Self::tenant_key(tenant_id, id);
        self.plugins
            .get(&rtxn, &key)
            .map_err(|e| PluginRuntimeError::Storage(e.to_string()))?
            .ok_or_else(|| PluginRuntimeError::NotFound(id.to_string()))
    }

    pub fn list_plugins(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<InstalledPluginRecord>, PluginRuntimeError> {
        Self::validate_identifier("tenant_id", tenant_id)?;

        let rtxn = self.env.read_txn().map_err(|e| PluginRuntimeError::Storage(e.to_string()))?;
        let prefix = Self::tenant_prefix(tenant_id);
        let mut results = Vec::new();
        for item in self
            .plugins
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| PluginRuntimeError::Storage(e.to_string()))?
        {
            let (_, record) = item.map_err(|e| PluginRuntimeError::Storage(e.to_string()))?;
            results.push(record);
        }
        Ok(results)
    }

    pub fn update_plugin(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        signing_secret: &[u8],
        input: UpdatePluginInput,
    ) -> Result<InstalledPluginRecord, PluginRuntimeError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("actor_id", actor_id)?;
        Self::validate_identifier("id", id)?;
        Self::validate_signing_secret(signing_secret)?;
        if let Some(ref status) = input.status {
            Self::validate_identifier("status", status)?;
        }
        let validated_capabilities = match input.capabilities {
            Some(ref caps) => Some(Self::validate_and_normalize_capabilities(caps)?),
            None => None,
        };

        let mut wtxn =
            self.env.write_txn().map_err(|e| PluginRuntimeError::Storage(e.to_string()))?;
        let key = Self::tenant_key(tenant_id, id);
        let mut record = self
            .plugins
            .get(&wtxn, &key)
            .map_err(|e| PluginRuntimeError::Storage(e.to_string()))?
            .ok_or_else(|| PluginRuntimeError::NotFound(id.to_string()))?;

        if record.version != input.expected_version {
            return Err(PluginRuntimeError::VersionConflict {
                expected: input.expected_version,
                actual: record.version,
            });
        }

        if let Some(status) = input.status {
            record.status = status;
        }
        if let Some(cold_start_ms) = input.cold_start_ms {
            record.cold_start_ms = cold_start_ms;
            record.sla_met = cold_start_ms < COLD_START_SLA_MS_LIMIT;
        }
        if let Some(capabilities) = validated_capabilities {
            record.capabilities = capabilities;
            record.manifest_signature_hmac = Self::compute_manifest_hmac(&record, signing_secret)?;
        }

        let now = Self::now_secs();
        record.version += 1;
        record.updated_at = now;
        record.updated_by = actor_id.to_string();

        self.plugins
            .put(&mut wtxn, &key, &record)
            .map_err(|e| PluginRuntimeError::Storage(e.to_string()))?;

        let event = Self::build_event(
            tenant_id,
            actor_id,
            id,
            "plugin.updated",
            now,
            serde_json::json!({
                "plugin_id": record.id,
                "status": record.status,
                "capabilities": record.capabilities,
                "manifest_signature_hmac": record.manifest_signature_hmac,
                "cold_start_ms": record.cold_start_ms,
                "sla_met": record.sla_met,
                "version": record.version,
                "table": TABLE_NAME,
            }),
        );
        let event_key = Self::tenant_key(tenant_id, &event.id);
        self.events
            .put(&mut wtxn, &event_key, &event)
            .map_err(|e| PluginRuntimeError::Storage(e.to_string()))?;

        wtxn.commit().map_err(|e| PluginRuntimeError::Storage(e.to_string()))?;
        Ok(record)
    }

    pub fn delete_plugin(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
    ) -> Result<(), PluginRuntimeError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("actor_id", actor_id)?;
        Self::validate_identifier("id", id)?;

        let mut wtxn =
            self.env.write_txn().map_err(|e| PluginRuntimeError::Storage(e.to_string()))?;
        let key = Self::tenant_key(tenant_id, id);
        let existing = self
            .plugins
            .get(&wtxn, &key)
            .map_err(|e| PluginRuntimeError::Storage(e.to_string()))?
            .ok_or_else(|| PluginRuntimeError::NotFound(id.to_string()))?;

        self.plugins
            .delete(&mut wtxn, &key)
            .map_err(|e| PluginRuntimeError::Storage(e.to_string()))?;

        let prefix = Self::tenant_prefix(tenant_id);
        let mut stale_idem_keys = Vec::new();
        for item in self
            .idempotency
            .prefix_iter(&wtxn, &prefix)
            .map_err(|e| PluginRuntimeError::Storage(e.to_string()))?
        {
            let (idem_key, target_id) =
                item.map_err(|e| PluginRuntimeError::Storage(e.to_string()))?;
            if target_id == id {
                stale_idem_keys.push(idem_key.to_string());
            }
        }
        for stale_key in stale_idem_keys {
            self.idempotency
                .delete(&mut wtxn, &stale_key)
                .map_err(|e| PluginRuntimeError::Storage(e.to_string()))?;
        }

        let now = Self::now_secs();
        let event = Self::build_event(
            tenant_id,
            actor_id,
            id,
            "plugin.deleted",
            now,
            serde_json::json!({
                "plugin_id": existing.id,
                "plugin_slug": existing.plugin_slug,
                "version": existing.version,
                "table": TABLE_NAME,
            }),
        );
        let event_key = Self::tenant_key(tenant_id, &event.id);
        self.events
            .put(&mut wtxn, &event_key, &event)
            .map_err(|e| PluginRuntimeError::Storage(e.to_string()))?;

        wtxn.commit().map_err(|e| PluginRuntimeError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn execute_hook(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        signing_secret: &[u8],
        input: ExecuteHookInput,
    ) -> Result<ExecuteHookResult, PluginRuntimeError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("actor_id", actor_id)?;
        Self::validate_identifier("id", id)?;
        Self::validate_signing_secret(signing_secret)?;
        Self::validate_identifier("requested_capability", &input.requested_capability)?;

        let mut wtxn =
            self.env.write_txn().map_err(|e| PluginRuntimeError::Storage(e.to_string()))?;
        let key = Self::tenant_key(tenant_id, id);
        let plugin = self
            .plugins
            .get(&wtxn, &key)
            .map_err(|e| PluginRuntimeError::Storage(e.to_string()))?
            .ok_or_else(|| PluginRuntimeError::NotFound(id.to_string()))?;

        Self::verify_manifest_hmac(&plugin, signing_secret)?;

        let now = Self::now_secs();
        let capability_declared = ALLOWED_CAPABILITIES
            .contains(&input.requested_capability.as_str())
            && plugin.capabilities.iter().any(|c| c == &input.requested_capability);

        if !capability_declared {
            let denied_event = Self::build_event(
                tenant_id,
                actor_id,
                id,
                "hook.denied",
                now,
                serde_json::json!({
                    "plugin_id": plugin.id,
                    "hook_point": plugin.hook_point,
                    "requested_capability": input.requested_capability,
                    "allowed": false,
                    "table": TABLE_NAME,
                }),
            );
            let event_key = Self::tenant_key(tenant_id, &denied_event.id);
            self.events
                .put(&mut wtxn, &event_key, &denied_event)
                .map_err(|e| PluginRuntimeError::Storage(e.to_string()))?;
            wtxn.commit().map_err(|e| PluginRuntimeError::Storage(e.to_string()))?;

            return Err(PluginRuntimeError::CapabilityDenied {
                plugin_id: plugin.id,
                capability: input.requested_capability,
            });
        }

        let sla_met = input.observed_cold_start_ms < COLD_START_SLA_MS_LIMIT;
        let output_sha256 = Self::compute_output_sha256(
            &plugin.id,
            &plugin.hook_point,
            &input.requested_capability,
            &input.payload_json,
            input.observed_cold_start_ms,
        );
        let execution_signature_hmac = Self::compute_execution_hmac(
            actor_id,
            &plugin,
            &input.requested_capability,
            &output_sha256,
            sla_met,
            signing_secret,
        )?;

        let event = Self::build_event(
            tenant_id,
            actor_id,
            id,
            "hook.executed",
            now,
            serde_json::json!({
                "plugin_id": plugin.id,
                "hook_point": plugin.hook_point,
                "requested_capability": input.requested_capability,
                "observed_cold_start_ms": input.observed_cold_start_ms,
                "allowed": true,
                "sla_met": sla_met,
                "output_sha256": output_sha256,
                "execution_signature_hmac": execution_signature_hmac,
                "table": TABLE_NAME,
            }),
        );
        let event_key = Self::tenant_key(tenant_id, &event.id);
        self.events
            .put(&mut wtxn, &event_key, &event)
            .map_err(|e| PluginRuntimeError::Storage(e.to_string()))?;

        wtxn.commit().map_err(|e| PluginRuntimeError::Storage(e.to_string()))?;

        Ok(ExecuteHookResult {
            plugin_id: plugin.id,
            hook_point: plugin.hook_point,
            allowed: true,
            sla_met,
            execution_signature_hmac,
            output_sha256,
        })
    }

    pub fn set_degraded_mode(
        &self,
        tenant_id: &str,
        actor_id: &str,
        enabled: bool,
    ) -> Result<bool, PluginRuntimeError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("actor_id", actor_id)?;

        let mut wtxn =
            self.env.write_txn().map_err(|e| PluginRuntimeError::Storage(e.to_string()))?;
        let key = Self::tenant_key(tenant_id, "mode");
        self.degraded
            .put(&mut wtxn, &key, &enabled)
            .map_err(|e| PluginRuntimeError::Storage(e.to_string()))?;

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
            .map_err(|e| PluginRuntimeError::Storage(e.to_string()))?;

        wtxn.commit().map_err(|e| PluginRuntimeError::Storage(e.to_string()))?;
        Ok(enabled)
    }

    pub fn is_degraded(&self, tenant_id: &str) -> Result<bool, PluginRuntimeError> {
        Self::validate_identifier("tenant_id", tenant_id)?;

        let rtxn = self.env.read_txn().map_err(|e| PluginRuntimeError::Storage(e.to_string()))?;
        let key = Self::tenant_key(tenant_id, "mode");
        Ok(self
            .degraded
            .get(&rtxn, &key)
            .map_err(|e| PluginRuntimeError::Storage(e.to_string()))?
            .unwrap_or(false))
    }

    pub fn list_events(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<CloudEventEnvelope>, PluginRuntimeError> {
        Self::validate_identifier("tenant_id", tenant_id)?;

        let rtxn = self.env.read_txn().map_err(|e| PluginRuntimeError::Storage(e.to_string()))?;
        let prefix = Self::tenant_prefix(tenant_id);
        let mut results = Vec::new();
        for item in self
            .events
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| PluginRuntimeError::Storage(e.to_string()))?
        {
            let (_, event) = item.map_err(|e| PluginRuntimeError::Storage(e.to_string()))?;
            results.push(event);
        }
        Ok(results)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    const TEST_SECRET: &[u8] = b"granola-r24-f32-signing-secret";
    const SAMPLE_SHA256: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn sample_input(
        hook_point: &str,
        capabilities: Vec<&str>,
        cold_start_ms: u32,
    ) -> CreatePluginInput {
        CreatePluginInput {
            plugin_slug: "snippet-formatter".to_string(),
            semver: "1.2.3".to_string(),
            hook_point: hook_point.to_string(),
            capabilities: capabilities.into_iter().map(str::to_string).collect(),
            wasm_sha256: SAMPLE_SHA256.to_ascii_uppercase(),
            cold_start_ms,
            memory_limit_mb: 64,
        }
    }

    #[test]
    fn crud_lifecycle_works() {
        let dir = tempdir().expect("tempdir");
        let store = PluginRuntimeStore::open(dir.path()).expect("open");

        let (installed, created) = store
            .install_plugin(
                "tenant-a",
                "actor-1",
                None,
                TEST_SECRET,
                sample_input("post_search", vec!["format_snippet", "read_docs"], 12),
            )
            .expect("install");
        assert!(created);
        assert_eq!(installed.version, 1);
        assert_eq!(installed.status, "active");
        assert_eq!(installed.wasm_sha256, SAMPLE_SHA256);
        assert!(installed.sla_met);
        assert_eq!(installed.manifest_signature_hmac.len(), 64);
        assert_eq!(installed.capabilities, vec!["format_snippet", "read_docs"]);

        let fetched = store.get_plugin("tenant-a", &installed.id).expect("get");
        assert_eq!(fetched, installed);

        let listed = store.list_plugins("tenant-a").expect("list");
        assert_eq!(listed.len(), 1);

        let updated = store
            .update_plugin(
                "tenant-a",
                "actor-2",
                &installed.id,
                TEST_SECRET,
                UpdatePluginInput {
                    expected_version: 1,
                    status: Some("disabled".to_string()),
                    cold_start_ms: Some(25),
                    capabilities: Some(vec!["emit_metric".to_string()]),
                },
            )
            .expect("update");
        assert_eq!(updated.version, 2);
        assert_eq!(updated.status, "disabled");
        assert!(!updated.sla_met);
        assert_eq!(updated.capabilities, vec!["emit_metric"]);
        assert_eq!(updated.updated_by, "actor-2");
        assert_ne!(updated.manifest_signature_hmac, installed.manifest_signature_hmac);

        store.delete_plugin("tenant-a", "actor-2", &installed.id).expect("delete");
        assert!(matches!(
            store.get_plugin("tenant-a", &installed.id),
            Err(PluginRuntimeError::NotFound(_))
        ));
    }

    #[test]
    fn forbidden_and_unknown_capabilities_rejected() {
        let dir = tempdir().expect("tempdir");
        let store = PluginRuntimeStore::open(dir.path()).expect("open");

        for bad_cap in ["fs_root", "raw_socket", "env_secrets", "unknown_cap"] {
            let err = store.install_plugin(
                "tenant-a",
                "actor-1",
                None,
                TEST_SECRET,
                sample_input("pre_index", vec![bad_cap], 10),
            );
            assert!(
                matches!(err, Err(PluginRuntimeError::Validation(_))),
                "expected Validation error for {bad_cap}"
            );
        }

        let err_empty = store.install_plugin(
            "tenant-a",
            "actor-1",
            None,
            TEST_SECRET,
            sample_input("pre_index", vec![], 10),
        );
        assert!(matches!(err_empty, Err(PluginRuntimeError::Validation(_))));
    }

    #[test]
    fn invalid_hook_point_sha256_and_memory_limit_rejected() {
        let dir = tempdir().expect("tempdir");
        let store = PluginRuntimeStore::open(dir.path()).expect("open");

        let bad_hook = sample_input("post_delete", vec!["read_docs"], 10);
        assert!(matches!(
            store.install_plugin("t1", "a1", None, TEST_SECRET, bad_hook),
            Err(PluginRuntimeError::Validation(_))
        ));

        let mut bad_sha = sample_input("on_ingest", vec!["read_docs"], 10);
        bad_sha.wasm_sha256 = "not-a-sha256".to_string();
        assert!(matches!(
            store.install_plugin("t1", "a1", None, TEST_SECRET, bad_sha),
            Err(PluginRuntimeError::Validation(_))
        ));

        let mut bad_mem_zero = sample_input("on_webhook", vec!["webhook_egress_allowlisted"], 10);
        bad_mem_zero.memory_limit_mb = 0;
        assert!(matches!(
            store.install_plugin("t1", "a1", None, TEST_SECRET, bad_mem_zero),
            Err(PluginRuntimeError::Validation(_))
        ));

        let mut bad_mem_high = sample_input("on_webhook", vec!["webhook_egress_allowlisted"], 10);
        bad_mem_high.memory_limit_mb = 257;
        assert!(matches!(
            store.install_plugin("t1", "a1", None, TEST_SECRET, bad_mem_high),
            Err(PluginRuntimeError::Validation(_))
        ));
    }

    #[test]
    fn undeclared_capability_execution_denied() {
        let dir = tempdir().expect("tempdir");
        let store = PluginRuntimeStore::open(dir.path()).expect("open");

        let (plugin, _) = store
            .install_plugin(
                "tenant-a",
                "actor-1",
                None,
                TEST_SECRET,
                sample_input("pre_index", vec!["read_docs"], 8),
            )
            .expect("install");

        let err = store.execute_hook(
            "tenant-a",
            "actor-2",
            &plugin.id,
            TEST_SECRET,
            ExecuteHookInput {
                requested_capability: "webhook_egress_allowlisted".to_string(),
                payload_json: serde_json::json!({"url": "https://example.invalid"}),
                observed_cold_start_ms: 9,
            },
        );
        assert!(matches!(err, Err(PluginRuntimeError::CapabilityDenied { .. })));

        let events = store.list_events("tenant-a").expect("events");
        assert!(events.iter().any(|e| e.action == "hook.denied"));
    }

    #[test]
    fn cold_start_sla_under_20ms_tracked() {
        let dir = tempdir().expect("tempdir");
        let store = PluginRuntimeStore::open(dir.path()).expect("open");

        let (plugin, _) = store
            .install_plugin(
                "tenant-a",
                "actor-1",
                None,
                TEST_SECRET,
                sample_input("post_search", vec!["transform_query"], 19),
            )
            .expect("install");
        assert!(plugin.sla_met);

        let fast = store
            .execute_hook(
                "tenant-a",
                "actor-1",
                &plugin.id,
                TEST_SECRET,
                ExecuteHookInput {
                    requested_capability: "transform_query".to_string(),
                    payload_json: serde_json::json!({"q": "rust"}),
                    observed_cold_start_ms: 19,
                },
            )
            .expect("fast hook");
        assert!(fast.allowed);
        assert!(fast.sla_met);
        assert_eq!(fast.output_sha256.len(), 64);
        assert_eq!(fast.execution_signature_hmac.len(), 64);

        let slow = store
            .execute_hook(
                "tenant-a",
                "actor-1",
                &plugin.id,
                TEST_SECRET,
                ExecuteHookInput {
                    requested_capability: "transform_query".to_string(),
                    payload_json: serde_json::json!({"q": "rust"}),
                    observed_cold_start_ms: 20,
                },
            )
            .expect("slow hook");
        assert!(slow.allowed);
        assert!(!slow.sla_met);
    }

    #[test]
    fn hmac_verification_detects_wrong_secret_and_tampering() {
        let dir = tempdir().expect("tempdir");
        let store = PluginRuntimeStore::open(dir.path()).expect("open");

        let (plugin, _) = store
            .install_plugin(
                "tenant-a",
                "actor-1",
                None,
                TEST_SECRET,
                sample_input("on_ingest", vec!["emit_metric"], 5),
            )
            .expect("install");

        let wrong_secret = store.execute_hook(
            "tenant-a",
            "actor-1",
            &plugin.id,
            b"wrong-secret",
            ExecuteHookInput {
                requested_capability: "emit_metric".to_string(),
                payload_json: serde_json::json!({"count": 1}),
                observed_cold_start_ms: 5,
            },
        );
        assert!(matches!(wrong_secret, Err(PluginRuntimeError::SignatureInvalid(_))));

        // Simulate in-storage manifest tampering.
        let mut wtxn = store.env.write_txn().expect("wtxn");
        let key = PluginRuntimeStore::tenant_key("tenant-a", &plugin.id);
        let mut tampered = plugin.clone();
        tampered.capabilities.push("read_docs".to_string());
        store.plugins.put(&mut wtxn, &key, &tampered).expect("put tampered");
        wtxn.commit().expect("commit tampered");

        let tampered_exec = store.execute_hook(
            "tenant-a",
            "actor-1",
            &plugin.id,
            TEST_SECRET,
            ExecuteHookInput {
                requested_capability: "read_docs".to_string(),
                payload_json: serde_json::json!({}),
                observed_cold_start_ms: 5,
            },
        );
        assert!(matches!(tampered_exec, Err(PluginRuntimeError::SignatureInvalid(_))));
    }

    #[test]
    fn idempotency_key_deduplicates_within_tenant_only() {
        let dir = tempdir().expect("tempdir");
        let store = PluginRuntimeStore::open(dir.path()).expect("open");

        let (first, created_first) = store
            .install_plugin(
                "tenant-a",
                "actor-1",
                Some("idem-001"),
                TEST_SECRET,
                sample_input("pre_index", vec!["read_docs"], 10),
            )
            .expect("first install");
        let (second, created_second) = store
            .install_plugin(
                "tenant-a",
                "actor-1",
                Some("idem-001"),
                TEST_SECRET,
                sample_input("post_search", vec!["format_snippet"], 15),
            )
            .expect("second install");
        assert!(created_first);
        assert!(!created_second);
        assert_eq!(first.id, second.id);

        let (other_tenant, created_other) = store
            .install_plugin(
                "tenant-b",
                "actor-2",
                Some("idem-001"),
                TEST_SECRET,
                sample_input("post_search", vec!["format_snippet"], 15),
            )
            .expect("other tenant install");
        assert!(created_other);
        assert_ne!(first.id, other_tenant.id);
    }

    #[test]
    fn optimistic_locking_rejects_stale_version() {
        let dir = tempdir().expect("tempdir");
        let store = PluginRuntimeStore::open(dir.path()).expect("open");

        let (plugin, _) = store
            .install_plugin(
                "tenant-a",
                "actor-1",
                None,
                TEST_SECRET,
                sample_input("post_search", vec!["read_docs"], 11),
            )
            .expect("install");

        let v2 = store
            .update_plugin(
                "tenant-a",
                "actor-1",
                &plugin.id,
                TEST_SECRET,
                UpdatePluginInput {
                    expected_version: 1,
                    status: Some("quarantined".to_string()),
                    cold_start_ms: None,
                    capabilities: None,
                },
            )
            .expect("update v2");
        assert_eq!(v2.version, 2);

        let conflict = store.update_plugin(
            "tenant-a",
            "actor-2",
            &plugin.id,
            TEST_SECRET,
            UpdatePluginInput {
                expected_version: 1,
                status: Some("active".to_string()),
                cold_start_ms: None,
                capabilities: None,
            },
        );
        assert!(matches!(
            conflict,
            Err(PluginRuntimeError::VersionConflict { expected: 1, actual: 2 })
        ));
    }

    #[test]
    fn cross_tenant_isolation_blocks_access_and_listing() {
        let dir = tempdir().expect("tempdir");
        let store = PluginRuntimeStore::open(dir.path()).expect("open");

        let (plugin_a, _) = store
            .install_plugin(
                "tenant-a",
                "actor-a",
                None,
                TEST_SECRET,
                sample_input("pre_index", vec!["read_docs"], 7),
            )
            .expect("install a");

        assert!(matches!(
            store.get_plugin("tenant-b", &plugin_a.id),
            Err(PluginRuntimeError::NotFound(_))
        ));
        assert!(store.list_plugins("tenant-b").expect("list b").is_empty());
        assert!(matches!(
            store.delete_plugin("tenant-b", "actor-b", &plugin_a.id),
            Err(PluginRuntimeError::NotFound(_))
        ));
        assert!(matches!(
            store.execute_hook(
                "tenant-b",
                "actor-b",
                &plugin_a.id,
                TEST_SECRET,
                ExecuteHookInput {
                    requested_capability: "read_docs".to_string(),
                    payload_json: serde_json::json!({}),
                    observed_cold_start_ms: 5,
                },
            ),
            Err(PluginRuntimeError::NotFound(_))
        ));
    }

    #[test]
    fn cascading_delete_clears_idempotency_without_resurrection_and_preserves_events() {
        let dir = tempdir().expect("tempdir");
        let store = PluginRuntimeStore::open(dir.path()).expect("open");

        let (plugin, created) = store
            .install_plugin(
                "tenant-a",
                "actor-1",
                Some("idem-cascade"),
                TEST_SECRET,
                sample_input("on_webhook", vec!["webhook_egress_allowlisted"], 14),
            )
            .expect("install");
        assert!(created);

        store.delete_plugin("tenant-a", "actor-1", &plugin.id).expect("delete");
        assert!(matches!(
            store.get_plugin("tenant-a", &plugin.id),
            Err(PluginRuntimeError::NotFound(_))
        ));

        let (reinstalled, recreated) = store
            .install_plugin(
                "tenant-a",
                "actor-1",
                Some("idem-cascade"),
                TEST_SECRET,
                sample_input("on_webhook", vec!["webhook_egress_allowlisted"], 10),
            )
            .expect("reinstall");
        assert!(recreated);
        assert_ne!(reinstalled.id, plugin.id);

        let events = store.list_events("tenant-a").expect("events");
        assert_eq!(events.len(), 3);
        let actions: Vec<&str> = events.iter().map(|e| e.action.as_str()).collect();
        assert!(actions.contains(&"plugin.installed"));
        assert!(actions.contains(&"plugin.deleted"));
        assert!(events.iter().all(|e| e.event_type == CLOUDEVENT_TYPE));
        assert!(events.iter().all(|e| e.contract_id == CONTRACT_ID));
    }

    #[test]
    fn degraded_mode_is_per_tenant_and_persists_across_reopen() {
        let dir = tempdir().expect("tempdir");
        let plugin_id;
        {
            let store = PluginRuntimeStore::open(dir.path()).expect("open 1");
            assert!(!store.is_degraded("tenant-a").expect("default a"));
            assert!(!store.is_degraded("tenant-b").expect("default b"));

            let (plugin, _) = store
                .install_plugin(
                    "tenant-a",
                    "actor-1",
                    None,
                    TEST_SECRET,
                    sample_input("post_search", vec!["format_snippet"], 6),
                )
                .expect("install");
            plugin_id = plugin.id;

            let enabled =
                store.set_degraded_mode("tenant-a", "ops-1", true).expect("set degraded true");
            assert!(enabled);
            assert!(store.is_degraded("tenant-a").expect("degraded a"));
            assert!(!store.is_degraded("tenant-b").expect("degraded b"));
        }

        let reopened = PluginRuntimeStore::open(dir.path()).expect("open 2");
        assert!(reopened.is_degraded("tenant-a").expect("reopened degraded a"));
        assert!(!reopened.is_degraded("tenant-b").expect("reopened degraded b"));
        assert_eq!(reopened.get_plugin("tenant-a", &plugin_id).expect("get plugin").id, plugin_id);
        assert_eq!(reopened.list_events("tenant-a").expect("events").len(), 2);
    }
}
