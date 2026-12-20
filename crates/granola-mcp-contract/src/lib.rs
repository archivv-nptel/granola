//! Granola R24-F12: Typed MCP Server & Tool-Schema Contract (`OWN-20`).
//!
//! Provides a tenant-isolated, ACID LMDB-backed MCP tool-schema contract store and invocation
//! gateway implementing `contracts.mcp.gateway.v1`:
//! - HMAC-SHA256 capability token issuance and constant-time verification
//! - Strict JSON-Schema parameter validation (`string`, `number`, `boolean`, `object`, `array`)
//! - Human-in-the-loop approval state machine (`pending` -> `approved` | `rejected`)
//! - Optimistic locking (`expected_version` -> `VersionConflict`), `Idempotency-Key` deduplication,
//!   cascading delete without resurrection, immutable audit log survival, CloudEvents 1.0 envelopes,
//!   SHA-256 audit checksums, and per-tenant `[SES-2]` degraded-mode fallback.

#![deny(clippy::todo)]

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use heed::types::{SerdeJson, Str};
use heed::{CommitOrAbort, Database, Env, EnvOpenOptions, WithoutTls};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub const EVENT_TYPE_F12: &str = "com.strataiq.r24.typed_mcp_server_tool_schema_contract.v1";
pub const CLOUDEVENT_SOURCE: &str = "urn:granola:mcp-contract:f12";
pub const CONTRACT_SCHEMA_VERSION: &str = "contracts.mcp.gateway.v1";

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Error)]
pub enum McpContractError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("mcp contract not found: {0}")]
    NotFound(String),
    #[error("unauthorized: {0}")]
    Unauthorized(String),
    #[error("forbidden: {0}")]
    Forbidden(String),
    #[error("optimistic lock conflict: expected version {expected}, actual version {actual}")]
    VersionConflict { expected: u64, actual: u64 },
    #[error("storage error: {0}")]
    Storage(String),
}

impl From<heed::Error> for McpContractError {
    fn from(err: heed::Error) -> Self {
        Self::Storage(err.to_string())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CloudEventEnvelope {
    pub specversion: String,
    pub id: String,
    pub source: String,
    pub event_type: String,
    pub subject: String,
    pub time_epoch_ms: u64,
    pub datacontenttype: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct McpToolInvocationRecord {
    pub id: String,
    pub tenant_id: String,
    pub idempotency_key: String,
    pub version: u64,
    pub status: String,
    pub tool_name: String,
    pub schema_version: String,
    pub required_fields: Vec<String>,
    pub field_types: BTreeMap<String, String>,
    pub requires_approval: bool,
    pub approval_state: String,
    pub approver_id: Option<String>,
    pub invocation_count: u64,
    pub degraded_mode: bool,
    pub payload_json: serde_json::Value,
    pub cloudevent: CloudEventEnvelope,
    pub audit_checksum: String,
    pub created_at_epoch_ms: u64,
    pub updated_at_epoch_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct McpAuditEntry {
    pub entry_id: String,
    pub tenant_id: String,
    pub record_id: String,
    pub action: String,
    pub version: u64,
    pub status: String,
    pub approval_state: String,
    pub actor_id: Option<String>,
    pub detail: String,
    pub record_checksum: String,
    pub entry_checksum: String,
    pub recorded_at_epoch_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateMcpContractRequest {
    pub tool_name: String,
    pub required_fields: Vec<String>,
    pub field_types: BTreeMap<String, String>,
    pub requires_approval: bool,
    pub payload_json: serde_json::Value,
    #[serde(default)]
    pub simulate_degraded: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateMcpContractRequest {
    pub expected_version: u64,
    pub status: Option<String>,
    pub required_fields: Option<Vec<String>>,
    pub field_types: Option<BTreeMap<String, String>>,
    pub requires_approval: Option<bool>,
    pub payload_json: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InvokeMcpContractRequest {
    pub arguments: serde_json::Value,
    pub capability_token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct InvokeMcpContractResponse {
    pub record: McpToolInvocationRecord,
    pub validated_arguments: serde_json::Value,
    pub degraded_fallback: bool,
    pub cloudevent: CloudEventEnvelope,
    pub audit_checksum: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalDecisionRequest {
    pub expected_version: u64,
    pub decision: String,
    pub approver_id: String,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CapabilityTokenClaims {
    tenant_id: String,
    tool_name: String,
    exp_epoch_secs: u64,
}

/// Issues a signed capability token binding `tenant_id`, `tool_name`, and `exp_epoch_secs`
/// with an HMAC-SHA256 authentication tag (`<hex_payload>.<hex_hmac_sha256>`).
pub fn issue_capability_token(
    signing_secret: &[u8],
    tenant_id: &str,
    tool_name: &str,
    exp_epoch_secs: u64,
) -> String {
    let claims = CapabilityTokenClaims {
        tenant_id: tenant_id.to_string(),
        tool_name: tool_name.to_string(),
        exp_epoch_secs,
    };
    let payload_bytes = serde_json::to_vec(&claims).unwrap_or_default();
    let mut mac = HmacSha256::new_from_slice(signing_secret)
        .expect("HMAC-SHA256 accepts signing keys of any length");
    mac.update(&payload_bytes);
    let tag = mac.finalize().into_bytes();
    format!("{}.{}", hex::encode(&payload_bytes), hex::encode(tag))
}

/// Verifies a capability token using constant-time HMAC-SHA256 tag verification, expiration check,
/// and strict tenant + tool binding.
pub fn verify_capability_token(
    signing_secret: &[u8],
    token: &str,
    expected_tenant: &str,
    expected_tool: &str,
    now_epoch_secs: u64,
) -> Result<(), McpContractError> {
    if signing_secret.is_empty() {
        return Err(McpContractError::Unauthorized("signing secret must not be empty".to_string()));
    }

    let mut parts = token.split('.');
    let Some(payload_hex) = parts.next() else {
        return Err(McpContractError::Unauthorized("malformed capability token".to_string()));
    };
    let Some(tag_hex) = parts.next() else {
        return Err(McpContractError::Unauthorized("malformed capability token".to_string()));
    };
    if parts.next().is_some() || payload_hex.is_empty() || tag_hex.is_empty() {
        return Err(McpContractError::Unauthorized("malformed capability token".to_string()));
    }

    let payload_bytes = hex::decode(payload_hex).map_err(|_| {
        McpContractError::Unauthorized("malformed capability token payload encoding".to_string())
    })?;
    let tag_bytes = hex::decode(tag_hex).map_err(|_| {
        McpContractError::Unauthorized("malformed capability token signature encoding".to_string())
    })?;

    let mut mac = HmacSha256::new_from_slice(signing_secret)
        .map_err(|e| McpContractError::Unauthorized(format!("invalid signing secret: {e}")))?;
    mac.update(&payload_bytes);
    mac.verify_slice(&tag_bytes).map_err(|_| {
        McpContractError::Unauthorized("invalid capability token signature".to_string())
    })?;

    let claims: CapabilityTokenClaims = serde_json::from_slice(&payload_bytes).map_err(|_| {
        McpContractError::Unauthorized("malformed capability token claims".to_string())
    })?;

    if claims.exp_epoch_secs <= now_epoch_secs {
        return Err(McpContractError::Unauthorized("capability token expired".to_string()));
    }
    if claims.tenant_id != expected_tenant {
        return Err(McpContractError::Forbidden("capability token tenant mismatch".to_string()));
    }
    if claims.tool_name != expected_tool {
        return Err(McpContractError::Forbidden("capability token tool mismatch".to_string()));
    }

    Ok(())
}

/// Strictly validates tool invocation arguments against `required_fields` and `field_types`.
pub fn validate_tool_arguments(
    required_fields: &[String],
    field_types: &BTreeMap<String, String>,
    arguments: &serde_json::Value,
) -> Result<(), McpContractError> {
    let Some(obj) = arguments.as_object() else {
        return Err(McpContractError::Validation("arguments must be a JSON object".to_string()));
    };

    for field in required_fields {
        let Some(value) = obj.get(field) else {
            return Err(McpContractError::Validation(format!("missing required field '{field}'")));
        };
        let Some(expected_type) = field_types.get(field) else {
            return Err(McpContractError::Validation(format!(
                "required field '{field}' is missing a declared type in field_types"
            )));
        };
        if !value_matches_type(value, expected_type) {
            return Err(McpContractError::Validation(format!(
                "field '{field}' expected type '{expected_type}'"
            )));
        }
    }

    for (field, value) in obj {
        if let Some(expected_type) = field_types.get(field) {
            if !value_matches_type(value, expected_type) {
                return Err(McpContractError::Validation(format!(
                    "field '{field}' expected type '{expected_type}'"
                )));
            }
        }
    }

    Ok(())
}

#[derive(Clone)]
pub struct McpContractStore {
    env: Env<WithoutTls>,
    records: Database<'static, Str, SerdeJson<McpToolInvocationRecord>>,
    idempotency: Database<'static, Str, Str>,
    audit_log: Database<'static, Str, SerdeJson<McpAuditEntry>>,
    degraded_tenants: Database<'static, Str, SerdeJson<bool>>,
}

impl McpContractStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, McpContractError> {
        let dir = path.as_ref();
        fs::create_dir_all(dir)
            .map_err(|e| McpContractError::Storage(format!("create_dir_all failed: {e}")))?;

        let options = EnvOpenOptions::new();
        let mut options = options.read_txn_without_tls();
        options.map_size(64 * 1024 * 1024);
        options.max_dbs(8);

        // SAFETY: `EnvOpenOptions::open` requires that no other process opens the same LMDB
        // environment with incompatible flags. Each store directory is owned exclusively by this
        // process with fixed WithoutTls flags, map size, and max_dbs.
        let env = unsafe {
            options
                .open(dir)
                .map_err(|e| McpContractError::Storage(format!("lmdb open failed: {e}")))?
        };

        let wtxn = env
            .write_txn()
            .map_err(|e| McpContractError::Storage(format!("write_txn failed: {e}")))?;
        let (records, idempotency, audit_log, degraded_tenants) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, McpContractError> {
                let records =
                    dbo.create_database(wtxn, Some("granola_mcp_tool_invocations_f12")).map_err(
                        |e| McpContractError::Storage(format!("create records db failed: {e}")),
                    )?;
                let idempotency =
                    dbo.create_database(wtxn, Some("granola_mcp_idempotency_f12")).map_err(
                        |e| McpContractError::Storage(format!("create idempotency db failed: {e}")),
                    )?;
                let audit_log =
                    dbo.create_database(wtxn, Some("granola_mcp_audit_log_f12")).map_err(|e| {
                        McpContractError::Storage(format!("create audit_log db failed: {e}"))
                    })?;
                let degraded_tenants =
                    dbo.create_database(wtxn, Some("granola_mcp_degraded_f12")).map_err(|e| {
                        McpContractError::Storage(format!("create degraded db failed: {e}"))
                    })?;
                Ok(CommitOrAbort::<_, ()>::Commit((
                    records,
                    idempotency,
                    audit_log,
                    degraded_tenants,
                )))
            })
            .map_err(|e| McpContractError::Storage(format!("create dbs failed: {e}")))?
            .unwrap_commit();

        Ok(Self { env, records, idempotency, audit_log, degraded_tenants })
    }

    pub fn set_tenant_degraded(
        &self,
        tenant_id: &str,
        degraded: bool,
    ) -> Result<(), McpContractError> {
        validate_key_component("tenant_id", tenant_id)?;
        let mut wtxn = self
            .env
            .write_txn()
            .map_err(|e| McpContractError::Storage(format!("write_txn failed: {e}")))?;
        self.degraded_tenants
            .put(&mut wtxn, tenant_id, &degraded)
            .map_err(|e| McpContractError::Storage(format!("put degraded failed: {e}")))?;
        wtxn.commit()
            .map_err(|e| McpContractError::Storage(format!("commit degraded failed: {e}")))?;
        Ok(())
    }

    pub fn is_tenant_degraded(&self, tenant_id: &str) -> Result<bool, McpContractError> {
        validate_key_component("tenant_id", tenant_id)?;
        let rtxn = self
            .env
            .read_txn()
            .map_err(|e| McpContractError::Storage(format!("read_txn failed: {e}")))?;
        let degraded = self
            .degraded_tenants
            .get(&rtxn, tenant_id)
            .map_err(|e| McpContractError::Storage(format!("get degraded failed: {e}")))?
            .unwrap_or(false);
        Ok(degraded)
    }

    pub fn create(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
        req: CreateMcpContractRequest,
    ) -> Result<McpToolInvocationRecord, McpContractError> {
        validate_key_component("tenant_id", tenant_id)?;
        validate_key_component("idempotency_key", idempotency_key)?;
        validate_non_empty("tool_name", &req.tool_name)?;
        validate_schema_definition(&req.required_fields, &req.field_types)?;

        let idem_key = composite_key(tenant_id, idempotency_key);
        let mut wtxn = self
            .env
            .write_txn()
            .map_err(|e| McpContractError::Storage(format!("write_txn failed: {e}")))?;

        if let Some(existing_id) = self
            .idempotency
            .get(&wtxn, &idem_key)
            .map_err(|e| McpContractError::Storage(format!("idem get failed: {e}")))?
        {
            let existing_key = composite_key(tenant_id, existing_id);
            if let Some(existing) = self
                .records
                .get(&wtxn, &existing_key)
                .map_err(|e| McpContractError::Storage(format!("record get failed: {e}")))?
            {
                return Ok(existing);
            }
        }

        let tenant_degraded = self
            .degraded_tenants
            .get(&wtxn, tenant_id)
            .map_err(|e| McpContractError::Storage(format!("degraded get failed: {e}")))?
            .unwrap_or(false);
        let degraded = req.simulate_degraded || tenant_degraded;

        let id = format!("mcp-{}", Uuid::new_v4());
        let now = now_epoch_ms();
        let approval_state =
            if req.requires_approval { "pending".to_string() } else { "not_required".to_string() };
        let status = if degraded {
            "degraded".to_string()
        } else if req.requires_approval {
            "pending_approval".to_string()
        } else {
            "approved".to_string()
        };

        let cloudevent = build_cloudevent(tenant_id, &id, now);
        let mut record = McpToolInvocationRecord {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            idempotency_key: idempotency_key.to_string(),
            version: 1,
            status,
            tool_name: req.tool_name,
            schema_version: CONTRACT_SCHEMA_VERSION.to_string(),
            required_fields: req.required_fields,
            field_types: req.field_types,
            requires_approval: req.requires_approval,
            approval_state,
            approver_id: None,
            invocation_count: 0,
            degraded_mode: degraded,
            payload_json: req.payload_json,
            cloudevent,
            audit_checksum: String::new(),
            created_at_epoch_ms: now,
            updated_at_epoch_ms: now,
        };
        record.audit_checksum = compute_record_checksum(&record);

        let key = composite_key(tenant_id, &id);
        self.records
            .put(&mut wtxn, &key, &record)
            .map_err(|e| McpContractError::Storage(format!("put record failed: {e}")))?;
        self.idempotency
            .put(&mut wtxn, &idem_key, &id)
            .map_err(|e| McpContractError::Storage(format!("put idem failed: {e}")))?;

        let audit = build_audit_entry(&record, "created", None, "contract created", now);
        let audit_key = audit_entry_key(&audit);
        self.audit_log
            .put(&mut wtxn, &audit_key, &audit)
            .map_err(|e| McpContractError::Storage(format!("put audit failed: {e}")))?;

        wtxn.commit()
            .map_err(|e| McpContractError::Storage(format!("commit create failed: {e}")))?;

        Ok(record)
    }

    pub fn get(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<McpToolInvocationRecord, McpContractError> {
        validate_key_component("tenant_id", tenant_id)?;
        validate_key_component("id", id)?;
        let rtxn = self
            .env
            .read_txn()
            .map_err(|e| McpContractError::Storage(format!("read_txn failed: {e}")))?;
        let key = composite_key(tenant_id, id);
        self.records
            .get(&rtxn, &key)
            .map_err(|e| McpContractError::Storage(format!("get failed: {e}")))?
            .ok_or_else(|| McpContractError::NotFound(id.to_string()))
    }

    pub fn list(&self, tenant_id: &str) -> Result<Vec<McpToolInvocationRecord>, McpContractError> {
        validate_key_component("tenant_id", tenant_id)?;
        let rtxn = self
            .env
            .read_txn()
            .map_err(|e| McpContractError::Storage(format!("read_txn failed: {e}")))?;
        let prefix = format!("{tenant_id}\0");
        let mut results = Vec::new();
        let iter = self
            .records
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| McpContractError::Storage(format!("prefix_iter failed: {e}")))?;
        for entry in iter {
            let (_, val) =
                entry.map_err(|e| McpContractError::Storage(format!("iter entry failed: {e}")))?;
            results.push(val);
        }
        results.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(results)
    }

    pub fn update(
        &self,
        tenant_id: &str,
        id: &str,
        req: UpdateMcpContractRequest,
    ) -> Result<McpToolInvocationRecord, McpContractError> {
        validate_key_component("tenant_id", tenant_id)?;
        validate_key_component("id", id)?;

        let key = composite_key(tenant_id, id);
        let mut wtxn = self
            .env
            .write_txn()
            .map_err(|e| McpContractError::Storage(format!("write_txn failed: {e}")))?;
        let mut record = self
            .records
            .get(&wtxn, &key)
            .map_err(|e| McpContractError::Storage(format!("get failed: {e}")))?
            .ok_or_else(|| McpContractError::NotFound(id.to_string()))?;

        if record.version != req.expected_version {
            return Err(McpContractError::VersionConflict {
                expected: req.expected_version,
                actual: record.version,
            });
        }

        let next_required = req.required_fields.unwrap_or_else(|| record.required_fields.clone());
        let next_types = req.field_types.unwrap_or_else(|| record.field_types.clone());
        validate_schema_definition(&next_required, &next_types)?;
        record.required_fields = next_required;
        record.field_types = next_types;

        if let Some(requires_approval) = req.requires_approval {
            record.requires_approval = requires_approval;
            if requires_approval && record.approval_state == "not_required" {
                record.approval_state = "pending".to_string();
                if req.status.is_none() && !record.degraded_mode {
                    record.status = "pending_approval".to_string();
                }
            } else if !requires_approval && record.approval_state == "pending" {
                record.approval_state = "not_required".to_string();
                if req.status.is_none() && !record.degraded_mode {
                    record.status = "approved".to_string();
                }
            }
        }

        if let Some(status) = req.status {
            validate_status(&status)?;
            record.status = status;
        }
        if let Some(payload_json) = req.payload_json {
            record.payload_json = payload_json;
        }

        let now = now_epoch_ms();
        record.version += 1;
        record.updated_at_epoch_ms = now;
        record.cloudevent = build_cloudevent(tenant_id, &record.id, now);
        record.audit_checksum = compute_record_checksum(&record);

        self.records
            .put(&mut wtxn, &key, &record)
            .map_err(|e| McpContractError::Storage(format!("put update failed: {e}")))?;

        let audit = build_audit_entry(&record, "updated", None, "contract updated", now);
        let audit_key = audit_entry_key(&audit);
        self.audit_log
            .put(&mut wtxn, &audit_key, &audit)
            .map_err(|e| McpContractError::Storage(format!("put audit failed: {e}")))?;

        wtxn.commit()
            .map_err(|e| McpContractError::Storage(format!("commit update failed: {e}")))?;

        Ok(record)
    }

    pub fn decide_approval(
        &self,
        tenant_id: &str,
        id: &str,
        req: ApprovalDecisionRequest,
    ) -> Result<McpToolInvocationRecord, McpContractError> {
        validate_key_component("tenant_id", tenant_id)?;
        validate_key_component("id", id)?;
        validate_non_empty("approver_id", &req.approver_id)?;
        if req.decision != "approved" && req.decision != "rejected" {
            return Err(McpContractError::Validation(
                "decision must be 'approved' or 'rejected'".to_string(),
            ));
        }

        let key = composite_key(tenant_id, id);
        let mut wtxn = self
            .env
            .write_txn()
            .map_err(|e| McpContractError::Storage(format!("write_txn failed: {e}")))?;
        let mut record = self
            .records
            .get(&wtxn, &key)
            .map_err(|e| McpContractError::Storage(format!("get failed: {e}")))?
            .ok_or_else(|| McpContractError::NotFound(id.to_string()))?;

        if record.version != req.expected_version {
            return Err(McpContractError::VersionConflict {
                expected: req.expected_version,
                actual: record.version,
            });
        }
        if !record.requires_approval {
            return Err(McpContractError::Validation(
                "contract does not require approval".to_string(),
            ));
        }
        if record.approval_state != "pending" {
            return Err(McpContractError::Validation(format!(
                "cannot decide approval from state '{}'",
                record.approval_state
            )));
        }

        let now = now_epoch_ms();
        record.approval_state = req.decision.clone();
        record.approver_id = Some(req.approver_id.clone());
        record.status =
            if record.degraded_mode { "degraded".to_string() } else { req.decision.clone() };
        record.version += 1;
        record.updated_at_epoch_ms = now;
        record.cloudevent = build_cloudevent(tenant_id, &record.id, now);
        record.audit_checksum = compute_record_checksum(&record);

        self.records
            .put(&mut wtxn, &key, &record)
            .map_err(|e| McpContractError::Storage(format!("put approval failed: {e}")))?;

        let action = format!("approval_{}", req.decision);
        let detail = req.reason.unwrap_or_else(|| format!("approval decision: {}", req.decision));
        let audit = build_audit_entry(&record, &action, Some(req.approver_id), &detail, now);
        let audit_key = audit_entry_key(&audit);
        self.audit_log
            .put(&mut wtxn, &audit_key, &audit)
            .map_err(|e| McpContractError::Storage(format!("put audit failed: {e}")))?;

        wtxn.commit()
            .map_err(|e| McpContractError::Storage(format!("commit approval failed: {e}")))?;

        Ok(record)
    }

    pub fn invoke_tool(
        &self,
        tenant_id: &str,
        id: &str,
        req: InvokeMcpContractRequest,
        signing_secret: &[u8],
    ) -> Result<InvokeMcpContractResponse, McpContractError> {
        self.invoke_tool_at(tenant_id, id, req, signing_secret, now_epoch_secs())
    }

    pub fn invoke_tool_at(
        &self,
        tenant_id: &str,
        id: &str,
        req: InvokeMcpContractRequest,
        signing_secret: &[u8],
        now_secs: u64,
    ) -> Result<InvokeMcpContractResponse, McpContractError> {
        validate_key_component("tenant_id", tenant_id)?;
        validate_key_component("id", id)?;

        let key = composite_key(tenant_id, id);
        let mut wtxn = self
            .env
            .write_txn()
            .map_err(|e| McpContractError::Storage(format!("write_txn failed: {e}")))?;
        let mut record = self
            .records
            .get(&wtxn, &key)
            .map_err(|e| McpContractError::Storage(format!("get failed: {e}")))?
            .ok_or_else(|| McpContractError::NotFound(id.to_string()))?;

        verify_capability_token(
            signing_secret,
            &req.capability_token,
            tenant_id,
            &record.tool_name,
            now_secs,
        )?;

        if record.requires_approval && record.approval_state != "approved" {
            return Err(McpContractError::Forbidden(format!(
                "tool invocation requires approval (current state: '{}')",
                record.approval_state
            )));
        }

        validate_tool_arguments(&record.required_fields, &record.field_types, &req.arguments)?;

        let tenant_degraded = self
            .degraded_tenants
            .get(&wtxn, tenant_id)
            .map_err(|e| McpContractError::Storage(format!("degraded get failed: {e}")))?
            .unwrap_or(false);
        let degraded = tenant_degraded || record.degraded_mode;

        let now = now_epoch_ms();
        record.degraded_mode = degraded;
        record.status = if degraded { "degraded".to_string() } else { "executed".to_string() };
        record.invocation_count += 1;
        record.version += 1;
        record.updated_at_epoch_ms = now;
        record.cloudevent = build_cloudevent(tenant_id, &record.id, now);
        record.audit_checksum = compute_record_checksum(&record);

        self.records
            .put(&mut wtxn, &key, &record)
            .map_err(|e| McpContractError::Storage(format!("put invoke failed: {e}")))?;

        let (action, detail) = if degraded {
            ("invoked_degraded", "[SES-2] degraded-mode fallback execution")
        } else {
            ("invoked", "tool executed cleanly")
        };
        let audit = build_audit_entry(&record, action, None, detail, now);
        let audit_key = audit_entry_key(&audit);
        self.audit_log
            .put(&mut wtxn, &audit_key, &audit)
            .map_err(|e| McpContractError::Storage(format!("put audit failed: {e}")))?;

        wtxn.commit()
            .map_err(|e| McpContractError::Storage(format!("commit invoke failed: {e}")))?;

        let cloudevent = record.cloudevent.clone();
        let audit_checksum = record.audit_checksum.clone();
        Ok(InvokeMcpContractResponse {
            record,
            validated_arguments: req.arguments,
            degraded_fallback: degraded,
            cloudevent,
            audit_checksum,
        })
    }

    pub fn delete(&self, tenant_id: &str, id: &str) -> Result<(), McpContractError> {
        validate_key_component("tenant_id", tenant_id)?;
        validate_key_component("id", id)?;

        let key = composite_key(tenant_id, id);
        let mut wtxn = self
            .env
            .write_txn()
            .map_err(|e| McpContractError::Storage(format!("write_txn failed: {e}")))?;
        let record = self
            .records
            .get(&wtxn, &key)
            .map_err(|e| McpContractError::Storage(format!("get failed: {e}")))?
            .ok_or_else(|| McpContractError::NotFound(id.to_string()))?;

        let idem_key = composite_key(tenant_id, &record.idempotency_key);
        self.records
            .delete(&mut wtxn, &key)
            .map_err(|e| McpContractError::Storage(format!("delete record failed: {e}")))?;
        self.idempotency
            .delete(&mut wtxn, &idem_key)
            .map_err(|e| McpContractError::Storage(format!("delete idem failed: {e}")))?;

        let now = now_epoch_ms();
        let audit = build_audit_entry(&record, "deleted", None, "contract deleted", now);
        let audit_key = audit_entry_key(&audit);
        self.audit_log
            .put(&mut wtxn, &audit_key, &audit)
            .map_err(|e| McpContractError::Storage(format!("put audit failed: {e}")))?;

        wtxn.commit()
            .map_err(|e| McpContractError::Storage(format!("commit delete failed: {e}")))?;
        Ok(())
    }

    pub fn list_audit_entries(
        &self,
        tenant_id: &str,
        record_id: Option<&str>,
    ) -> Result<Vec<McpAuditEntry>, McpContractError> {
        validate_key_component("tenant_id", tenant_id)?;
        let prefix = match record_id {
            Some(rid) => {
                validate_key_component("record_id", rid)?;
                format!("{tenant_id}\0{rid}\0")
            }
            None => format!("{tenant_id}\0"),
        };

        let rtxn = self
            .env
            .read_txn()
            .map_err(|e| McpContractError::Storage(format!("read_txn failed: {e}")))?;
        let mut entries = Vec::new();
        let iter = self
            .audit_log
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| McpContractError::Storage(format!("audit prefix_iter failed: {e}")))?;
        for item in iter {
            let (_, entry) =
                item.map_err(|e| McpContractError::Storage(format!("audit iter failed: {e}")))?;
            entries.push(entry);
        }
        Ok(entries)
    }
}

fn composite_key(tenant_id: &str, suffix: &str) -> String {
    format!("{tenant_id}\0{suffix}")
}

fn audit_entry_key(entry: &McpAuditEntry) -> String {
    format!(
        "{}\0{}\0{:020}\0{}",
        entry.tenant_id, entry.record_id, entry.recorded_at_epoch_ms, entry.entry_id
    )
}

fn validate_non_empty(field: &str, value: &str) -> Result<(), McpContractError> {
    if value.trim().is_empty() {
        return Err(McpContractError::Validation(format!("{field} must not be empty")));
    }
    Ok(())
}

fn validate_key_component(field: &str, value: &str) -> Result<(), McpContractError> {
    validate_non_empty(field, value)?;
    if value.contains('\0') {
        return Err(McpContractError::Validation(format!("{field} must not contain null bytes")));
    }
    Ok(())
}

fn validate_status(status: &str) -> Result<(), McpContractError> {
    match status {
        "pending_approval" | "approved" | "rejected" | "executed" | "degraded" => Ok(()),
        _ => Err(McpContractError::Validation(format!("invalid status '{status}'"))),
    }
}

fn validate_schema_definition(
    required_fields: &[String],
    field_types: &BTreeMap<String, String>,
) -> Result<(), McpContractError> {
    for (field, field_type) in field_types {
        validate_non_empty("field_types key", field)?;
        if !is_supported_field_type(field_type) {
            return Err(McpContractError::Validation(format!(
                "unsupported field type '{field_type}' for field '{field}'"
            )));
        }
    }
    for field in required_fields {
        validate_non_empty("required_fields entry", field)?;
        if !field_types.contains_key(field) {
            return Err(McpContractError::Validation(format!(
                "required field '{field}' must declare a type in field_types"
            )));
        }
    }
    Ok(())
}

fn is_supported_field_type(field_type: &str) -> bool {
    matches!(field_type, "string" | "number" | "boolean" | "object" | "array")
}

fn value_matches_type(value: &serde_json::Value, expected_type: &str) -> bool {
    match expected_type {
        "string" => value.is_string(),
        "number" => value.is_number(),
        "boolean" => value.is_boolean(),
        "object" => value.is_object(),
        "array" => value.is_array(),
        _ => false,
    }
}

fn build_cloudevent(tenant_id: &str, record_id: &str, now_ms: u64) -> CloudEventEnvelope {
    CloudEventEnvelope {
        specversion: "1.0".to_string(),
        id: format!("evt-{}", Uuid::new_v4()),
        source: CLOUDEVENT_SOURCE.to_string(),
        event_type: EVENT_TYPE_F12.to_string(),
        subject: format!("{tenant_id}/{record_id}"),
        time_epoch_ms: now_ms,
        datacontenttype: "application/json".to_string(),
    }
}

fn compute_record_checksum(record: &McpToolInvocationRecord) -> String {
    let mut clone = record.clone();
    clone.audit_checksum.clear();
    let bytes = serde_json::to_vec(&clone).unwrap_or_default();
    let digest = Sha256::digest(&bytes);
    hex::encode(digest)
}

fn build_audit_entry(
    record: &McpToolInvocationRecord,
    action: &str,
    actor_id: Option<String>,
    detail: &str,
    recorded_at_epoch_ms: u64,
) -> McpAuditEntry {
    let mut entry = McpAuditEntry {
        entry_id: format!("aud-{}", Uuid::new_v4()),
        tenant_id: record.tenant_id.clone(),
        record_id: record.id.clone(),
        action: action.to_string(),
        version: record.version,
        status: record.status.clone(),
        approval_state: record.approval_state.clone(),
        actor_id,
        detail: detail.to_string(),
        record_checksum: record.audit_checksum.clone(),
        entry_checksum: String::new(),
        recorded_at_epoch_ms,
    };
    let bytes = serde_json::to_vec(&entry).unwrap_or_default();
    entry.entry_checksum = hex::encode(Sha256::digest(&bytes));
    entry
}

fn now_epoch_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

fn now_epoch_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tempfile::TempDir;

    fn sample_field_types() -> BTreeMap<String, String> {
        let mut map = BTreeMap::new();
        map.insert("query".to_string(), "string".to_string());
        map.insert("limit".to_string(), "number".to_string());
        map.insert("include_archived".to_string(), "boolean".to_string());
        map.insert("filters".to_string(), "object".to_string());
        map.insert("tags".to_string(), "array".to_string());
        map
    }

    fn sample_create_req(requires_approval: bool) -> CreateMcpContractRequest {
        CreateMcpContractRequest {
            tool_name: "meetings.search".to_string(),
            required_fields: vec!["query".to_string(), "limit".to_string()],
            field_types: sample_field_types(),
            requires_approval,
            payload_json: json!({ "owner": "OWN-20" }),
            simulate_degraded: false,
        }
    }

    fn open_temp_store() -> (TempDir, McpContractStore) {
        let dir = TempDir::new().expect("create tempdir");
        let store = McpContractStore::open(dir.path()).expect("open store");
        (dir, store)
    }

    #[test]
    fn crud_lifecycle_persists_and_updates_checksums() {
        let (_dir, store) = open_temp_store();
        let created = store.create("tenant-a", "idem-1", sample_create_req(false)).expect("create");
        assert_eq!(created.version, 1);
        assert_eq!(created.status, "approved");
        assert_eq!(created.approval_state, "not_required");
        assert_eq!(created.schema_version, CONTRACT_SCHEMA_VERSION);
        assert_eq!(created.cloudevent.event_type, EVENT_TYPE_F12);
        assert_eq!(created.cloudevent.source, CLOUDEVENT_SOURCE);
        assert_eq!(created.audit_checksum.len(), 64);

        let fetched = store.get("tenant-a", &created.id).expect("get");
        assert_eq!(fetched, created);

        let listed = store.list("tenant-a").expect("list");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, created.id);

        let updated = store
            .update(
                "tenant-a",
                &created.id,
                UpdateMcpContractRequest {
                    expected_version: 1,
                    status: Some("approved".to_string()),
                    required_fields: Some(vec!["query".to_string()]),
                    field_types: None,
                    requires_approval: None,
                    payload_json: Some(json!({ "owner": "OWN-20", "rev": 2 })),
                },
            )
            .expect("update");
        assert_eq!(updated.version, 2);
        assert_eq!(updated.required_fields, vec!["query".to_string()]);
        assert_ne!(updated.audit_checksum, created.audit_checksum);
    }

    #[test]
    fn idempotency_replay_returns_existing_record() {
        let (_dir, store) = open_temp_store();
        let first =
            store.create("tenant-a", "same-key", sample_create_req(false)).expect("first create");
        let second =
            store.create("tenant-a", "same-key", sample_create_req(true)).expect("replay create");
        assert_eq!(first.id, second.id);
        assert_eq!(first.audit_checksum, second.audit_checksum);
        assert_eq!(store.list("tenant-a").expect("list").len(), 1);
    }

    #[test]
    fn tenant_idor_isolation_blocks_cross_tenant_access() {
        let (_dir, store) = open_temp_store();
        let rec_a = store.create("tenant-a", "k1", sample_create_req(false)).expect("create a");
        let _rec_b = store.create("tenant-b", "k1", sample_create_req(false)).expect("create b");

        assert!(matches!(store.get("tenant-b", &rec_a.id), Err(McpContractError::NotFound(_))));
        assert!(matches!(store.delete("tenant-b", &rec_a.id), Err(McpContractError::NotFound(_))));
        assert_eq!(store.list("tenant-a").expect("list a").len(), 1);
        assert_eq!(store.list("tenant-b").expect("list b").len(), 1);
    }

    #[test]
    fn optimistic_lock_conflict_returns_409_equivalent() {
        let (_dir, store) = open_temp_store();
        let created = store.create("tenant-a", "k-lock", sample_create_req(false)).expect("create");

        let err = store
            .update(
                "tenant-a",
                &created.id,
                UpdateMcpContractRequest {
                    expected_version: 99,
                    status: None,
                    required_fields: None,
                    field_types: None,
                    requires_approval: None,
                    payload_json: Some(json!({})),
                },
            )
            .expect_err("stale version must fail");
        assert!(matches!(err, McpContractError::VersionConflict { expected: 99, actual: 1 }));
    }

    #[test]
    fn strict_json_schema_validation_rejects_missing_or_wrong_types() {
        let (_dir, store) = open_temp_store();
        let secret = b"test-signing-secret-f12";
        let created =
            store.create("tenant-a", "k-schema", sample_create_req(false)).expect("create");
        let token = issue_capability_token(secret, "tenant-a", "meetings.search", 2_000_000_000);

        // Missing required field `limit`.
        let err_missing = store
            .invoke_tool_at(
                "tenant-a",
                &created.id,
                InvokeMcpContractRequest {
                    arguments: json!({ "query": "roadmap" }),
                    capability_token: token.clone(),
                },
                secret,
                1_700_000_000,
            )
            .expect_err("missing field must fail");
        assert!(matches!(err_missing, McpContractError::Validation(_)));

        // Wrong type for `limit` (string instead of number).
        let err_type = store
            .invoke_tool_at(
                "tenant-a",
                &created.id,
                InvokeMcpContractRequest {
                    arguments: json!({ "query": "roadmap", "limit": "ten" }),
                    capability_token: token.clone(),
                },
                secret,
                1_700_000_000,
            )
            .expect_err("wrong type must fail");
        assert!(matches!(err_type, McpContractError::Validation(_)));

        // Wrong type for optional typed field `tags` (boolean instead of array).
        let err_opt_type = store
            .invoke_tool_at(
                "tenant-a",
                &created.id,
                InvokeMcpContractRequest {
                    arguments: json!({ "query": "roadmap", "limit": 10, "tags": true }),
                    capability_token: token,
                },
                secret,
                1_700_000_000,
            )
            .expect_err("wrong optional field type must fail");
        assert!(matches!(err_opt_type, McpContractError::Validation(_)));
    }

    #[test]
    fn hmac_capability_token_valid_tampered_expired_and_wrong_tenant() {
        let secret = b"hmac-secret-key-01";
        let now = 1_700_000_000;
        let token = issue_capability_token(secret, "tenant-a", "meetings.search", now + 300);

        assert!(verify_capability_token(secret, &token, "tenant-a", "meetings.search", now).is_ok());

        // Tampered signature byte.
        let mut tampered = token.clone();
        let last = tampered.pop().expect("non-empty token");
        tampered.push(if last == 'a' { 'b' } else { 'a' });
        assert!(matches!(
            verify_capability_token(secret, &tampered, "tenant-a", "meetings.search", now),
            Err(McpContractError::Unauthorized(_))
        ));

        // Expired token.
        assert!(matches!(
            verify_capability_token(secret, &token, "tenant-a", "meetings.search", now + 300),
            Err(McpContractError::Unauthorized(_))
        ));

        // Wrong tenant -> Forbidden.
        assert!(matches!(
            verify_capability_token(secret, &token, "tenant-b", "meetings.search", now),
            Err(McpContractError::Forbidden(_))
        ));

        // Wrong tool -> Forbidden.
        assert!(matches!(
            verify_capability_token(secret, &token, "tenant-a", "calendar.delete", now),
            Err(McpContractError::Forbidden(_))
        ));
    }

    #[test]
    fn approval_state_machine_blocks_until_approved() {
        let (_dir, store) = open_temp_store();
        let secret = b"approval-secret-key";
        let created =
            store.create("tenant-a", "k-approval", sample_create_req(true)).expect("create");
        assert_eq!(created.status, "pending_approval");
        assert_eq!(created.approval_state, "pending");

        let token = issue_capability_token(secret, "tenant-a", "meetings.search", 2_000_000_000);
        let args = json!({
            "query": "Q4 planning",
            "limit": 5,
            "include_archived": false,
            "filters": { "team": "core" },
            "tags": ["q4"]
        });

        // Invocation blocked while pending.
        let blocked = store
            .invoke_tool_at(
                "tenant-a",
                &created.id,
                InvokeMcpContractRequest {
                    arguments: args.clone(),
                    capability_token: token.clone(),
                },
                secret,
                1_700_000_000,
            )
            .expect_err("pending contract must be forbidden");
        assert!(matches!(blocked, McpContractError::Forbidden(_)));

        // Stale version on approval decision fails with VersionConflict.
        let conflict = store
            .decide_approval(
                "tenant-a",
                &created.id,
                ApprovalDecisionRequest {
                    expected_version: 2,
                    decision: "approved".to_string(),
                    approver_id: "mgr-1".to_string(),
                    reason: Some("looks good".to_string()),
                },
            )
            .expect_err("stale approval version must fail");
        assert!(matches!(conflict, McpContractError::VersionConflict { expected: 2, actual: 1 }));

        // Approve cleanly.
        let approved = store
            .decide_approval(
                "tenant-a",
                &created.id,
                ApprovalDecisionRequest {
                    expected_version: 1,
                    decision: "approved".to_string(),
                    approver_id: "mgr-1".to_string(),
                    reason: Some("approved for execution".to_string()),
                },
            )
            .expect("approve");
        assert_eq!(approved.approval_state, "approved");
        assert_eq!(approved.status, "approved");
        assert_eq!(approved.approver_id.as_deref(), Some("mgr-1"));
        assert_eq!(approved.version, 2);

        // Now invocation succeeds.
        let resp = store
            .invoke_tool_at(
                "tenant-a",
                &created.id,
                InvokeMcpContractRequest { arguments: args, capability_token: token },
                secret,
                1_700_000_000,
            )
            .expect("invoke after approval");
        assert_eq!(resp.record.status, "executed");
        assert_eq!(resp.record.invocation_count, 1);
        assert_eq!(resp.record.version, 3);
        assert!(!resp.degraded_fallback);
    }

    #[test]
    fn rejected_approval_permanently_blocks_invocation() {
        let (_dir, store) = open_temp_store();
        let secret = b"reject-secret-key";
        let created =
            store.create("tenant-a", "k-reject", sample_create_req(true)).expect("create");
        let rejected = store
            .decide_approval(
                "tenant-a",
                &created.id,
                ApprovalDecisionRequest {
                    expected_version: 1,
                    decision: "rejected".to_string(),
                    approver_id: "sec-1".to_string(),
                    reason: Some("too broad".to_string()),
                },
            )
            .expect("reject");
        assert_eq!(rejected.approval_state, "rejected");
        assert_eq!(rejected.status, "rejected");

        let token = issue_capability_token(secret, "tenant-a", "meetings.search", 2_000_000_000);
        let err = store
            .invoke_tool_at(
                "tenant-a",
                &created.id,
                InvokeMcpContractRequest {
                    arguments: json!({ "query": "all", "limit": 100 }),
                    capability_token: token,
                },
                secret,
                1_700_000_000,
            )
            .expect_err("rejected contract must remain forbidden");
        assert!(matches!(err, McpContractError::Forbidden(_)));

        // Second decision attempt from non-pending state is rejected.
        let second_decision = store
            .decide_approval(
                "tenant-a",
                &created.id,
                ApprovalDecisionRequest {
                    expected_version: 2,
                    decision: "approved".to_string(),
                    approver_id: "mgr-2".to_string(),
                    reason: None,
                },
            )
            .expect_err("cannot re-decide rejected contract");
        assert!(matches!(second_decision, McpContractError::Validation(_)));
    }

    #[test]
    fn cascading_delete_prevents_resurrection_and_preserves_audit_log() {
        let (_dir, store) = open_temp_store();
        let created = store.create("tenant-a", "k-del", sample_create_req(false)).expect("create");
        store.delete("tenant-a", &created.id).expect("delete");

        assert!(matches!(store.get("tenant-a", &created.id), Err(McpContractError::NotFound(_))));
        assert!(store.list("tenant-a").expect("list").is_empty());

        // Immutable audit log survives entity deletion and includes both created + deleted.
        let audits = store.list_audit_entries("tenant-a", Some(&created.id)).expect("list audit");
        assert_eq!(audits.len(), 2);
        let actions: Vec<&str> = audits.iter().map(|e| e.action.as_str()).collect();
        assert!(actions.contains(&"created"));
        assert!(actions.contains(&"deleted"));

        // Re-creating with the same idempotency key allocates a fresh ID (no resurrection).
        let recreated =
            store.create("tenant-a", "k-del", sample_create_req(false)).expect("recreate");
        assert_ne!(recreated.id, created.id);
    }

    #[test]
    fn degraded_mode_fallback_triggers_per_tenant() {
        let (_dir, store) = open_temp_store();
        let secret = b"degraded-secret-key";
        store.set_tenant_degraded("tenant-deg", true).expect("set degraded");
        assert!(store.is_tenant_degraded("tenant-deg").expect("check degraded"));
        assert!(!store.is_tenant_degraded("tenant-ok").expect("check ok"));

        let created = store
            .create("tenant-deg", "k-deg", sample_create_req(false))
            .expect("create in degraded tenant");
        assert!(created.degraded_mode);
        assert_eq!(created.status, "degraded");

        let token = issue_capability_token(secret, "tenant-deg", "meetings.search", 2_000_000_000);
        let resp = store
            .invoke_tool_at(
                "tenant-deg",
                &created.id,
                InvokeMcpContractRequest {
                    arguments: json!({ "query": "status", "limit": 3 }),
                    capability_token: token,
                },
                secret,
                1_700_000_000,
            )
            .expect("invoke degraded");
        assert!(resp.degraded_fallback);
        assert_eq!(resp.record.status, "degraded");
        assert_eq!(resp.record.invocation_count, 1);
    }

    #[test]
    fn invalid_schema_definition_is_rejected_on_create() {
        let (_dir, store) = open_temp_store();
        let mut bad_types = BTreeMap::new();
        bad_types.insert("query".to_string(), "binary".to_string());

        let err = store
            .create(
                "tenant-a",
                "k-bad-type",
                CreateMcpContractRequest {
                    tool_name: "meetings.search".to_string(),
                    required_fields: vec!["query".to_string()],
                    field_types: bad_types,
                    requires_approval: false,
                    payload_json: json!({}),
                    simulate_degraded: false,
                },
            )
            .expect_err("unsupported field type must fail");
        assert!(matches!(err, McpContractError::Validation(_)));

        let err_untyped = store
            .create(
                "tenant-a",
                "k-untyped",
                CreateMcpContractRequest {
                    tool_name: "meetings.search".to_string(),
                    required_fields: vec!["missing_type_field".to_string()],
                    field_types: BTreeMap::new(),
                    requires_approval: false,
                    payload_json: json!({}),
                    simulate_degraded: false,
                },
            )
            .expect_err("required field without type must fail");
        assert!(matches!(err_untyped, McpContractError::Validation(_)));
    }

    #[test]
    fn audit_log_is_isolated_per_tenant() {
        let (_dir, store) = open_temp_store();
        let _a = store.create("tenant-a", "k-aud", sample_create_req(false)).expect("create a");
        let _b = store.create("tenant-b", "k-aud", sample_create_req(false)).expect("create b");

        let audits_a = store.list_audit_entries("tenant-a", None).expect("audits a");
        let audits_b = store.list_audit_entries("tenant-b", None).expect("audits b");
        assert_eq!(audits_a.len(), 1);
        assert_eq!(audits_b.len(), 1);
        assert_eq!(audits_a[0].tenant_id, "tenant-a");
        assert_eq!(audits_b[0].tenant_id, "tenant-b");
        assert_eq!(audits_a[0].entry_checksum.len(), 64);
    }
}
