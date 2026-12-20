//! Granola R24-F20: Stripe/Usage Metering & Self-Serve Billing (`OWN-14`).
//!
//! Provides a tenant-isolated, ACID LMDB-backed billing entitlement and usage metering store
//! implementing `contracts.telemetry.otel.v1` over entity `granola_billing_entitlements_f20`:
//! - Plan tier entitlement management (`Free`, `Pro`, `Enterprise`) with monthly quota units,
//!   windowed usage aggregation, and overage enforcement (`hard_cap` -> HTTP 429 vs
//!   `metered_overage` tracking)
//! - Constant-time Stripe-style webhook HMAC-SHA256 signature verification over
//!   `"{timestamp}.{payload}"`
//! - Immutable usage ledger and CloudEvents 1.0 audit ledger that survive entitlement deletion
//! - Cascading entitlement deletion without resurrection
//! - Persisted `Idempotency-Key` deduplication, optimistic locking (`expected_version` -> HTTP 409),
//!   strict composite-key tenant isolation, and per-tenant `[SES-2]` degraded mode.

#![deny(clippy::todo)]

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

pub const DOMAIN_ENTITY_F20: &str = "granola_billing_entitlements_f20";
pub const CONTRACT_SCHEMA_VERSION: &str = "contracts.telemetry.otel.v1";
pub const CONTRACT_OWNER: &str = "OWN-14";
pub const EVENT_TYPE_F20: &str = "com.strataiq.r24.stripe_usage_metering_self_serve_billing.v1";
pub const CLOUDEVENT_SOURCE: &str = "urn:granola:billing-metering:f20";

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Error)]
pub enum BillingError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("billing entitlement not found: {0}")]
    NotFound(String),
    #[error("optimistic lock conflict: expected version {expected}, actual version {actual}")]
    VersionConflict { expected: u64, actual: u64 },
    #[error("quota exceeded: {0}")]
    QuotaExceeded(String),
    #[error("invalid webhook signature: {0}")]
    InvalidSignature(String),
    #[error("storage error: {0}")]
    Storage(String),
}

impl BillingError {
    /// Maps domain errors to canonical HTTP status codes.
    pub fn http_status_code(&self) -> u16 {
        match self {
            Self::Validation(_) => 400,
            Self::InvalidSignature(_) => 401,
            Self::NotFound(_) => 404,
            Self::VersionConflict { .. } => 409,
            Self::QuotaExceeded(_) => 429,
            Self::Storage(_) => 500,
        }
    }
}

impl From<heed::Error> for BillingError {
    fn from(err: heed::Error) -> Self {
        Self::Storage(err.to_string())
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PlanTier {
    Free,
    Pro,
    Enterprise,
}

impl PlanTier {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Free => "free",
            Self::Pro => "pro",
            Self::Enterprise => "enterprise",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CreateEntitlementInput {
    pub plan_tier: PlanTier,
    pub quota_units: u64,
    pub overage_policy: String,
    #[serde(default)]
    pub window_label: Option<String>,
    #[serde(default)]
    pub stripe_customer_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateEntitlementInput {
    pub expected_version: u64,
    #[serde(default)]
    pub plan_tier: Option<PlanTier>,
    #[serde(default)]
    pub quota_units: Option<u64>,
    #[serde(default)]
    pub overage_policy: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub stripe_customer_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecordUsageInput {
    pub units: u64,
    pub meter_name: String,
    #[serde(default)]
    pub window_key: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BillingEntitlementRecord {
    pub id: String,
    pub tenant_id: String,
    pub entity_name: String,
    pub contract_version: String,
    pub plan_tier: PlanTier,
    pub quota_units: u64,
    pub used_units: u64,
    pub overage_units: u64,
    pub overage_policy: String,
    pub window_label: String,
    pub stripe_customer_id: Option<String>,
    pub status: String,
    pub version: u64,
    pub idempotency_key: Option<String>,
    pub degraded_mode: bool,
    pub created_by: String,
    pub updated_by: String,
    pub created_at_epoch_ms: u64,
    pub updated_at_epoch_ms: u64,
    pub audit_checksum: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UsageLedgerEntry {
    pub entry_id: String,
    pub tenant_id: String,
    pub entitlement_id: String,
    pub actor_id: String,
    pub meter_name: String,
    pub window_key: String,
    pub units: u64,
    pub cumulative_used_units: u64,
    pub overage_units_added: u64,
    pub total_overage_units: u64,
    pub overage_policy: String,
    pub idempotency_key: Option<String>,
    pub degraded_mode: bool,
    pub recorded_at_epoch_ms: u64,
    pub entry_checksum: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WebhookVerifyResult {
    pub verified: bool,
    pub timestamp: i64,
    pub scheme: String,
    pub signature_hex: String,
    pub payload_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CloudEventEnvelope {
    pub specversion: String,
    pub id: String,
    pub source: String,
    pub event_type: String,
    pub subject: String,
    pub tenant_id: String,
    pub actor_id: String,
    pub action: String,
    pub time_epoch_ms: u64,
    pub datacontenttype: String,
    pub data: serde_json::Value,
}

/// Verifies a Stripe-style webhook signature header using constant-time HMAC-SHA256
/// over `"{timestamp}.{payload}"`.
///
/// Accepts headers formatted as `"t=<timestamp>,v1=<hex>"` (validating that `t` matches
/// `timestamp` when present) or `"v1=<hex>"`, including multiple comma-separated `v1=` values.
pub fn verify_stripe_webhook(
    timestamp: i64,
    payload: &str,
    signature_header: &str,
    webhook_secret: &[u8],
) -> Result<WebhookVerifyResult, BillingError> {
    if webhook_secret.is_empty() {
        return Err(BillingError::InvalidSignature("webhook secret must not be empty".to_string()));
    }
    if timestamp <= 0 {
        return Err(BillingError::InvalidSignature(
            "webhook timestamp must be positive".to_string(),
        ));
    }
    if signature_header.trim().is_empty() {
        return Err(BillingError::InvalidSignature(
            "signature header must not be empty".to_string(),
        ));
    }

    let mut header_timestamp: Option<i64> = None;
    let mut v1_signatures: Vec<&str> = Vec::new();

    for part in signature_header.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((key, value)) = trimmed.split_once('=') else {
            return Err(BillingError::InvalidSignature(
                "malformed signature header component".to_string(),
            ));
        };
        let key = key.trim();
        let value = value.trim();
        match key {
            "t" => {
                let parsed = value.parse::<i64>().map_err(|_| {
                    BillingError::InvalidSignature(
                        "invalid timestamp in signature header".to_string(),
                    )
                })?;
                header_timestamp = Some(parsed);
            }
            "v1" if !value.is_empty() => {
                v1_signatures.push(value);
            }
            _ => {}
        }
    }

    if let Some(ts) = header_timestamp {
        if ts != timestamp {
            return Err(BillingError::InvalidSignature(format!(
                "timestamp mismatch: header t={ts}, expected {timestamp}"
            )));
        }
    }

    if v1_signatures.is_empty() {
        return Err(BillingError::InvalidSignature(
            "signature header missing v1 signature".to_string(),
        ));
    }

    let signed_payload = format!("{timestamp}.{payload}");
    for sig_hex in v1_signatures {
        let Ok(sig_bytes) = hex::decode(sig_hex) else {
            continue;
        };
        let mut mac = HmacSha256::new_from_slice(webhook_secret)
            .map_err(|e| BillingError::InvalidSignature(format!("invalid webhook secret: {e}")))?;
        mac.update(signed_payload.as_bytes());
        if mac.verify_slice(&sig_bytes).is_ok() {
            let payload_sha256 = hex::encode(Sha256::digest(payload.as_bytes()));
            return Ok(WebhookVerifyResult {
                verified: true,
                timestamp,
                scheme: "v1".to_string(),
                signature_hex: sig_hex.to_string(),
                payload_sha256,
            });
        }
    }

    Err(BillingError::InvalidSignature(
        "webhook HMAC-SHA256 signature verification failed".to_string(),
    ))
}

#[derive(Clone)]
pub struct BillingMeteringStore {
    env: Env<WithoutTls>,
    entitlements: Database<'static, Str, SerdeJson<BillingEntitlementRecord>>,
    usage_ledger: Database<'static, Str, SerdeJson<UsageLedgerEntry>>,
    idempotency: Database<'static, Str, Str>,
    events: Database<'static, Str, SerdeJson<CloudEventEnvelope>>,
    degraded: Database<'static, Str, SerdeJson<bool>>,
}

impl BillingMeteringStore {
    /// Opens or creates the ACID LMDB-backed billing metering store at `path`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, BillingError> {
        let dir = path.as_ref();
        fs::create_dir_all(dir)
            .map_err(|e| BillingError::Storage(format!("create_dir_all failed: {e}")))?;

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
                .map_err(|e| BillingError::Storage(format!("lmdb open failed: {e}")))?
        };

        let wtxn =
            env.write_txn().map_err(|e| BillingError::Storage(format!("write_txn failed: {e}")))?;
        let (entitlements, usage_ledger, idempotency, events, degraded) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, BillingError> {
                let entitlements =
                    dbo.create_database(wtxn, Some("entitlements")).map_err(|e| {
                        BillingError::Storage(format!("create entitlements db failed: {e}"))
                    })?;
                let usage_ledger =
                    dbo.create_database(wtxn, Some("usage_ledger")).map_err(|e| {
                        BillingError::Storage(format!("create usage_ledger db failed: {e}"))
                    })?;
                let idempotency = dbo.create_database(wtxn, Some("idempotency")).map_err(|e| {
                    BillingError::Storage(format!("create idempotency db failed: {e}"))
                })?;
                let events = dbo
                    .create_database(wtxn, Some("events"))
                    .map_err(|e| BillingError::Storage(format!("create events db failed: {e}")))?;
                let degraded = dbo.create_database(wtxn, Some("degraded")).map_err(|e| {
                    BillingError::Storage(format!("create degraded db failed: {e}"))
                })?;
                Ok(CommitOrAbort::<_, ()>::Commit((
                    entitlements,
                    usage_ledger,
                    idempotency,
                    events,
                    degraded,
                )))
            })
            .map_err(|e| BillingError::Storage(format!("create dbs failed: {e}")))?
            .unwrap_commit();

        Ok(Self { env, entitlements, usage_ledger, idempotency, events, degraded })
    }

    /// Creates a new tenant-scoped billing entitlement with optional `Idempotency-Key` replay.
    pub fn create_entitlement(
        &self,
        tenant_id: &str,
        actor_id: &str,
        input: CreateEntitlementInput,
        idempotency_key: Option<&str>,
    ) -> Result<BillingEntitlementRecord, BillingError> {
        validate_key_component("tenant_id", tenant_id)?;
        validate_non_empty("actor_id", actor_id)?;
        validate_quota_units(input.quota_units)?;
        validate_overage_policy(&input.overage_policy)?;
        if let Some(ref cust_id) = input.stripe_customer_id {
            validate_non_empty("stripe_customer_id", cust_id)?;
        }
        if let Some(idem) = idempotency_key {
            validate_key_component("idempotency_key", idem)?;
        }

        let window_label = match input.window_label {
            Some(label) => {
                validate_non_empty("window_label", &label)?;
                label
            }
            None => "monthly".to_string(),
        };

        let mut wtxn = self
            .env
            .write_txn()
            .map_err(|e| BillingError::Storage(format!("write_txn failed: {e}")))?;

        if let Some(idem) = idempotency_key {
            let idem_key = create_idem_key(tenant_id, idem);
            if let Some(existing_id) = self
                .idempotency
                .get(&wtxn, &idem_key)
                .map_err(|e| BillingError::Storage(format!("get idempotency failed: {e}")))?
            {
                let rec_key = composite_key(tenant_id, existing_id);
                if let Some(existing_record) = self
                    .entitlements
                    .get(&wtxn, &rec_key)
                    .map_err(|e| BillingError::Storage(format!("get entitlement failed: {e}")))?
                {
                    return Ok(existing_record);
                }
            }
        }

        let degraded_mode = self
            .degraded
            .get(&wtxn, tenant_id)
            .map_err(|e| BillingError::Storage(format!("get degraded failed: {e}")))?
            .unwrap_or(false);

        let now = now_epoch_ms();
        let id = Uuid::new_v4().to_string();
        let mut record = BillingEntitlementRecord {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            entity_name: DOMAIN_ENTITY_F20.to_string(),
            contract_version: CONTRACT_SCHEMA_VERSION.to_string(),
            plan_tier: input.plan_tier,
            quota_units: input.quota_units,
            used_units: 0,
            overage_units: 0,
            overage_policy: input.overage_policy,
            window_label,
            stripe_customer_id: input.stripe_customer_id,
            status: "active".to_string(),
            version: 1,
            idempotency_key: idempotency_key.map(ToOwned::to_owned),
            degraded_mode,
            created_by: actor_id.to_string(),
            updated_by: actor_id.to_string(),
            created_at_epoch_ms: now,
            updated_at_epoch_ms: now,
            audit_checksum: String::new(),
        };
        record.audit_checksum = compute_entitlement_checksum(&record);

        let rec_key = composite_key(tenant_id, &record.id);
        self.entitlements
            .put(&mut wtxn, &rec_key, &record)
            .map_err(|e| BillingError::Storage(format!("put entitlement failed: {e}")))?;

        if let Some(idem) = idempotency_key {
            let idem_key = create_idem_key(tenant_id, idem);
            self.idempotency
                .put(&mut wtxn, &idem_key, &record.id)
                .map_err(|e| BillingError::Storage(format!("put idempotency failed: {e}")))?;
        }

        let event = build_cloudevent(
            tenant_id,
            actor_id,
            &record.id,
            "entitlement.created",
            now,
            serde_json::json!({
                "entity": DOMAIN_ENTITY_F20,
                "contract": CONTRACT_SCHEMA_VERSION,
                "owner": CONTRACT_OWNER,
                "entitlement_id": record.id,
                "plan_tier": record.plan_tier,
                "quota_units": record.quota_units,
                "overage_policy": record.overage_policy,
                "version": record.version,
                "degraded_mode": record.degraded_mode,
            }),
        );
        let event_key = composite_key(tenant_id, &event.id);
        self.events
            .put(&mut wtxn, &event_key, &event)
            .map_err(|e| BillingError::Storage(format!("put event failed: {e}")))?;

        wtxn.commit()
            .map_err(|e| BillingError::Storage(format!("commit create_entitlement failed: {e}")))?;

        Ok(record)
    }

    /// Fetches a single tenant-scoped billing entitlement by ID.
    pub fn get_entitlement(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<BillingEntitlementRecord, BillingError> {
        validate_key_component("tenant_id", tenant_id)?;
        validate_key_component("id", id)?;

        let rtxn = self
            .env
            .read_txn()
            .map_err(|e| BillingError::Storage(format!("read_txn failed: {e}")))?;
        let key = composite_key(tenant_id, id);
        self.entitlements
            .get(&rtxn, &key)
            .map_err(|e| BillingError::Storage(format!("get entitlement failed: {e}")))?
            .ok_or_else(|| BillingError::NotFound(id.to_string()))
    }

    /// Lists all entitlements belonging strictly to `tenant_id`.
    pub fn list_entitlements(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<BillingEntitlementRecord>, BillingError> {
        validate_key_component("tenant_id", tenant_id)?;

        let rtxn = self
            .env
            .read_txn()
            .map_err(|e| BillingError::Storage(format!("read_txn failed: {e}")))?;
        let prefix = format!("{tenant_id}\0");
        let iter = self
            .entitlements
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| BillingError::Storage(format!("prefix_iter entitlements failed: {e}")))?;
        let mut results = Vec::new();
        for entry in iter {
            let (_, val) = entry
                .map_err(|e| BillingError::Storage(format!("iter entitlement failed: {e}")))?;
            results.push(val);
        }
        results.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(results)
    }

    /// Updates an entitlement with optimistic concurrency control (`expected_version`).
    pub fn update_entitlement(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        input: UpdateEntitlementInput,
    ) -> Result<BillingEntitlementRecord, BillingError> {
        validate_key_component("tenant_id", tenant_id)?;
        validate_non_empty("actor_id", actor_id)?;
        validate_key_component("id", id)?;

        if let Some(quota) = input.quota_units {
            validate_quota_units(quota)?;
        }
        if let Some(ref policy) = input.overage_policy {
            validate_overage_policy(policy)?;
        }
        if let Some(ref status) = input.status {
            validate_status(status)?;
        }
        if let Some(ref cust_id) = input.stripe_customer_id {
            validate_non_empty("stripe_customer_id", cust_id)?;
        }

        let key = composite_key(tenant_id, id);
        let mut wtxn = self
            .env
            .write_txn()
            .map_err(|e| BillingError::Storage(format!("write_txn failed: {e}")))?;

        let mut record = self
            .entitlements
            .get(&wtxn, &key)
            .map_err(|e| BillingError::Storage(format!("get entitlement failed: {e}")))?
            .ok_or_else(|| BillingError::NotFound(id.to_string()))?;

        if record.version != input.expected_version {
            return Err(BillingError::VersionConflict {
                expected: input.expected_version,
                actual: record.version,
            });
        }

        if let Some(tier) = input.plan_tier {
            record.plan_tier = tier;
        }
        if let Some(quota) = input.quota_units {
            record.quota_units = quota;
            record.overage_units = record.used_units.saturating_sub(record.quota_units);
        }
        if let Some(policy) = input.overage_policy {
            record.overage_policy = policy;
        }
        if let Some(status) = input.status {
            record.status = status;
        }
        if let Some(cust_id) = input.stripe_customer_id {
            record.stripe_customer_id = Some(cust_id);
        }

        let degraded_mode = self
            .degraded
            .get(&wtxn, tenant_id)
            .map_err(|e| BillingError::Storage(format!("get degraded failed: {e}")))?
            .unwrap_or(false);

        let now = now_epoch_ms();
        record.version += 1;
        record.degraded_mode = degraded_mode;
        record.updated_by = actor_id.to_string();
        record.updated_at_epoch_ms = now;
        record.audit_checksum = compute_entitlement_checksum(&record);

        self.entitlements
            .put(&mut wtxn, &key, &record)
            .map_err(|e| BillingError::Storage(format!("put entitlement failed: {e}")))?;

        let event = build_cloudevent(
            tenant_id,
            actor_id,
            &record.id,
            "entitlement.updated",
            now,
            serde_json::json!({
                "entitlement_id": record.id,
                "plan_tier": record.plan_tier,
                "quota_units": record.quota_units,
                "used_units": record.used_units,
                "overage_units": record.overage_units,
                "overage_policy": record.overage_policy,
                "status": record.status,
                "version": record.version,
                "degraded_mode": record.degraded_mode,
            }),
        );
        let event_key = composite_key(tenant_id, &event.id);
        self.events
            .put(&mut wtxn, &event_key, &event)
            .map_err(|e| BillingError::Storage(format!("put event failed: {e}")))?;

        wtxn.commit()
            .map_err(|e| BillingError::Storage(format!("commit update_entitlement failed: {e}")))?;

        Ok(record)
    }

    /// Cascadingly deletes an entitlement and its idempotency bindings without resurrection,
    /// while preserving the immutable `usage_ledger` and `events` audit trail.
    pub fn delete_entitlement(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
    ) -> Result<(), BillingError> {
        validate_key_component("tenant_id", tenant_id)?;
        validate_non_empty("actor_id", actor_id)?;
        validate_key_component("id", id)?;

        let key = composite_key(tenant_id, id);
        let mut wtxn = self
            .env
            .write_txn()
            .map_err(|e| BillingError::Storage(format!("write_txn failed: {e}")))?;

        let record = self
            .entitlements
            .get(&wtxn, &key)
            .map_err(|e| BillingError::Storage(format!("get entitlement failed: {e}")))?
            .ok_or_else(|| BillingError::NotFound(id.to_string()))?;

        self.entitlements
            .delete(&mut wtxn, &key)
            .map_err(|e| BillingError::Storage(format!("delete entitlement failed: {e}")))?;

        // Cascade-remove idempotency keys referencing this entitlement to prevent resurrection.
        if let Some(ref idem) = record.idempotency_key {
            let create_key = create_idem_key(tenant_id, idem);
            self.idempotency
                .delete(&mut wtxn, &create_key)
                .map_err(|e| BillingError::Storage(format!("delete create idem failed: {e}")))?;
        }
        let usage_idem_prefix = format!("{tenant_id}\0record_usage\0{id}\0");
        let usage_idem_keys: Vec<String> = {
            let iter = self
                .idempotency
                .prefix_iter(&wtxn, &usage_idem_prefix)
                .map_err(|e| BillingError::Storage(format!("prefix_iter idem failed: {e}")))?;
            let mut keys = Vec::new();
            for entry in iter {
                let (k, _) =
                    entry.map_err(|e| BillingError::Storage(format!("iter idem failed: {e}")))?;
                keys.push(k.to_string());
            }
            keys
        };
        for idem_k in usage_idem_keys {
            self.idempotency
                .delete(&mut wtxn, &idem_k)
                .map_err(|e| BillingError::Storage(format!("delete usage idem failed: {e}")))?;
        }

        let now = now_epoch_ms();
        let event = build_cloudevent(
            tenant_id,
            actor_id,
            &record.id,
            "entitlement.deleted",
            now,
            serde_json::json!({
                "entitlement_id": record.id,
                "plan_tier": record.plan_tier,
                "final_used_units": record.used_units,
                "final_overage_units": record.overage_units,
                "final_version": record.version,
            }),
        );
        let event_key = composite_key(tenant_id, &event.id);
        self.events
            .put(&mut wtxn, &event_key, &event)
            .map_err(|e| BillingError::Storage(format!("put delete event failed: {e}")))?;

        wtxn.commit()
            .map_err(|e| BillingError::Storage(format!("commit delete_entitlement failed: {e}")))?;

        Ok(())
    }

    /// Records metered usage against an entitlement, enforcing `hard_cap` vs `metered_overage`
    /// with optional `Idempotency-Key` deduplication and an immutable `usage_ledger` entry.
    pub fn record_usage(
        &self,
        tenant_id: &str,
        actor_id: &str,
        entitlement_id: &str,
        input: RecordUsageInput,
        idempotency_key: Option<&str>,
    ) -> Result<(BillingEntitlementRecord, UsageLedgerEntry), BillingError> {
        validate_key_component("tenant_id", tenant_id)?;
        validate_non_empty("actor_id", actor_id)?;
        validate_key_component("entitlement_id", entitlement_id)?;
        if input.units == 0 {
            return Err(BillingError::Validation("usage units must be greater than 0".to_string()));
        }
        validate_non_empty("meter_name", &input.meter_name)?;
        if let Some(idem) = idempotency_key {
            validate_key_component("idempotency_key", idem)?;
        }

        let window_key = match input.window_key {
            Some(w) => {
                validate_non_empty("window_key", &w)?;
                w
            }
            None => "current".to_string(),
        };

        let mut wtxn = self
            .env
            .write_txn()
            .map_err(|e| BillingError::Storage(format!("write_txn failed: {e}")))?;

        let rec_key = composite_key(tenant_id, entitlement_id);
        let mut record = self
            .entitlements
            .get(&wtxn, &rec_key)
            .map_err(|e| BillingError::Storage(format!("get entitlement failed: {e}")))?
            .ok_or_else(|| BillingError::NotFound(entitlement_id.to_string()))?;

        if let Some(idem) = idempotency_key {
            let idem_key = usage_idem_key(tenant_id, entitlement_id, idem);
            if let Some(existing_entry_id) = self
                .idempotency
                .get(&wtxn, &idem_key)
                .map_err(|e| BillingError::Storage(format!("get usage idem failed: {e}")))?
            {
                let ledger_key = composite_key(tenant_id, existing_entry_id);
                if let Some(existing_entry) = self
                    .usage_ledger
                    .get(&wtxn, &ledger_key)
                    .map_err(|e| BillingError::Storage(format!("get ledger entry failed: {e}")))?
                {
                    return Ok((record, existing_entry));
                }
            }
        }

        let new_used = record
            .used_units
            .checked_add(input.units)
            .ok_or_else(|| BillingError::Validation("used_units overflow".to_string()))?;

        let (new_overage_total, overage_units_added) = if record.overage_policy == "hard_cap" {
            if new_used > record.quota_units {
                return Err(BillingError::QuotaExceeded(format!(
                    "hard_cap exceeded for entitlement '{}': used {} + requested {} > quota {}",
                    record.id, record.used_units, input.units, record.quota_units
                )));
            }
            (0, 0)
        } else {
            let total_overage = new_used.saturating_sub(record.quota_units);
            let added = total_overage.saturating_sub(record.overage_units);
            (total_overage, added)
        };

        let degraded_mode = self
            .degraded
            .get(&wtxn, tenant_id)
            .map_err(|e| BillingError::Storage(format!("get degraded failed: {e}")))?
            .unwrap_or(false);

        let now = now_epoch_ms();
        record.used_units = new_used;
        record.overage_units = new_overage_total;
        record.version += 1;
        record.degraded_mode = degraded_mode;
        record.updated_by = actor_id.to_string();
        record.updated_at_epoch_ms = now;
        record.audit_checksum = compute_entitlement_checksum(&record);

        let entry_id = format!("{now:020}-{}", Uuid::new_v4());
        let mut ledger_entry = UsageLedgerEntry {
            entry_id: entry_id.clone(),
            tenant_id: tenant_id.to_string(),
            entitlement_id: entitlement_id.to_string(),
            actor_id: actor_id.to_string(),
            meter_name: input.meter_name,
            window_key,
            units: input.units,
            cumulative_used_units: record.used_units,
            overage_units_added,
            total_overage_units: record.overage_units,
            overage_policy: record.overage_policy.clone(),
            idempotency_key: idempotency_key.map(ToOwned::to_owned),
            degraded_mode,
            recorded_at_epoch_ms: now,
            entry_checksum: String::new(),
        };
        ledger_entry.entry_checksum = compute_usage_entry_checksum(&ledger_entry);

        self.entitlements
            .put(&mut wtxn, &rec_key, &record)
            .map_err(|e| BillingError::Storage(format!("put entitlement failed: {e}")))?;

        let ledger_key = composite_key(tenant_id, &ledger_entry.entry_id);
        self.usage_ledger
            .put(&mut wtxn, &ledger_key, &ledger_entry)
            .map_err(|e| BillingError::Storage(format!("put usage_ledger failed: {e}")))?;

        if let Some(idem) = idempotency_key {
            let idem_key = usage_idem_key(tenant_id, entitlement_id, idem);
            self.idempotency
                .put(&mut wtxn, &idem_key, &ledger_entry.entry_id)
                .map_err(|e| BillingError::Storage(format!("put usage idem failed: {e}")))?;
        }

        let event = build_cloudevent(
            tenant_id,
            actor_id,
            &record.id,
            "usage.recorded",
            now,
            serde_json::json!({
                "entry_id": ledger_entry.entry_id,
                "entitlement_id": record.id,
                "meter_name": ledger_entry.meter_name,
                "window_key": ledger_entry.window_key,
                "units": ledger_entry.units,
                "cumulative_used_units": ledger_entry.cumulative_used_units,
                "overage_units_added": ledger_entry.overage_units_added,
                "total_overage_units": ledger_entry.total_overage_units,
                "degraded_mode": ledger_entry.degraded_mode,
            }),
        );
        let event_key = composite_key(tenant_id, &event.id);
        self.events
            .put(&mut wtxn, &event_key, &event)
            .map_err(|e| BillingError::Storage(format!("put usage event failed: {e}")))?;

        wtxn.commit()
            .map_err(|e| BillingError::Storage(format!("commit record_usage failed: {e}")))?;

        Ok((record, ledger_entry))
    }

    /// Lists all immutable usage ledger entries for `tenant_id` in chronological order.
    pub fn list_usage_ledger(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<UsageLedgerEntry>, BillingError> {
        validate_key_component("tenant_id", tenant_id)?;

        let rtxn = self
            .env
            .read_txn()
            .map_err(|e| BillingError::Storage(format!("read_txn failed: {e}")))?;
        let prefix = format!("{tenant_id}\0");
        let iter = self
            .usage_ledger
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| BillingError::Storage(format!("prefix_iter usage_ledger failed: {e}")))?;
        let mut results = Vec::new();
        for entry in iter {
            let (_, val) = entry
                .map_err(|e| BillingError::Storage(format!("iter usage_ledger failed: {e}")))?;
            results.push(val);
        }
        results.sort_by(|a, b| {
            a.recorded_at_epoch_ms
                .cmp(&b.recorded_at_epoch_ms)
                .then_with(|| a.entry_id.cmp(&b.entry_id))
        });
        Ok(results)
    }

    /// Constant-time Stripe-style webhook HMAC-SHA256 verification over `"{timestamp}.{payload}"`.
    pub fn verify_stripe_webhook(
        timestamp: i64,
        payload: &str,
        signature_header: &str,
        webhook_secret: &[u8],
    ) -> Result<WebhookVerifyResult, BillingError> {
        verify_stripe_webhook(timestamp, payload, signature_header, webhook_secret)
    }

    /// Sets per-tenant `[SES-2]` degraded mode.
    pub fn set_degraded(&self, tenant_id: &str, degraded: bool) -> Result<(), BillingError> {
        validate_key_component("tenant_id", tenant_id)?;

        let mut wtxn = self
            .env
            .write_txn()
            .map_err(|e| BillingError::Storage(format!("write_txn failed: {e}")))?;
        self.degraded
            .put(&mut wtxn, tenant_id, &degraded)
            .map_err(|e| BillingError::Storage(format!("put degraded failed: {e}")))?;
        wtxn.commit().map_err(|e| BillingError::Storage(format!("commit degraded failed: {e}")))?;
        Ok(())
    }

    /// Returns whether `tenant_id` is currently in `[SES-2]` degraded mode.
    pub fn is_degraded(&self, tenant_id: &str) -> Result<bool, BillingError> {
        validate_key_component("tenant_id", tenant_id)?;

        let rtxn = self
            .env
            .read_txn()
            .map_err(|e| BillingError::Storage(format!("read_txn failed: {e}")))?;
        let state = self
            .degraded
            .get(&rtxn, tenant_id)
            .map_err(|e| BillingError::Storage(format!("get degraded failed: {e}")))?
            .unwrap_or(false);
        Ok(state)
    }

    /// Lists all immutable CloudEvents 1.0 audit envelopes for `tenant_id` in chronological order.
    pub fn list_events(&self, tenant_id: &str) -> Result<Vec<CloudEventEnvelope>, BillingError> {
        validate_key_component("tenant_id", tenant_id)?;

        let rtxn = self
            .env
            .read_txn()
            .map_err(|e| BillingError::Storage(format!("read_txn failed: {e}")))?;
        let prefix = format!("{tenant_id}\0");
        let iter = self
            .events
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| BillingError::Storage(format!("prefix_iter events failed: {e}")))?;
        let mut results = Vec::new();
        for entry in iter {
            let (_, val) =
                entry.map_err(|e| BillingError::Storage(format!("iter event failed: {e}")))?;
            results.push(val);
        }
        results.sort_by(|a, b| a.time_epoch_ms.cmp(&b.time_epoch_ms).then_with(|| a.id.cmp(&b.id)));
        Ok(results)
    }
}

fn composite_key(tenant_id: &str, id: &str) -> String {
    format!("{tenant_id}\0{id}")
}

fn create_idem_key(tenant_id: &str, idem: &str) -> String {
    format!("{tenant_id}\0create_entitlement\0{idem}")
}

fn usage_idem_key(tenant_id: &str, entitlement_id: &str, idem: &str) -> String {
    format!("{tenant_id}\0record_usage\0{entitlement_id}\0{idem}")
}

fn validate_key_component(field: &str, value: &str) -> Result<(), BillingError> {
    if value.trim().is_empty() {
        return Err(BillingError::Validation(format!("{field} must not be empty")));
    }
    if value.contains('\0') {
        return Err(BillingError::Validation(format!("{field} must not contain null bytes")));
    }
    Ok(())
}

fn validate_non_empty(field: &str, value: &str) -> Result<(), BillingError> {
    if value.trim().is_empty() {
        return Err(BillingError::Validation(format!("{field} must not be empty")));
    }
    Ok(())
}

fn validate_quota_units(quota_units: u64) -> Result<(), BillingError> {
    if quota_units == 0 {
        return Err(BillingError::Validation("quota_units must be greater than 0".to_string()));
    }
    Ok(())
}

fn validate_overage_policy(policy: &str) -> Result<(), BillingError> {
    if policy != "hard_cap" && policy != "metered_overage" {
        return Err(BillingError::Validation(format!(
            "overage_policy must be 'hard_cap' or 'metered_overage', got '{policy}'"
        )));
    }
    Ok(())
}

fn validate_status(status: &str) -> Result<(), BillingError> {
    if !matches!(status, "active" | "paused" | "suspended" | "canceled") {
        return Err(BillingError::Validation(format!(
            "status must be one of active, paused, suspended, canceled; got '{status}'"
        )));
    }
    Ok(())
}

fn now_epoch_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

fn build_cloudevent(
    tenant_id: &str,
    actor_id: &str,
    subject_id: &str,
    action: &str,
    time_epoch_ms: u64,
    data: serde_json::Value,
) -> CloudEventEnvelope {
    CloudEventEnvelope {
        specversion: "1.0".to_string(),
        id: format!("{time_epoch_ms:020}-{}", Uuid::new_v4()),
        source: CLOUDEVENT_SOURCE.to_string(),
        event_type: EVENT_TYPE_F20.to_string(),
        subject: format!("{tenant_id}/{subject_id}"),
        tenant_id: tenant_id.to_string(),
        actor_id: actor_id.to_string(),
        action: action.to_string(),
        time_epoch_ms,
        datacontenttype: "application/json".to_string(),
        data,
    }
}

fn compute_entitlement_checksum(record: &BillingEntitlementRecord) -> String {
    let mut hasher = Sha256::new();
    hasher.update(record.id.as_bytes());
    hasher.update(b"|");
    hasher.update(record.tenant_id.as_bytes());
    hasher.update(b"|");
    hasher.update(record.plan_tier.as_str().as_bytes());
    hasher.update(b"|");
    hasher.update(record.quota_units.to_le_bytes());
    hasher.update(record.used_units.to_le_bytes());
    hasher.update(record.overage_units.to_le_bytes());
    hasher.update(record.overage_policy.as_bytes());
    hasher.update(b"|");
    hasher.update(record.status.as_bytes());
    hasher.update(b"|");
    hasher.update(record.version.to_le_bytes());
    hasher.update([u8::from(record.degraded_mode)]);
    hex::encode(hasher.finalize())
}

fn compute_usage_entry_checksum(entry: &UsageLedgerEntry) -> String {
    let mut hasher = Sha256::new();
    hasher.update(entry.entry_id.as_bytes());
    hasher.update(b"|");
    hasher.update(entry.tenant_id.as_bytes());
    hasher.update(b"|");
    hasher.update(entry.entitlement_id.as_bytes());
    hasher.update(b"|");
    hasher.update(entry.meter_name.as_bytes());
    hasher.update(b"|");
    hasher.update(entry.window_key.as_bytes());
    hasher.update(entry.units.to_le_bytes());
    hasher.update(entry.cumulative_used_units.to_le_bytes());
    hasher.update(entry.overage_units_added.to_le_bytes());
    hasher.update(entry.total_overage_units.to_le_bytes());
    hasher.update(entry.recorded_at_epoch_ms.to_le_bytes());
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn sign_stripe_header(timestamp: i64, payload: &str, secret: &[u8]) -> String {
        let mut mac = HmacSha256::new_from_slice(secret).expect("valid test hmac key");
        mac.update(format!("{timestamp}.{payload}").as_bytes());
        let sig = hex::encode(mac.finalize().into_bytes());
        format!("t={timestamp},v1={sig}")
    }

    #[test]
    fn test_01_entitlement_crud_lifecycle() {
        let dir = tempdir().expect("tempdir");
        let store = BillingMeteringStore::open(dir.path()).expect("open store");

        let created = store
            .create_entitlement(
                "tenant-alpha",
                "actor-admin",
                CreateEntitlementInput {
                    plan_tier: PlanTier::Pro,
                    quota_units: 10_000,
                    overage_policy: "hard_cap".to_string(),
                    window_label: Some("monthly".to_string()),
                    stripe_customer_id: Some("cus_alpha_001".to_string()),
                },
                Some("idem-create-1"),
            )
            .expect("create entitlement");

        assert_eq!(created.entity_name, DOMAIN_ENTITY_F20);
        assert_eq!(created.contract_version, CONTRACT_SCHEMA_VERSION);
        assert_eq!(created.plan_tier, PlanTier::Pro);
        assert_eq!(created.quota_units, 10_000);
        assert_eq!(created.used_units, 0);
        assert_eq!(created.version, 1);
        assert!(!created.audit_checksum.is_empty());

        let fetched = store.get_entitlement("tenant-alpha", &created.id).expect("get entitlement");
        assert_eq!(fetched, created);

        let listed = store.list_entitlements("tenant-alpha").expect("list");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, created.id);

        let updated = store
            .update_entitlement(
                "tenant-alpha",
                "actor-ops",
                &created.id,
                UpdateEntitlementInput {
                    expected_version: 1,
                    plan_tier: Some(PlanTier::Enterprise),
                    quota_units: Some(50_000),
                    overage_policy: Some("metered_overage".to_string()),
                    status: Some("active".to_string()),
                    stripe_customer_id: None,
                },
            )
            .expect("update entitlement");

        assert_eq!(updated.version, 2);
        assert_eq!(updated.plan_tier, PlanTier::Enterprise);
        assert_eq!(updated.quota_units, 50_000);
        assert_eq!(updated.overage_policy, "metered_overage");
        assert_ne!(updated.audit_checksum, created.audit_checksum);

        let events = store.list_events("tenant-alpha").expect("list events");
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].event_type, EVENT_TYPE_F20);
        assert_eq!(events[0].action, "entitlement.created");
        assert_eq!(events[1].action, "entitlement.updated");
    }

    #[test]
    fn test_02_usage_aggregation_windowed() {
        let dir = tempdir().expect("tempdir");
        let store = BillingMeteringStore::open(dir.path()).expect("open store");

        let ent = store
            .create_entitlement(
                "tenant-agg",
                "actor-1",
                CreateEntitlementInput {
                    plan_tier: PlanTier::Pro,
                    quota_units: 1_000,
                    overage_policy: "hard_cap".to_string(),
                    window_label: None,
                    stripe_customer_id: None,
                },
                None,
            )
            .expect("create");

        let (r1, e1) = store
            .record_usage(
                "tenant-agg",
                "meter-svc",
                &ent.id,
                RecordUsageInput {
                    units: 250,
                    meter_name: "transcription_minutes".to_string(),
                    window_key: Some("2026-12".to_string()),
                },
                None,
            )
            .expect("usage 1");
        assert_eq!(r1.used_units, 250);
        assert_eq!(e1.cumulative_used_units, 250);
        assert_eq!(e1.window_key, "2026-12");

        let (r2, e2) = store
            .record_usage(
                "tenant-agg",
                "meter-svc",
                &ent.id,
                RecordUsageInput {
                    units: 400,
                    meter_name: "transcription_minutes".to_string(),
                    window_key: Some("2026-12".to_string()),
                },
                None,
            )
            .expect("usage 2");
        assert_eq!(r2.used_units, 650);
        assert_eq!(r2.overage_units, 0);
        assert_eq!(e2.cumulative_used_units, 650);

        let ledger = store.list_usage_ledger("tenant-agg").expect("ledger");
        assert_eq!(ledger.len(), 2);
        assert_eq!(ledger[0].units + ledger[1].units, 650);
    }

    #[test]
    fn test_03_hard_cap_quota_exceeded_429() {
        let dir = tempdir().expect("tempdir");
        let store = BillingMeteringStore::open(dir.path()).expect("open store");

        let ent = store
            .create_entitlement(
                "tenant-cap",
                "actor-1",
                CreateEntitlementInput {
                    plan_tier: PlanTier::Free,
                    quota_units: 100,
                    overage_policy: "hard_cap".to_string(),
                    window_label: None,
                    stripe_customer_id: None,
                },
                None,
            )
            .expect("create");

        let (after_first, _) = store
            .record_usage(
                "tenant-cap",
                "meter-svc",
                &ent.id,
                RecordUsageInput {
                    units: 80,
                    meter_name: "api_calls".to_string(),
                    window_key: None,
                },
                None,
            )
            .expect("usage within cap");
        assert_eq!(after_first.used_units, 80);

        let err = store
            .record_usage(
                "tenant-cap",
                "meter-svc",
                &ent.id,
                RecordUsageInput {
                    units: 25,
                    meter_name: "api_calls".to_string(),
                    window_key: None,
                },
                None,
            )
            .expect_err("must reject over hard_cap");

        assert!(matches!(err, BillingError::QuotaExceeded(_)));
        assert_eq!(err.http_status_code(), 429);

        // Verify atomic rollback: used_units and ledger remain unchanged.
        let reloaded = store.get_entitlement("tenant-cap", &ent.id).expect("reload");
        assert_eq!(reloaded.used_units, 80);
        assert_eq!(store.list_usage_ledger("tenant-cap").expect("ledger").len(), 1);
    }

    #[test]
    fn test_04_metered_overage_allows_and_tracks_overage() {
        let dir = tempdir().expect("tempdir");
        let store = BillingMeteringStore::open(dir.path()).expect("open store");

        let ent = store
            .create_entitlement(
                "tenant-overage",
                "actor-1",
                CreateEntitlementInput {
                    plan_tier: PlanTier::Enterprise,
                    quota_units: 500,
                    overage_policy: "metered_overage".to_string(),
                    window_label: Some("monthly".to_string()),
                    stripe_customer_id: Some("cus_ent_99".to_string()),
                },
                None,
            )
            .expect("create");

        let (r1, e1) = store
            .record_usage(
                "tenant-overage",
                "meter-svc",
                &ent.id,
                RecordUsageInput {
                    units: 620,
                    meter_name: "summary_tokens".to_string(),
                    window_key: Some("2026-12".to_string()),
                },
                None,
            )
            .expect("first overage");
        assert_eq!(r1.used_units, 620);
        assert_eq!(r1.overage_units, 120);
        assert_eq!(e1.overage_units_added, 120);
        assert_eq!(e1.total_overage_units, 120);

        let (r2, e2) = store
            .record_usage(
                "tenant-overage",
                "meter-svc",
                &ent.id,
                RecordUsageInput {
                    units: 80,
                    meter_name: "summary_tokens".to_string(),
                    window_key: Some("2026-12".to_string()),
                },
                None,
            )
            .expect("second overage");
        assert_eq!(r2.used_units, 700);
        assert_eq!(r2.overage_units, 200);
        assert_eq!(e2.overage_units_added, 80);
        assert_eq!(e2.total_overage_units, 200);
    }

    #[test]
    fn test_05_stripe_webhook_hmac_verify_pass() {
        let ts = 1_766_100_000_i64;
        let payload = r#"{"id":"evt_123","type":"invoice.paid","amount_paid":4900}"#;
        let test_secret = b"ephemeral_unit_test_webhook_key_bytes";
        let header = sign_stripe_header(ts, payload, test_secret);

        let result = BillingMeteringStore::verify_stripe_webhook(ts, payload, &header, test_secret)
            .expect("valid webhook signature must verify");

        assert!(result.verified);
        assert_eq!(result.timestamp, ts);
        assert_eq!(result.scheme, "v1");
        assert_eq!(result.signature_hex.len(), 64);
        assert_eq!(result.payload_sha256.len(), 64);
    }

    #[test]
    fn test_06_stripe_webhook_hmac_verify_fail_and_tampered() {
        let ts = 1_766_100_001_i64;
        let payload = r#"{"id":"evt_456","type":"customer.subscription.updated"}"#;
        let test_secret = b"ephemeral_unit_test_webhook_key_a";
        let wrong_secret = b"ephemeral_unit_test_webhook_key_b";
        let header = sign_stripe_header(ts, payload, test_secret);

        // Wrong secret fails
        let err_secret =
            verify_stripe_webhook(ts, payload, &header, wrong_secret).expect_err("wrong secret");
        assert!(matches!(err_secret, BillingError::InvalidSignature(_)));
        assert_eq!(err_secret.http_status_code(), 401);

        // Tampered payload fails
        let tampered_payload = r#"{"id":"evt_456","type":"customer.subscription.deleted"}"#;
        let err_payload = verify_stripe_webhook(ts, tampered_payload, &header, test_secret)
            .expect_err("tampered payload");
        assert!(matches!(err_payload, BillingError::InvalidSignature(_)));

        // Tampered timestamp fails
        let err_ts = verify_stripe_webhook(ts + 1, payload, &header, test_secret)
            .expect_err("tampered timestamp");
        assert!(matches!(err_ts, BillingError::InvalidSignature(_)));

        // Malformed header fails
        let err_hdr = verify_stripe_webhook(ts, payload, "t=123,v0=deadbeef", test_secret)
            .expect_err("missing v1");
        assert!(matches!(err_hdr, BillingError::InvalidSignature(_)));
    }

    #[test]
    fn test_07_restart_persistence_across_reopen() {
        let dir = tempdir().expect("tempdir");
        let ent_id = {
            let store = BillingMeteringStore::open(dir.path()).expect("open 1");
            store.set_degraded("tenant-persist", true).expect("set degraded");
            let ent = store
                .create_entitlement(
                    "tenant-persist",
                    "actor-boot",
                    CreateEntitlementInput {
                        plan_tier: PlanTier::Pro,
                        quota_units: 2_500,
                        overage_policy: "metered_overage".to_string(),
                        window_label: Some("monthly".to_string()),
                        stripe_customer_id: Some("cus_persist_1".to_string()),
                    },
                    Some("idem-persist-create"),
                )
                .expect("create");
            store
                .record_usage(
                    "tenant-persist",
                    "meter-svc",
                    &ent.id,
                    RecordUsageInput {
                        units: 300,
                        meter_name: "notes_indexed".to_string(),
                        window_key: Some("2026-12".to_string()),
                    },
                    Some("idem-persist-usage"),
                )
                .expect("record usage");
            ent.id
        };

        // Reopen from disk and verify full durability.
        let reopened = BillingMeteringStore::open(dir.path()).expect("reopen");
        assert!(reopened.is_degraded("tenant-persist").expect("degraded"));
        let ent = reopened.get_entitlement("tenant-persist", &ent_id).expect("get after reopen");
        assert_eq!(ent.used_units, 300);
        assert_eq!(ent.version, 2);
        assert!(ent.degraded_mode);
        assert_eq!(reopened.list_usage_ledger("tenant-persist").expect("ledger").len(), 1);
        assert_eq!(reopened.list_events("tenant-persist").expect("events").len(), 2);
    }

    #[test]
    fn test_08_idempotency_key_replay_create_and_usage() {
        let dir = tempdir().expect("tempdir");
        let store = BillingMeteringStore::open(dir.path()).expect("open");

        let first = store
            .create_entitlement(
                "tenant-idem",
                "actor-1",
                CreateEntitlementInput {
                    plan_tier: PlanTier::Pro,
                    quota_units: 1_000,
                    overage_policy: "hard_cap".to_string(),
                    window_label: None,
                    stripe_customer_id: None,
                },
                Some("req-create-abc"),
            )
            .expect("first create");

        let replay = store
            .create_entitlement(
                "tenant-idem",
                "actor-1",
                CreateEntitlementInput {
                    plan_tier: PlanTier::Enterprise,
                    quota_units: 9_999,
                    overage_policy: "metered_overage".to_string(),
                    window_label: None,
                    stripe_customer_id: None,
                },
                Some("req-create-abc"),
            )
            .expect("replayed create");

        assert_eq!(first.id, replay.id);
        assert_eq!(replay.plan_tier, PlanTier::Pro);
        assert_eq!(store.list_entitlements("tenant-idem").expect("list").len(), 1);

        let (rec1, u1) = store
            .record_usage(
                "tenant-idem",
                "meter-svc",
                &first.id,
                RecordUsageInput {
                    units: 125,
                    meter_name: "ai_minutes".to_string(),
                    window_key: None,
                },
                Some("req-usage-xyz"),
            )
            .expect("first usage");

        let (rec2, u2) = store
            .record_usage(
                "tenant-idem",
                "meter-svc",
                &first.id,
                RecordUsageInput {
                    units: 125,
                    meter_name: "ai_minutes".to_string(),
                    window_key: None,
                },
                Some("req-usage-xyz"),
            )
            .expect("replayed usage");

        assert_eq!(u1.entry_id, u2.entry_id);
        assert_eq!(rec1.used_units, 125);
        assert_eq!(rec2.used_units, 125);
        assert_eq!(store.list_usage_ledger("tenant-idem").expect("ledger").len(), 1);
    }

    #[test]
    fn test_09_optimistic_locking_version_conflict_409() {
        let dir = tempdir().expect("tempdir");
        let store = BillingMeteringStore::open(dir.path()).expect("open");

        let ent = store
            .create_entitlement(
                "tenant-lock",
                "actor-1",
                CreateEntitlementInput {
                    plan_tier: PlanTier::Free,
                    quota_units: 500,
                    overage_policy: "hard_cap".to_string(),
                    window_label: None,
                    stripe_customer_id: None,
                },
                None,
            )
            .expect("create");

        let updated = store
            .update_entitlement(
                "tenant-lock",
                "actor-1",
                &ent.id,
                UpdateEntitlementInput {
                    expected_version: 1,
                    plan_tier: Some(PlanTier::Pro),
                    quota_units: Some(2_000),
                    overage_policy: None,
                    status: None,
                    stripe_customer_id: None,
                },
            )
            .expect("update v1 -> v2");
        assert_eq!(updated.version, 2);

        let conflict = store
            .update_entitlement(
                "tenant-lock",
                "actor-2",
                &ent.id,
                UpdateEntitlementInput {
                    expected_version: 1,
                    plan_tier: Some(PlanTier::Enterprise),
                    quota_units: None,
                    overage_policy: None,
                    status: None,
                    stripe_customer_id: None,
                },
            )
            .expect_err("stale version must conflict");

        assert!(matches!(conflict, BillingError::VersionConflict { expected: 1, actual: 2 }));
        assert_eq!(conflict.http_status_code(), 409);
    }

    #[test]
    fn test_10_tenant_idor_isolation() {
        let dir = tempdir().expect("tempdir");
        let store = BillingMeteringStore::open(dir.path()).expect("open");

        let ent_a = store
            .create_entitlement(
                "tenant-a",
                "actor-a",
                CreateEntitlementInput {
                    plan_tier: PlanTier::Pro,
                    quota_units: 1_000,
                    overage_policy: "hard_cap".to_string(),
                    window_label: None,
                    stripe_customer_id: None,
                },
                None,
            )
            .expect("create a");

        store
            .record_usage(
                "tenant-a",
                "actor-a",
                &ent_a.id,
                RecordUsageInput { units: 50, meter_name: "calls".to_string(), window_key: None },
                None,
            )
            .expect("usage a");

        // Tenant B cannot read, list, update, meter, or delete tenant A's entitlement.
        assert!(matches!(
            store.get_entitlement("tenant-b", &ent_a.id),
            Err(BillingError::NotFound(_))
        ));
        assert!(store.list_entitlements("tenant-b").expect("list b").is_empty());
        assert!(store.list_usage_ledger("tenant-b").expect("ledger b").is_empty());
        assert!(store.list_events("tenant-b").expect("events b").is_empty());
        assert!(matches!(
            store.update_entitlement(
                "tenant-b",
                "actor-b",
                &ent_a.id,
                UpdateEntitlementInput {
                    expected_version: 2,
                    plan_tier: Some(PlanTier::Free),
                    quota_units: None,
                    overage_policy: None,
                    status: None,
                    stripe_customer_id: None,
                },
            ),
            Err(BillingError::NotFound(_))
        ));
        assert!(matches!(
            store.record_usage(
                "tenant-b",
                "actor-b",
                &ent_a.id,
                RecordUsageInput { units: 10, meter_name: "calls".to_string(), window_key: None },
                None,
            ),
            Err(BillingError::NotFound(_))
        ));
        assert!(matches!(
            store.delete_entitlement("tenant-b", "actor-b", &ent_a.id),
            Err(BillingError::NotFound(_))
        ));
    }

    #[test]
    fn test_11_cascading_delete_no_resurrection_and_ledger_survival() {
        let dir = tempdir().expect("tempdir");
        let store = BillingMeteringStore::open(dir.path()).expect("open");

        let ent = store
            .create_entitlement(
                "tenant-del",
                "actor-1",
                CreateEntitlementInput {
                    plan_tier: PlanTier::Pro,
                    quota_units: 1_000,
                    overage_policy: "metered_overage".to_string(),
                    window_label: None,
                    stripe_customer_id: None,
                },
                Some("idem-del-create"),
            )
            .expect("create");

        store
            .record_usage(
                "tenant-del",
                "meter-svc",
                &ent.id,
                RecordUsageInput {
                    units: 200,
                    meter_name: "seats".to_string(),
                    window_key: Some("2026-12".to_string()),
                },
                Some("idem-del-usage"),
            )
            .expect("usage");

        store.delete_entitlement("tenant-del", "actor-admin", &ent.id).expect("delete entitlement");

        // Entitlement is gone and cannot be resurrected by get/update/record_usage/delete.
        assert!(matches!(
            store.get_entitlement("tenant-del", &ent.id),
            Err(BillingError::NotFound(_))
        ));
        assert!(store.list_entitlements("tenant-del").expect("list").is_empty());
        assert!(matches!(
            store.record_usage(
                "tenant-del",
                "meter-svc",
                &ent.id,
                RecordUsageInput { units: 10, meter_name: "seats".to_string(), window_key: None },
                Some("idem-del-usage"),
            ),
            Err(BillingError::NotFound(_))
        ));
        assert!(matches!(
            store.update_entitlement(
                "tenant-del",
                "actor-admin",
                &ent.id,
                UpdateEntitlementInput {
                    expected_version: 2,
                    plan_tier: Some(PlanTier::Enterprise),
                    quota_units: None,
                    overage_policy: None,
                    status: None,
                    stripe_customer_id: None,
                },
            ),
            Err(BillingError::NotFound(_))
        ));

        // Immutable usage ledger and CloudEvents audit trail survive deletion.
        let ledger = store.list_usage_ledger("tenant-del").expect("ledger survives");
        assert_eq!(ledger.len(), 1);
        assert_eq!(ledger[0].entitlement_id, ent.id);
        assert_eq!(ledger[0].units, 200);

        let events = store.list_events("tenant-del").expect("events survive");
        assert_eq!(events.len(), 3);
        assert_eq!(events[0].action, "entitlement.created");
        assert_eq!(events[1].action, "usage.recorded");
        assert_eq!(events[2].action, "entitlement.deleted");
    }

    #[test]
    fn test_12_per_tenant_degraded_mode_ses2() {
        let dir = tempdir().expect("tempdir");
        let store = BillingMeteringStore::open(dir.path()).expect("open");

        assert!(!store.is_degraded("tenant-deg").expect("default false"));
        assert!(!store.is_degraded("tenant-healthy").expect("default false"));

        store.set_degraded("tenant-deg", true).expect("enable degraded");
        assert!(store.is_degraded("tenant-deg").expect("degraded true"));
        assert!(!store.is_degraded("tenant-healthy").expect("other tenant unaffected"));

        let ent = store
            .create_entitlement(
                "tenant-deg",
                "actor-1",
                CreateEntitlementInput {
                    plan_tier: PlanTier::Pro,
                    quota_units: 500,
                    overage_policy: "hard_cap".to_string(),
                    window_label: None,
                    stripe_customer_id: None,
                },
                None,
            )
            .expect("create while degraded");
        assert!(ent.degraded_mode);

        let (rec, entry) = store
            .record_usage(
                "tenant-deg",
                "meter-svc",
                &ent.id,
                RecordUsageInput { units: 40, meter_name: "calls".to_string(), window_key: None },
                None,
            )
            .expect("usage while degraded");
        assert!(rec.degraded_mode);
        assert!(entry.degraded_mode);

        store.set_degraded("tenant-deg", false).expect("clear degraded");
        assert!(!store.is_degraded("tenant-deg").expect("degraded false"));
    }
}
