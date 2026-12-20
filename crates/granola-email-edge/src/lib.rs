//! Granola `R24-F26` — R25 Branded Email Edge & Inbound Reply Pipe (`contracts.download.rpc.v1`).
//!
//! Provides ACID LMDB (`heed`) persistence for branded email delivery records
//! (`granola_comms_delivery_log_f26`), HMAC-SHA256 DKIM signatures and tenant-bound inbound reply
//! pipe tokens with constant-time verification, `< 120ms` enqueue latency SLA evaluation,
//! per-tenant sliding-window circuit breaker (5 failures in 30s), adaptive token-bucket rate
//! limiter, `Idempotency-Key` deduplication, optimistic locking, per-tenant degraded-mode flags,
//! cascading deletes without resurrection, and an immutable CloudEvents 1.0 audit ledger.

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use heed::types::{SerdeJson, Str};
use heed::{Database, Env, EnvOpenOptions, WithoutTls};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use thiserror::Error;
use uuid::Uuid;

pub const FEATURE_ID: &str = "R24-F26";
pub const CONTRACT_ID: &str = "contracts.download.rpc.v1";
pub const CLOUDEVENT_TYPE: &str = "com.strataiq.r24.r25_branded_email_edge_inbound_reply_pipe.v1";
pub const TABLE_NAME: &str = "granola_comms_delivery_log_f26";

const KEY_SEP: &str = "::";
const MAX_LMDB_DBS: u32 = 8;
const LMDB_MAP_SIZE: usize = 64 * 1024 * 1024;
const SLA_MAX_ENQUEUE_LATENCY_MS: u64 = 120;
const CIRCUIT_FAILURE_THRESHOLD: usize = 5;
const CIRCUIT_WINDOW: Duration = Duration::from_secs(30);
const DEFAULT_BUCKET_CAPACITY: f64 = 20.0;
const DEFAULT_REFILL_PER_SEC: f64 = 10.0;
const VALID_STATUSES: &[&str] =
    &["queued", "dispatched", "delivered", "bounced", "degraded_spooled"];

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Error)]
pub enum EmailEdgeError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("email delivery not found: {0}")]
    NotFound(String),
    #[error("version conflict: expected {expected}, actual {actual}")]
    VersionConflict { expected: u64, actual: u64 },
    #[error("rate limited: {0}")]
    RateLimited(String),
    #[error("circuit open: {0}")]
    CircuitOpen(String),
    #[error("storage error: {0}")]
    Storage(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateEmailDeliveryInput {
    pub from_domain: String,
    pub recipient_email: String,
    pub subject: String,
    pub body_sha256: String,
    pub mta_sts_enforced: bool,
    pub enqueue_latency_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateEmailDeliveryInput {
    pub expected_version: u64,
    pub status: Option<String>,
    pub enqueue_latency_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EmailDeliveryRecord {
    pub id: String,
    pub tenant_id: String,
    pub from_domain: String,
    pub recipient_email: String,
    pub subject: String,
    pub body_sha256: String,
    pub mta_sts_enforced: bool,
    pub dkim_hmac_signature: String,
    pub reply_pipe_token: String,
    pub enqueue_latency_ms: u64,
    pub sla_met: bool,
    pub status: String,
    pub version: u64,
    pub created_by: String,
    pub updated_by: String,
    pub created_at: u64,
    pub updated_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CloudEventEnvelope {
    pub specversion: String,
    pub id: String,
    #[serde(rename = "type")]
    pub event_type: String,
    pub source: String,
    pub subject: String,
    pub time: u64,
    pub tenant_id: String,
    pub actor_id: String,
    pub action: String,
    pub data: serde_json::Value,
}

#[derive(Debug, Clone)]
struct TokenBucket {
    tokens: f64,
    capacity: f64,
    refill_per_sec: f64,
    last_refill: Instant,
}

impl TokenBucket {
    fn new(capacity: f64, refill_per_sec: f64) -> Self {
        Self { tokens: capacity, capacity, refill_per_sec, last_refill: Instant::now() }
    }

    fn try_consume(&mut self, amount: f64, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.last_refill).as_secs_f64();
        self.tokens = (self.tokens + elapsed * self.refill_per_sec).min(self.capacity);
        self.last_refill = now;
        if self.tokens >= amount {
            self.tokens -= amount;
            true
        } else {
            false
        }
    }
}

fn new_hmac(signing_secret: &[u8]) -> Result<HmacSha256, EmailEdgeError> {
    if signing_secret.is_empty() {
        return Err(EmailEdgeError::Validation("signing_secret must not be empty".to_string()));
    }
    HmacSha256::new_from_slice(signing_secret)
        .map_err(|e| EmailEdgeError::Validation(format!("invalid signing secret: {e}")))
}

fn compute_dkim_signature(
    record: &EmailDeliveryRecord,
    signing_secret: &[u8],
) -> Result<String, EmailEdgeError> {
    let mut mac = new_hmac(signing_secret)?;
    mac.update(b"dkim-v1\0");
    mac.update(record.tenant_id.as_bytes());
    mac.update(b"\0");
    mac.update(record.id.as_bytes());
    mac.update(b"\0");
    mac.update(record.from_domain.as_bytes());
    mac.update(b"\0");
    mac.update(record.recipient_email.as_bytes());
    mac.update(b"\0");
    mac.update(record.subject.as_bytes());
    mac.update(b"\0");
    mac.update(record.body_sha256.as_bytes());
    mac.update(b"\0");
    mac.update(if record.mta_sts_enforced { b"1" } else { b"0" });
    Ok(hex::encode(mac.finalize().into_bytes()))
}

fn compute_reply_pipe_token(
    tenant_id: &str,
    id: &str,
    signing_secret: &[u8],
) -> Result<String, EmailEdgeError> {
    let mut mac = new_hmac(signing_secret)?;
    mac.update(b"reply-pipe-v1\0");
    mac.update(tenant_id.as_bytes());
    mac.update(b"\0");
    mac.update(id.as_bytes());
    Ok(hex::encode(mac.finalize().into_bytes()))
}

fn verify_hmac_hex_constant_time(
    expected_hex: &str,
    provided_hex: &str,
    signing_secret: &[u8],
) -> Result<bool, EmailEdgeError> {
    let Ok(expected_bytes) = hex::decode(expected_hex) else {
        return Ok(false);
    };
    let Ok(provided_bytes) = hex::decode(provided_hex) else {
        return Ok(false);
    };
    let mut mac = new_hmac(signing_secret)?;
    mac.update(&expected_bytes);
    let expected_tag = mac.finalize().into_bytes();

    let mut verifier = new_hmac(signing_secret)?;
    verifier.update(&provided_bytes);
    Ok(verifier.verify_slice(&expected_tag).is_ok())
}

fn validate_non_empty_identifier(value: &str, field: &str) -> Result<String, EmailEdgeError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(EmailEdgeError::Validation(format!("{field} must not be empty")));
    }
    if trimmed.contains(KEY_SEP) {
        return Err(EmailEdgeError::Validation(format!("{field} must not contain '{KEY_SEP}'")));
    }
    Ok(trimmed.to_string())
}

fn validate_status(status: &str) -> Result<String, EmailEdgeError> {
    let trimmed = status.trim();
    if VALID_STATUSES.contains(&trimmed) {
        Ok(trimmed.to_string())
    } else {
        Err(EmailEdgeError::Validation(format!(
            "invalid status '{trimmed}'; allowed: {}",
            VALID_STATUSES.join(", ")
        )))
    }
}

fn validate_sha256_hex(digest: &str) -> Result<String, EmailEdgeError> {
    let normalized = digest.trim().to_ascii_lowercase();
    if normalized.len() != 64 || !normalized.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(EmailEdgeError::Validation(
            "body_sha256 must be a 64-character hexadecimal SHA-256 digest".to_string(),
        ));
    }
    Ok(normalized)
}

fn validate_domain(domain: &str) -> Result<String, EmailEdgeError> {
    let trimmed = domain.trim().to_ascii_lowercase();
    if trimmed.is_empty()
        || !trimmed.contains('.')
        || trimmed.starts_with('.')
        || trimmed.ends_with('.')
        || trimmed.contains(char::is_whitespace)
    {
        return Err(EmailEdgeError::Validation(
            "from_domain must be a valid domain name".to_string(),
        ));
    }
    Ok(trimmed)
}

fn validate_email(email: &str) -> Result<String, EmailEdgeError> {
    let trimmed = email.trim();
    let Some((local, domain)) = trimmed.split_once('@') else {
        return Err(EmailEdgeError::Validation("recipient_email must contain '@'".to_string()));
    };
    if local.is_empty() || domain.is_empty() || !domain.contains('.') || domain.contains('@') {
        return Err(EmailEdgeError::Validation(
            "recipient_email must be a valid email address".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_subject(subject: &str) -> Result<String, EmailEdgeError> {
    let trimmed = subject.trim();
    if trimmed.is_empty() {
        return Err(EmailEdgeError::Validation("subject must not be empty".to_string()));
    }
    if trimmed.contains('\r') || trimmed.contains('\n') {
        return Err(EmailEdgeError::Validation(
            "subject must not contain CRLF characters".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

fn is_sla_met(enqueue_latency_ms: u64) -> bool {
    enqueue_latency_ms < SLA_MAX_ENQUEUE_LATENCY_MS
}

pub struct EmailEdgeStore {
    env: Env<WithoutTls>,
    deliveries: Database<'static, Str, SerdeJson<EmailDeliveryRecord>>,
    idempotency: Database<'static, Str, SerdeJson<String>>,
    events: Database<'static, Str, SerdeJson<CloudEventEnvelope>>,
    degraded: Database<'static, Str, SerdeJson<bool>>,
    circuit_failures: Mutex<HashMap<String, VecDeque<Instant>>>,
    rate_limiters: Mutex<HashMap<String, TokenBucket>>,
    bucket_capacity: f64,
    bucket_refill_per_sec: f64,
}

impl EmailEdgeStore {
    pub fn open(path: &Path) -> Result<Self, EmailEdgeError> {
        Self::open_with_rate_limit(path, DEFAULT_BUCKET_CAPACITY, DEFAULT_REFILL_PER_SEC)
    }

    pub fn open_with_rate_limit(
        path: &Path,
        bucket_capacity: f64,
        bucket_refill_per_sec: f64,
    ) -> Result<Self, EmailEdgeError> {
        if bucket_capacity <= 0.0 || bucket_refill_per_sec < 0.0 {
            return Err(EmailEdgeError::Validation(
                "invalid rate limiter configuration".to_string(),
            ));
        }
        fs::create_dir_all(path).map_err(|e| EmailEdgeError::Storage(e.to_string()))?;
        let mut options = EnvOpenOptions::new().read_txn_without_tls();
        options.map_size(LMDB_MAP_SIZE).max_dbs(MAX_LMDB_DBS);
        // SAFETY: Environment is owned exclusively by this store instance with WithoutTls enabled.
        let env =
            unsafe { options.open(path) }.map_err(|e| EmailEdgeError::Storage(e.to_string()))?;
        let wtxn = env.write_txn().map_err(|e| EmailEdgeError::Storage(e.to_string()))?;
        let heed::CommitOrAbort::Commit((deliveries, idempotency, events, degraded)) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, heed::Error> {
                let deliveries = dbo.create_database(wtxn, Some("deliveries"))?;
                let idempotency = dbo.create_database(wtxn, Some("idempotency"))?;
                let events = dbo.create_database(wtxn, Some("events"))?;
                let degraded = dbo.create_database(wtxn, Some("degraded"))?;
                Ok(heed::CommitOrAbort::<_, ()>::Commit((
                    deliveries,
                    idempotency,
                    events,
                    degraded,
                )))
            })
            .map_err(|e| EmailEdgeError::Storage(format!("lmdb init failed: {e:?}")))?
        else {
            return Err(EmailEdgeError::Storage("lmdb init aborted".to_string()));
        };

        Ok(Self {
            env,
            deliveries,
            idempotency,
            events,
            degraded,
            circuit_failures: Mutex::new(HashMap::new()),
            rate_limiters: Mutex::new(HashMap::new()),
            bucket_capacity,
            bucket_refill_per_sec,
        })
    }

    fn now_secs() -> u64 {
        SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
    }

    fn composite_key(tenant_id: &str, id: &str) -> String {
        format!("{tenant_id}{KEY_SEP}{id}")
    }

    fn tenant_prefix(tenant_id: &str) -> String {
        format!("{tenant_id}{KEY_SEP}")
    }

    fn degraded_key(tenant_id: &str) -> String {
        Self::composite_key(tenant_id, "degraded")
    }

    fn check_circuit(&self, tenant_id: &str) -> Result<(), EmailEdgeError> {
        let now = Instant::now();
        let mut guard = self
            .circuit_failures
            .lock()
            .map_err(|_| EmailEdgeError::Storage("circuit breaker lock poisoned".to_string()))?;
        let window = guard.entry(tenant_id.to_string()).or_default();
        while let Some(ts) = window.front() {
            if now.saturating_duration_since(*ts) > CIRCUIT_WINDOW {
                window.pop_front();
            } else {
                break;
            }
        }
        if window.len() >= CIRCUIT_FAILURE_THRESHOLD {
            return Err(EmailEdgeError::CircuitOpen(format!(
                "circuit open for tenant '{tenant_id}' ({} failures in {}s)",
                window.len(),
                CIRCUIT_WINDOW.as_secs()
            )));
        }
        Ok(())
    }

    fn record_failure(&self, tenant_id: &str) {
        if let Ok(mut guard) = self.circuit_failures.lock() {
            let now = Instant::now();
            let window = guard.entry(tenant_id.to_string()).or_default();
            while let Some(ts) = window.front() {
                if now.saturating_duration_since(*ts) > CIRCUIT_WINDOW {
                    window.pop_front();
                } else {
                    break;
                }
            }
            window.push_back(now);
        }
    }

    fn clear_failures(&self, tenant_id: &str) {
        if let Ok(mut guard) = self.circuit_failures.lock() {
            guard.remove(tenant_id);
        }
    }

    fn check_rate_limit(&self, tenant_id: &str) -> Result<(), EmailEdgeError> {
        let now = Instant::now();
        let mut guard = self
            .rate_limiters
            .lock()
            .map_err(|_| EmailEdgeError::Storage("rate limiter lock poisoned".to_string()))?;
        let bucket = guard
            .entry(tenant_id.to_string())
            .or_insert_with(|| TokenBucket::new(self.bucket_capacity, self.bucket_refill_per_sec));
        if bucket.try_consume(1.0, now) {
            Ok(())
        } else {
            Err(EmailEdgeError::RateLimited(format!(
                "rate limit exceeded for tenant '{tenant_id}'"
            )))
        }
    }

    fn guard_request(&self, tenant_id: &str) -> Result<(), EmailEdgeError> {
        self.check_circuit(tenant_id)?;
        self.check_rate_limit(tenant_id)?;
        Ok(())
    }

    fn append_event(
        &self,
        wtxn: &mut heed::RwTxn<'_>,
        tenant_id: &str,
        actor_id: &str,
        subject_id: &str,
        action: &str,
        data: serde_json::Value,
    ) -> Result<(), EmailEdgeError> {
        let now = Self::now_secs();
        let event_id = Uuid::new_v4().to_string();
        let event = CloudEventEnvelope {
            specversion: "1.0".to_string(),
            id: event_id.clone(),
            event_type: CLOUDEVENT_TYPE.to_string(),
            source: format!("granola/{FEATURE_ID}/{TABLE_NAME}"),
            subject: subject_id.to_string(),
            time: now,
            tenant_id: tenant_id.to_string(),
            actor_id: actor_id.to_string(),
            action: action.to_string(),
            data,
        };
        let key = Self::composite_key(tenant_id, &format!("{now:020}{KEY_SEP}{event_id}"));
        self.events.put(wtxn, &key, &event).map_err(|e| EmailEdgeError::Storage(e.to_string()))
    }

    pub fn create_delivery(
        &self,
        tenant_id: &str,
        actor_id: &str,
        input: &CreateEmailDeliveryInput,
        signing_secret: &[u8],
        idempotency_key: Option<&str>,
    ) -> Result<EmailDeliveryRecord, EmailEdgeError> {
        let tenant = validate_non_empty_identifier(tenant_id, "tenant_id")?;
        let actor = validate_non_empty_identifier(actor_id, "actor_id")?;
        self.guard_request(&tenant)?;

        let from_domain = validate_domain(&input.from_domain)?;
        let recipient_email = validate_email(&input.recipient_email)?;
        let subject = validate_subject(&input.subject)?;
        let body_sha256 = validate_sha256_hex(&input.body_sha256)?;
        if signing_secret.is_empty() {
            return Err(EmailEdgeError::Validation("signing_secret must not be empty".to_string()));
        }
        let idem_key = match idempotency_key {
            Some(k) => Some(validate_non_empty_identifier(k, "idempotency_key")?),
            None => None,
        };

        let mut wtxn = self.env.write_txn().map_err(|e| {
            self.record_failure(&tenant);
            EmailEdgeError::Storage(e.to_string())
        })?;

        if let Some(ref key_suffix) = idem_key {
            let scoped_idem_key = Self::composite_key(&tenant, key_suffix);
            if let Some(existing_id) =
                self.idempotency.get(&wtxn, &scoped_idem_key).map_err(|e| {
                    self.record_failure(&tenant);
                    EmailEdgeError::Storage(e.to_string())
                })?
            {
                let delivery_key = Self::composite_key(&tenant, &existing_id);
                if let Some(existing_record) =
                    self.deliveries.get(&wtxn, &delivery_key).map_err(|e| {
                        self.record_failure(&tenant);
                        EmailEdgeError::Storage(e.to_string())
                    })?
                {
                    wtxn.commit().map_err(|e| EmailEdgeError::Storage(e.to_string()))?;
                    self.clear_failures(&tenant);
                    return Ok(existing_record);
                }
            }
        }

        let degraded = self
            .degraded
            .get(&wtxn, &Self::degraded_key(&tenant))
            .map_err(|e| {
                self.record_failure(&tenant);
                EmailEdgeError::Storage(e.to_string())
            })?
            .unwrap_or(false);

        let id = Uuid::new_v4().to_string();
        let now = Self::now_secs();
        let status = if degraded { "degraded_spooled" } else { "queued" }.to_string();

        let mut record = EmailDeliveryRecord {
            id: id.clone(),
            tenant_id: tenant.clone(),
            from_domain,
            recipient_email,
            subject,
            body_sha256,
            mta_sts_enforced: input.mta_sts_enforced,
            dkim_hmac_signature: String::new(),
            reply_pipe_token: String::new(),
            enqueue_latency_ms: input.enqueue_latency_ms,
            sla_met: is_sla_met(input.enqueue_latency_ms),
            status,
            version: 1,
            created_by: actor.clone(),
            updated_by: actor.clone(),
            created_at: now,
            updated_at: now,
        };
        record.dkim_hmac_signature = compute_dkim_signature(&record, signing_secret)?;
        record.reply_pipe_token = compute_reply_pipe_token(&tenant, &id, signing_secret)?;

        let delivery_key = Self::composite_key(&tenant, &id);
        self.deliveries.put(&mut wtxn, &delivery_key, &record).map_err(|e| {
            self.record_failure(&tenant);
            EmailEdgeError::Storage(e.to_string())
        })?;

        if let Some(key_suffix) = idem_key {
            let scoped_idem_key = Self::composite_key(&tenant, &key_suffix);
            self.idempotency.put(&mut wtxn, &scoped_idem_key, &id).map_err(|e| {
                self.record_failure(&tenant);
                EmailEdgeError::Storage(e.to_string())
            })?;
        }

        self.append_event(
            &mut wtxn,
            &tenant,
            &actor,
            &id,
            "created",
            serde_json::json!({
                "contract_id": CONTRACT_ID,
                "status": record.status,
                "sla_met": record.sla_met,
                "enqueue_latency_ms": record.enqueue_latency_ms,
                "mta_sts_enforced": record.mta_sts_enforced,
                "version": record.version,
            }),
        )?;

        wtxn.commit().map_err(|e| {
            self.record_failure(&tenant);
            EmailEdgeError::Storage(e.to_string())
        })?;
        self.clear_failures(&tenant);
        Ok(record)
    }

    pub fn get_delivery(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<EmailDeliveryRecord, EmailEdgeError> {
        let tenant = validate_non_empty_identifier(tenant_id, "tenant_id")?;
        let delivery_id = validate_non_empty_identifier(id, "id")?;
        self.guard_request(&tenant)?;

        let rtxn = self.env.read_txn().map_err(|e| {
            self.record_failure(&tenant);
            EmailEdgeError::Storage(e.to_string())
        })?;
        let key = Self::composite_key(&tenant, &delivery_id);
        let record = self.deliveries.get(&rtxn, &key).map_err(|e| {
            self.record_failure(&tenant);
            EmailEdgeError::Storage(e.to_string())
        })?;
        self.clear_failures(&tenant);
        record.ok_or(EmailEdgeError::NotFound(delivery_id))
    }

    pub fn list_deliveries(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<EmailDeliveryRecord>, EmailEdgeError> {
        let tenant = validate_non_empty_identifier(tenant_id, "tenant_id")?;
        self.guard_request(&tenant)?;

        let rtxn = self.env.read_txn().map_err(|e| {
            self.record_failure(&tenant);
            EmailEdgeError::Storage(e.to_string())
        })?;
        let prefix = Self::tenant_prefix(&tenant);
        let iter = self.deliveries.prefix_iter(&rtxn, &prefix).map_err(|e| {
            self.record_failure(&tenant);
            EmailEdgeError::Storage(e.to_string())
        })?;
        let mut results = Vec::new();
        for entry in iter {
            let (_, record) = entry.map_err(|e| {
                self.record_failure(&tenant);
                EmailEdgeError::Storage(e.to_string())
            })?;
            results.push(record);
        }
        self.clear_failures(&tenant);
        Ok(results)
    }

    pub fn update_delivery(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        input: &UpdateEmailDeliveryInput,
    ) -> Result<EmailDeliveryRecord, EmailEdgeError> {
        let tenant = validate_non_empty_identifier(tenant_id, "tenant_id")?;
        let actor = validate_non_empty_identifier(actor_id, "actor_id")?;
        let delivery_id = validate_non_empty_identifier(id, "id")?;
        self.guard_request(&tenant)?;

        let next_status = match input.status.as_deref() {
            Some(s) => Some(validate_status(s)?),
            None => None,
        };

        let mut wtxn = self.env.write_txn().map_err(|e| {
            self.record_failure(&tenant);
            EmailEdgeError::Storage(e.to_string())
        })?;
        let key = Self::composite_key(&tenant, &delivery_id);
        let Some(mut record) = self.deliveries.get(&wtxn, &key).map_err(|e| {
            self.record_failure(&tenant);
            EmailEdgeError::Storage(e.to_string())
        })?
        else {
            return Err(EmailEdgeError::NotFound(delivery_id));
        };

        if record.version != input.expected_version {
            return Err(EmailEdgeError::VersionConflict {
                expected: input.expected_version,
                actual: record.version,
            });
        }

        if let Some(status) = next_status {
            record.status = status;
        }
        if let Some(latency_ms) = input.enqueue_latency_ms {
            record.enqueue_latency_ms = latency_ms;
            record.sla_met = is_sla_met(latency_ms);
        }
        record.version = record.version.saturating_add(1);
        record.updated_by = actor.clone();
        record.updated_at = Self::now_secs();

        self.deliveries.put(&mut wtxn, &key, &record).map_err(|e| {
            self.record_failure(&tenant);
            EmailEdgeError::Storage(e.to_string())
        })?;

        self.append_event(
            &mut wtxn,
            &tenant,
            &actor,
            &delivery_id,
            "updated",
            serde_json::json!({
                "status": record.status,
                "sla_met": record.sla_met,
                "enqueue_latency_ms": record.enqueue_latency_ms,
                "version": record.version,
            }),
        )?;

        wtxn.commit().map_err(|e| {
            self.record_failure(&tenant);
            EmailEdgeError::Storage(e.to_string())
        })?;
        self.clear_failures(&tenant);
        Ok(record)
    }

    pub fn delete_delivery(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
    ) -> Result<(), EmailEdgeError> {
        let tenant = validate_non_empty_identifier(tenant_id, "tenant_id")?;
        let actor = validate_non_empty_identifier(actor_id, "actor_id")?;
        let delivery_id = validate_non_empty_identifier(id, "id")?;
        self.guard_request(&tenant)?;

        let mut wtxn = self.env.write_txn().map_err(|e| {
            self.record_failure(&tenant);
            EmailEdgeError::Storage(e.to_string())
        })?;
        let key = Self::composite_key(&tenant, &delivery_id);
        let Some(existing) = self.deliveries.get(&wtxn, &key).map_err(|e| {
            self.record_failure(&tenant);
            EmailEdgeError::Storage(e.to_string())
        })?
        else {
            return Err(EmailEdgeError::NotFound(delivery_id));
        };

        self.deliveries.delete(&mut wtxn, &key).map_err(|e| {
            self.record_failure(&tenant);
            EmailEdgeError::Storage(e.to_string())
        })?;

        let prefix = Self::tenant_prefix(&tenant);
        let mut idem_keys_to_delete = Vec::new();
        {
            let iter = self.idempotency.prefix_iter(&wtxn, &prefix).map_err(|e| {
                self.record_failure(&tenant);
                EmailEdgeError::Storage(e.to_string())
            })?;
            for entry in iter {
                let (k, target_id) = entry.map_err(|e| {
                    self.record_failure(&tenant);
                    EmailEdgeError::Storage(e.to_string())
                })?;
                if target_id == delivery_id {
                    idem_keys_to_delete.push(k.to_string());
                }
            }
        }
        for idem_key in idem_keys_to_delete {
            self.idempotency.delete(&mut wtxn, &idem_key).map_err(|e| {
                self.record_failure(&tenant);
                EmailEdgeError::Storage(e.to_string())
            })?;
        }

        self.append_event(
            &mut wtxn,
            &tenant,
            &actor,
            &delivery_id,
            "deleted",
            serde_json::json!({
                "previous_status": existing.status,
                "previous_version": existing.version,
            }),
        )?;

        wtxn.commit().map_err(|e| {
            self.record_failure(&tenant);
            EmailEdgeError::Storage(e.to_string())
        })?;
        self.clear_failures(&tenant);
        Ok(())
    }

    pub fn verify_dkim_and_reply(
        &self,
        tenant_id: &str,
        id: &str,
        reply_token: &str,
        signing_secret: &[u8],
    ) -> Result<bool, EmailEdgeError> {
        let tenant = validate_non_empty_identifier(tenant_id, "tenant_id")?;
        let delivery_id = validate_non_empty_identifier(id, "id")?;
        if signing_secret.is_empty() {
            return Err(EmailEdgeError::Validation("signing_secret must not be empty".to_string()));
        }
        let record = self.get_delivery(&tenant, &delivery_id)?;

        let expected_dkim = compute_dkim_signature(&record, signing_secret)?;
        let expected_reply =
            compute_reply_pipe_token(&record.tenant_id, &record.id, signing_secret)?;

        let dkim_ok = verify_hmac_hex_constant_time(
            &expected_dkim,
            &record.dkim_hmac_signature,
            signing_secret,
        )?;
        let stored_reply_ok = verify_hmac_hex_constant_time(
            &expected_reply,
            &record.reply_pipe_token,
            signing_secret,
        )?;
        let provided_reply_ok =
            verify_hmac_hex_constant_time(&expected_reply, reply_token.trim(), signing_secret)?;

        Ok(dkim_ok && stored_reply_ok && provided_reply_ok)
    }

    pub fn set_degraded(
        &self,
        tenant_id: &str,
        actor_id: &str,
        degraded: bool,
    ) -> Result<(), EmailEdgeError> {
        let tenant = validate_non_empty_identifier(tenant_id, "tenant_id")?;
        let actor = validate_non_empty_identifier(actor_id, "actor_id")?;
        self.guard_request(&tenant)?;

        let mut wtxn = self.env.write_txn().map_err(|e| {
            self.record_failure(&tenant);
            EmailEdgeError::Storage(e.to_string())
        })?;
        self.degraded.put(&mut wtxn, &Self::degraded_key(&tenant), &degraded).map_err(|e| {
            self.record_failure(&tenant);
            EmailEdgeError::Storage(e.to_string())
        })?;
        self.append_event(
            &mut wtxn,
            &tenant,
            &actor,
            "degraded_mode",
            "degraded_mode_changed",
            serde_json::json!({ "degraded": degraded }),
        )?;
        wtxn.commit().map_err(|e| {
            self.record_failure(&tenant);
            EmailEdgeError::Storage(e.to_string())
        })?;
        self.clear_failures(&tenant);
        Ok(())
    }

    pub fn is_degraded(&self, tenant_id: &str) -> Result<bool, EmailEdgeError> {
        let tenant = validate_non_empty_identifier(tenant_id, "tenant_id")?;
        let rtxn = self.env.read_txn().map_err(|e| EmailEdgeError::Storage(e.to_string()))?;
        let value = self
            .degraded
            .get(&rtxn, &Self::degraded_key(&tenant))
            .map_err(|e| EmailEdgeError::Storage(e.to_string()))?
            .unwrap_or(false);
        Ok(value)
    }

    pub fn list_events(&self, tenant_id: &str) -> Result<Vec<CloudEventEnvelope>, EmailEdgeError> {
        let tenant = validate_non_empty_identifier(tenant_id, "tenant_id")?;
        let rtxn = self.env.read_txn().map_err(|e| EmailEdgeError::Storage(e.to_string()))?;
        let prefix = Self::tenant_prefix(&tenant);
        let iter = self
            .events
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| EmailEdgeError::Storage(e.to_string()))?;
        let mut results = Vec::new();
        for entry in iter {
            let (_, event) = entry.map_err(|e| EmailEdgeError::Storage(e.to_string()))?;
            results.push(event);
        }
        Ok(results)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    const TEST_SECRET: &[u8] = b"test-ephemeral-signing-key-bytes-32";
    const WRONG_SECRET: &[u8] = b"wrong-ephemeral-signing-key-bytes-9";
    const SAMPLE_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    fn sample_input(enqueue_latency_ms: u64) -> CreateEmailDeliveryInput {
        CreateEmailDeliveryInput {
            from_domain: "mail.strataiq.example".to_string(),
            recipient_email: "alice@example.com".to_string(),
            subject: "Quarterly Summary".to_string(),
            body_sha256: SAMPLE_SHA256.to_string(),
            mta_sts_enforced: true,
            enqueue_latency_ms,
        }
    }

    #[test]
    fn crud_lifecycle_and_event_ledger() {
        let dir = tempdir().expect("tempdir");
        let store = EmailEdgeStore::open(dir.path()).expect("open store");

        let created = store
            .create_delivery("tenant-a", "actor-1", &sample_input(42), TEST_SECRET, None)
            .expect("create");
        assert_eq!(created.tenant_id, "tenant-a");
        assert_eq!(created.status, "queued");
        assert_eq!(created.version, 1);
        assert!(created.sla_met);
        assert_eq!(created.dkim_hmac_signature.len(), 64);
        assert_eq!(created.reply_pipe_token.len(), 64);

        let fetched = store.get_delivery("tenant-a", &created.id).expect("get");
        assert_eq!(fetched, created);

        let list = store.list_deliveries("tenant-a").expect("list");
        assert_eq!(list.len(), 1);

        let updated = store
            .update_delivery(
                "tenant-a",
                "actor-2",
                &created.id,
                &UpdateEmailDeliveryInput {
                    expected_version: 1,
                    status: Some("delivered".to_string()),
                    enqueue_latency_ms: Some(150),
                },
            )
            .expect("update");
        assert_eq!(updated.version, 2);
        assert_eq!(updated.status, "delivered");
        assert!(!updated.sla_met);
        assert_eq!(updated.updated_by, "actor-2");

        store.delete_delivery("tenant-a", "actor-3", &created.id).expect("delete");
        assert!(matches!(
            store.get_delivery("tenant-a", &created.id),
            Err(EmailEdgeError::NotFound(_))
        ));

        let events = store.list_events("tenant-a").expect("events");
        assert_eq!(events.len(), 3);
        assert!(events.iter().any(|e| e.action == "created"));
        assert!(events.iter().any(|e| e.action == "updated"));
        assert!(events.iter().any(|e| e.action == "deleted"));
        assert!(events.iter().all(|e| e.event_type == CLOUDEVENT_TYPE));
    }

    #[test]
    fn persistence_across_store_restart() {
        let dir = tempdir().expect("tempdir");
        let id = {
            let store = EmailEdgeStore::open(dir.path()).expect("open");
            let rec = store
                .create_delivery("tenant-p", "actor-1", &sample_input(30), TEST_SECRET, None)
                .expect("create");
            store.set_degraded("tenant-p", "actor-1", true).expect("set degraded");
            rec.id
        };

        let reopened = EmailEdgeStore::open(dir.path()).expect("reopen");
        let rec = reopened.get_delivery("tenant-p", &id).expect("get after reopen");
        assert_eq!(rec.id, id);
        assert!(reopened.is_degraded("tenant-p").expect("is degraded"));
        assert!(reopened
            .verify_dkim_and_reply("tenant-p", &id, &rec.reply_pipe_token, TEST_SECRET)
            .expect("verify"));
    }

    #[test]
    fn dkim_and_reply_token_constant_time_verify_pass_and_fail() {
        let dir = tempdir().expect("tempdir");
        let store = EmailEdgeStore::open(dir.path()).expect("open");

        let rec = store
            .create_delivery("tenant-s", "actor-1", &sample_input(25), TEST_SECRET, None)
            .expect("create");

        assert!(store
            .verify_dkim_and_reply("tenant-s", &rec.id, &rec.reply_pipe_token, TEST_SECRET)
            .expect("valid verify"));

        assert!(!store
            .verify_dkim_and_reply("tenant-s", &rec.id, &rec.reply_pipe_token, WRONG_SECRET)
            .expect("wrong secret fails"));

        assert!(!store
            .verify_dkim_and_reply("tenant-s", &rec.id, "deadbeef", TEST_SECRET)
            .expect("tampered token fails"));

        assert!(!store
            .verify_dkim_and_reply("tenant-s", &rec.id, "not-even-hex!!!", TEST_SECRET)
            .expect("invalid hex fails"));
    }

    #[test]
    fn enqueue_latency_sla_boundary() {
        let dir = tempdir().expect("tempdir");
        let store = EmailEdgeStore::open(dir.path()).expect("open");

        let pass = store
            .create_delivery("tenant-sla", "actor-1", &sample_input(119), TEST_SECRET, None)
            .expect("create 119ms");
        assert!(pass.sla_met);

        let fail = store
            .create_delivery("tenant-sla", "actor-1", &sample_input(120), TEST_SECRET, None)
            .expect("create 120ms");
        assert!(!fail.sla_met);
    }

    #[test]
    fn tenant_isolation_prevents_idor() {
        let dir = tempdir().expect("tempdir");
        let store = EmailEdgeStore::open(dir.path()).expect("open");

        let rec_a = store
            .create_delivery("tenant-a", "actor-1", &sample_input(10), TEST_SECRET, None)
            .expect("create a");

        assert!(matches!(
            store.get_delivery("tenant-b", &rec_a.id),
            Err(EmailEdgeError::NotFound(_))
        ));
        assert!(matches!(
            store.update_delivery(
                "tenant-b",
                "actor-2",
                &rec_a.id,
                &UpdateEmailDeliveryInput {
                    expected_version: 1,
                    status: Some("bounced".to_string()),
                    enqueue_latency_ms: None,
                },
            ),
            Err(EmailEdgeError::NotFound(_))
        ));
        assert!(matches!(
            store.delete_delivery("tenant-b", "actor-2", &rec_a.id),
            Err(EmailEdgeError::NotFound(_))
        ));
        assert!(store.list_deliveries("tenant-b").expect("list b").is_empty());
        assert!(store.list_events("tenant-b").expect("events b").is_empty());
    }

    #[test]
    fn optimistic_locking_conflict() {
        let dir = tempdir().expect("tempdir");
        let store = EmailEdgeStore::open(dir.path()).expect("open");

        let rec = store
            .create_delivery("tenant-l", "actor-1", &sample_input(15), TEST_SECRET, None)
            .expect("create");

        let err = store
            .update_delivery(
                "tenant-l",
                "actor-2",
                &rec.id,
                &UpdateEmailDeliveryInput {
                    expected_version: 9,
                    status: Some("dispatched".to_string()),
                    enqueue_latency_ms: None,
                },
            )
            .expect_err("version conflict");

        assert!(matches!(err, EmailEdgeError::VersionConflict { expected: 9, actual: 1 }));
    }

    #[test]
    fn idempotency_key_replays_without_duplicates() {
        let dir = tempdir().expect("tempdir");
        let store = EmailEdgeStore::open(dir.path()).expect("open");

        let first = store
            .create_delivery(
                "tenant-i",
                "actor-1",
                &sample_input(20),
                TEST_SECRET,
                Some("idem-key-001"),
            )
            .expect("first create");
        let second = store
            .create_delivery(
                "tenant-i",
                "actor-1",
                &sample_input(99),
                TEST_SECRET,
                Some("idem-key-001"),
            )
            .expect("second replay");

        assert_eq!(first, second);
        assert_eq!(store.list_deliveries("tenant-i").expect("list").len(), 1);
        assert_eq!(store.list_events("tenant-i").expect("events").len(), 1);
    }

    #[test]
    fn degraded_mode_spools_new_deliveries() {
        let dir = tempdir().expect("tempdir");
        let store = EmailEdgeStore::open(dir.path()).expect("open");

        assert!(!store.is_degraded("tenant-d").expect("initially healthy"));
        store.set_degraded("tenant-d", "ops-1", true).expect("enable degraded");
        assert!(store.is_degraded("tenant-d").expect("degraded enabled"));

        let spooled = store
            .create_delivery("tenant-d", "actor-1", &sample_input(12), TEST_SECRET, None)
            .expect("create while degraded");
        assert_eq!(spooled.status, "degraded_spooled");
    }

    #[test]
    fn cascading_delete_clears_idempotency_without_resurrection_and_preserves_events() {
        let dir = tempdir().expect("tempdir");
        let store = EmailEdgeStore::open(dir.path()).expect("open");

        let first = store
            .create_delivery(
                "tenant-c",
                "actor-1",
                &sample_input(10),
                TEST_SECRET,
                Some("idem-cascade"),
            )
            .expect("first create");

        store.delete_delivery("tenant-c", "actor-1", &first.id).expect("delete");
        assert!(matches!(
            store.get_delivery("tenant-c", &first.id),
            Err(EmailEdgeError::NotFound(_))
        ));

        let recreated = store
            .create_delivery(
                "tenant-c",
                "actor-1",
                &sample_input(10),
                TEST_SECRET,
                Some("idem-cascade"),
            )
            .expect("recreate after delete");
        assert_ne!(recreated.id, first.id);

        let events = store.list_events("tenant-c").expect("events");
        assert_eq!(events.len(), 3);
        assert_eq!(events.iter().filter(|e| e.action == "deleted").count(), 1);
    }

    #[test]
    fn validation_errors_rejected() {
        let dir = tempdir().expect("tempdir");
        let store = EmailEdgeStore::open(dir.path()).expect("open");

        let mut bad_domain = sample_input(10);
        bad_domain.from_domain = "invalid-domain".to_string();
        assert!(matches!(
            store.create_delivery("tenant-v", "actor-1", &bad_domain, TEST_SECRET, None),
            Err(EmailEdgeError::Validation(_))
        ));

        let mut bad_email = sample_input(10);
        bad_email.recipient_email = "not-an-email".to_string();
        assert!(matches!(
            store.create_delivery("tenant-v", "actor-1", &bad_email, TEST_SECRET, None),
            Err(EmailEdgeError::Validation(_))
        ));

        let mut bad_sha = sample_input(10);
        bad_sha.body_sha256 = "abcd".to_string();
        assert!(matches!(
            store.create_delivery("tenant-v", "actor-1", &bad_sha, TEST_SECRET, None),
            Err(EmailEdgeError::Validation(_))
        ));

        let mut bad_subject = sample_input(10);
        bad_subject.subject = "Header\r\nInjection".to_string();
        assert!(matches!(
            store.create_delivery("tenant-v", "actor-1", &bad_subject, TEST_SECRET, None),
            Err(EmailEdgeError::Validation(_))
        ));

        assert!(matches!(
            store.create_delivery("tenant-v", "actor-1", &sample_input(10), b"", None),
            Err(EmailEdgeError::Validation(_))
        ));

        assert!(matches!(
            store.create_delivery("bad::tenant", "actor-1", &sample_input(10), TEST_SECRET, None),
            Err(EmailEdgeError::Validation(_))
        ));
    }

    #[test]
    fn rate_limiter_and_circuit_breaker_enforce_limits() {
        let dir = tempdir().expect("tempdir");
        let store =
            EmailEdgeStore::open_with_rate_limit(dir.path(), 1.0, 0.0).expect("open limited");

        let _ = store
            .create_delivery("tenant-r", "actor-1", &sample_input(10), TEST_SECRET, None)
            .expect("first consumes token");
        assert!(matches!(
            store.create_delivery("tenant-r", "actor-1", &sample_input(10), TEST_SECRET, None),
            Err(EmailEdgeError::RateLimited(_))
        ));

        for _ in 0..CIRCUIT_FAILURE_THRESHOLD {
            store.record_failure("tenant-cb");
        }
        assert!(matches!(
            store.get_delivery("tenant-cb", "missing"),
            Err(EmailEdgeError::CircuitOpen(_))
        ));
    }
}
