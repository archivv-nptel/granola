//! ACID LMDB-backed resilience and immutable metering primitives shared across all Granola batches:
//! - Sliding-window circuit breaker (5 failures within 30 seconds -> 503 Service Unavailable)
//! - Adaptive token-bucket rate limiter (halves refill rate in degraded mode -> 429 + Retry-After)
//! - Immutable HMAC-SHA256-signed usage ledger with constant-time verification

use std::fs;
use std::path::Path;

use heed::types::{SerdeJson, Str};
use heed::{CommitOrAbort, Database, Env, EnvOpenOptions, WithoutTls};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{now_epoch_secs, AuthGuardError, SigningConfig};

pub const DEFAULT_CIRCUIT_FAILURE_THRESHOLD: usize = 5;
pub const DEFAULT_CIRCUIT_WINDOW_SECS: u64 = 30;
pub const DEFAULT_CIRCUIT_COOLDOWN_SECS: u64 = 30;

const DB_CIRCUIT: &str = "granola_cb_windows";
const DB_RATE_LIMIT: &str = "granola_rate_buckets";
const DB_USAGE_LEDGER: &str = "granola_usage_ledger";
const DB_USAGE_META: &str = "granola_usage_meta";

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct RateLimitPolicy {
    pub capacity: f64,
    pub refill_per_sec: f64,
}

impl Default for RateLimitPolicy {
    fn default() -> Self {
        Self { capacity: 120.0, refill_per_sec: 60.0 }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CircuitWindowRecord {
    failure_timestamps: Vec<u64>,
    open_until_epoch: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CircuitStatus {
    pub tenant_id: String,
    pub feature_id: String,
    pub state: String,
    pub failures_in_window: usize,
    pub open_until_epoch: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TokenBucketRecord {
    tokens: f64,
    last_refill_epoch: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RateLimitStatus {
    pub tenant_id: String,
    pub feature_id: String,
    pub allowed: bool,
    pub remaining_tokens: u32,
    pub effective_refill_per_sec: f64,
    pub degraded_mode: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UsageLedgerEntry {
    pub seq: u64,
    pub id: String,
    pub tenant_id: String,
    pub actor_id: String,
    pub feature_id: String,
    pub method: String,
    pub path: String,
    pub status_code: u16,
    pub occurred_at_unix: u64,
    pub hmac_sha256_hex: String,
}

#[derive(Clone)]
pub struct GranolaResilienceGuard {
    env: Env<WithoutTls>,
    circuit: Database<'static, Str, SerdeJson<CircuitWindowRecord>>,
    rate_limit: Database<'static, Str, SerdeJson<TokenBucketRecord>>,
    usage_ledger: Database<'static, Str, SerdeJson<UsageLedgerEntry>>,
    usage_meta: Database<'static, Str, SerdeJson<u64>>,
}

impl GranolaResilienceGuard {
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self, AuthGuardError> {
        let dir = path.as_ref();
        fs::create_dir_all(dir).map_err(|e| AuthGuardError::Storage(e.to_string()))?;
        let env = unsafe {
            EnvOpenOptions::new()
                .read_txn_without_tls()
                .map_size(64 * 1024 * 1024)
                .max_dbs(16)
                .open(dir)?
        };
        let wtxn = env.write_txn()?;
        let CommitOrAbort::Commit((circuit, rate_limit, usage_ledger, usage_meta)) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, heed::Error> {
                let circuit = dbo.create_database(wtxn, Some(DB_CIRCUIT))?;
                let rate_limit = dbo.create_database(wtxn, Some(DB_RATE_LIMIT))?;
                let usage_ledger = dbo.create_database(wtxn, Some(DB_USAGE_LEDGER))?;
                let usage_meta = dbo.create_database(wtxn, Some(DB_USAGE_META))?;
                Ok(CommitOrAbort::<_, ()>::Commit((circuit, rate_limit, usage_ledger, usage_meta)))
            })
            .map_err(|e| AuthGuardError::Storage(format!("resilience lmdb init failed: {e:?}")))?
        else {
            return Err(AuthGuardError::Storage("resilience lmdb init aborted".to_string()));
        };
        Ok(Self { env, circuit, rate_limit, usage_ledger, usage_meta })
    }

    pub fn check_circuit(
        &self,
        tenant_id: &str,
        feature_id: &str,
    ) -> Result<CircuitStatus, AuthGuardError> {
        let now = now_epoch_secs();
        let status = self.circuit_status_at(tenant_id, feature_id, now)?;
        if let Some(until) = status.open_until_epoch {
            if until > now {
                return Err(AuthGuardError::CircuitBreakerOpen {
                    feature_id: feature_id.to_string(),
                    retry_after_secs: until - now,
                });
            }
        }
        Ok(status)
    }

    pub fn record_failure(
        &self,
        tenant_id: &str,
        feature_id: &str,
    ) -> Result<CircuitStatus, AuthGuardError> {
        self.record_failure_at(tenant_id, feature_id, now_epoch_secs())
    }

    pub fn record_failure_at(
        &self,
        tenant_id: &str,
        feature_id: &str,
        now: u64,
    ) -> Result<CircuitStatus, AuthGuardError> {
        let key = format!("{tenant_id}::{feature_id}");
        let mut wtxn = self.env.write_txn()?;
        let mut rec = self.circuit.get(&wtxn, &key)?.unwrap_or(CircuitWindowRecord {
            failure_timestamps: Vec::new(),
            open_until_epoch: None,
        });
        let cutoff = now.saturating_sub(DEFAULT_CIRCUIT_WINDOW_SECS);
        rec.failure_timestamps.retain(|&ts| ts >= cutoff);
        rec.failure_timestamps.push(now);
        if rec.failure_timestamps.len() >= DEFAULT_CIRCUIT_FAILURE_THRESHOLD {
            rec.open_until_epoch = Some(now + DEFAULT_CIRCUIT_COOLDOWN_SECS);
        }
        self.circuit.put(&mut wtxn, &key, &rec)?;
        wtxn.commit()?;
        Ok(CircuitStatus {
            tenant_id: tenant_id.to_string(),
            feature_id: feature_id.to_string(),
            state: if rec.open_until_epoch.map(|u| u > now).unwrap_or(false) {
                "open".to_string()
            } else {
                "closed".to_string()
            },
            failures_in_window: rec.failure_timestamps.len(),
            open_until_epoch: rec.open_until_epoch,
        })
    }

    pub fn record_success(
        &self,
        tenant_id: &str,
        feature_id: &str,
    ) -> Result<CircuitStatus, AuthGuardError> {
        let key = format!("{tenant_id}::{feature_id}");
        let mut wtxn = self.env.write_txn()?;
        let rec = CircuitWindowRecord { failure_timestamps: Vec::new(), open_until_epoch: None };
        self.circuit.put(&mut wtxn, &key, &rec)?;
        wtxn.commit()?;
        Ok(CircuitStatus {
            tenant_id: tenant_id.to_string(),
            feature_id: feature_id.to_string(),
            state: "closed".to_string(),
            failures_in_window: 0,
            open_until_epoch: None,
        })
    }

    pub fn circuit_status(
        &self,
        tenant_id: &str,
        feature_id: &str,
    ) -> Result<CircuitStatus, AuthGuardError> {
        self.circuit_status_at(tenant_id, feature_id, now_epoch_secs())
    }

    fn circuit_status_at(
        &self,
        tenant_id: &str,
        feature_id: &str,
        now: u64,
    ) -> Result<CircuitStatus, AuthGuardError> {
        let key = format!("{tenant_id}::{feature_id}");
        let rtxn = self.env.read_txn()?;
        let rec = self.circuit.get(&rtxn, &key)?.unwrap_or(CircuitWindowRecord {
            failure_timestamps: Vec::new(),
            open_until_epoch: None,
        });
        let cutoff = now.saturating_sub(DEFAULT_CIRCUIT_WINDOW_SECS);
        let active_failures = rec.failure_timestamps.iter().filter(|&&ts| ts >= cutoff).count();
        let is_open = rec.open_until_epoch.map(|u| u > now).unwrap_or(false);
        let state = if is_open {
            "open"
        } else if rec.open_until_epoch.is_some() {
            "half_open"
        } else {
            "closed"
        };
        Ok(CircuitStatus {
            tenant_id: tenant_id.to_string(),
            feature_id: feature_id.to_string(),
            state: state.to_string(),
            failures_in_window: active_failures,
            open_until_epoch: rec.open_until_epoch.filter(|&u| u > now),
        })
    }

    pub fn consume_rate_limit(
        &self,
        tenant_id: &str,
        feature_id: &str,
        cost: u32,
        degraded: bool,
    ) -> Result<RateLimitStatus, AuthGuardError> {
        self.consume_rate_limit_with_policy(
            tenant_id,
            feature_id,
            cost,
            degraded,
            RateLimitPolicy::default(),
        )
    }

    pub fn consume_rate_limit_with_policy(
        &self,
        tenant_id: &str,
        feature_id: &str,
        cost: u32,
        degraded: bool,
        policy: RateLimitPolicy,
    ) -> Result<RateLimitStatus, AuthGuardError> {
        let now = now_epoch_secs();
        let key = format!("{tenant_id}::{feature_id}");
        let effective_refill =
            if degraded { (policy.refill_per_sec * 0.5).max(1.0) } else { policy.refill_per_sec };
        let effective_capacity =
            if degraded { (policy.capacity * 0.5).max(1.0) } else { policy.capacity };

        let mut wtxn = self.env.write_txn()?;
        let mut bucket = self
            .rate_limit
            .get(&wtxn, &key)?
            .unwrap_or(TokenBucketRecord { tokens: effective_capacity, last_refill_epoch: now });

        let elapsed = now.saturating_sub(bucket.last_refill_epoch) as f64;
        bucket.tokens = (bucket.tokens + elapsed * effective_refill).min(effective_capacity);
        bucket.last_refill_epoch = now;

        let req_cost = f64::from(cost.max(1));
        if bucket.tokens < req_cost {
            let deficit = req_cost - bucket.tokens;
            let retry_after = (deficit / effective_refill).ceil().max(1.0) as u64;
            self.rate_limit.put(&mut wtxn, &key, &bucket)?;
            wtxn.commit()?;
            return Err(AuthGuardError::RateLimited {
                retry_after_secs: retry_after,
                message: format!(
                    "adaptive token bucket exhausted for tenant={tenant_id} feature={feature_id}"
                ),
            });
        }

        bucket.tokens -= req_cost;
        self.rate_limit.put(&mut wtxn, &key, &bucket)?;
        wtxn.commit()?;

        Ok(RateLimitStatus {
            tenant_id: tenant_id.to_string(),
            feature_id: feature_id.to_string(),
            allowed: true,
            remaining_tokens: bucket.tokens.floor() as u32,
            effective_refill_per_sec: effective_refill,
            degraded_mode: degraded,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_usage(
        &self,
        signing: &SigningConfig,
        tenant_id: &str,
        actor_id: &str,
        feature_id: &str,
        method: &str,
        path: &str,
        status_code: u16,
    ) -> Result<UsageLedgerEntry, AuthGuardError> {
        let mut wtxn = self.env.write_txn()?;
        let seq_key = format!("{tenant_id}::seq");
        let seq = self.usage_meta.get(&wtxn, &seq_key)?.unwrap_or(0) + 1;
        self.usage_meta.put(&mut wtxn, &seq_key, &seq)?;

        let id = Uuid::new_v4().to_string();
        let occurred_at_unix = now_epoch_secs();
        let payload = usage_signing_payload(
            seq,
            &id,
            tenant_id,
            actor_id,
            feature_id,
            method,
            path,
            status_code,
            occurred_at_unix,
        );
        let sig_bytes = signing.sign_bytes(payload.as_bytes())?;
        let entry = UsageLedgerEntry {
            seq,
            id,
            tenant_id: tenant_id.to_string(),
            actor_id: actor_id.to_string(),
            feature_id: feature_id.to_string(),
            method: method.to_string(),
            path: path.to_string(),
            status_code,
            occurred_at_unix,
            hmac_sha256_hex: hex::encode(sig_bytes),
        };
        let key = format!("{tenant_id}::{seq:020}");
        self.usage_ledger.put(&mut wtxn, &key, &entry)?;
        wtxn.commit()?;
        Ok(entry)
    }

    pub fn list_usage(
        &self,
        tenant_id: &str,
        feature_filter: Option<&str>,
        limit: usize,
    ) -> Result<Vec<UsageLedgerEntry>, AuthGuardError> {
        let rtxn = self.env.read_txn()?;
        let prefix = format!("{tenant_id}::");
        let mut entries = Vec::new();
        for item in self.usage_ledger.prefix_iter(&rtxn, &prefix)? {
            let (_, entry) = item?;
            if let Some(filter) = feature_filter {
                if entry.feature_id != filter {
                    continue;
                }
            }
            entries.push(entry);
        }
        if entries.len() > limit && limit > 0 {
            let start = entries.len() - limit;
            entries = entries.split_off(start);
        }
        Ok(entries)
    }

    pub fn verify_usage_entry(
        signing: &SigningConfig,
        entry: &UsageLedgerEntry,
    ) -> Result<(), AuthGuardError> {
        let sig_bytes = hex::decode(&entry.hmac_sha256_hex)
            .map_err(|_| AuthGuardError::Crypto("invalid hex signature".to_string()))?;
        let payload = usage_signing_payload(
            entry.seq,
            &entry.id,
            &entry.tenant_id,
            &entry.actor_id,
            &entry.feature_id,
            &entry.method,
            &entry.path,
            entry.status_code,
            entry.occurred_at_unix,
        );
        signing.verify_bytes(payload.as_bytes(), &sig_bytes)
    }
}

#[allow(clippy::too_many_arguments)]
fn usage_signing_payload(
    seq: u64,
    id: &str,
    tenant_id: &str,
    actor_id: &str,
    feature_id: &str,
    method: &str,
    path: &str,
    status_code: u16,
    occurred_at_unix: u64,
) -> String {
    format!("{seq}|{id}|{tenant_id}|{actor_id}|{feature_id}|{method}|{path}|{status_code}|{occurred_at_unix}")
}
