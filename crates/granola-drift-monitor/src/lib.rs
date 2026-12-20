//! R24-F64: Real-Time Anomaly & Relevance Drift Monitor (R07).
//!
//! ACID LMDB-backed store for drift monitoring policies, seasonal rolling
//! telemetry baselines, anomaly alerts, per-tenant degraded-mode gating,
//! optimistic locking, idempotency, and immutable CloudEvents 1.0 audit logs.

use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use heed::{types::Str, CommitOrAbort, Database, Env, EnvOpenOptions, WithoutTls};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub const FEATURE_ID: &str = "R24-F64";
pub const EVENT_SOURCE: &str = "granola://drift-monitor/r24-f64";

const DB_POLICIES: &str = "granola_drift_monitor_f64_policies";
const DB_IDEMP: &str = "granola_drift_monitor_f64_idemp";
const DB_SAMPLES: &str = "granola_drift_monitor_f64_samples";
const DB_ALERTS: &str = "granola_drift_monitor_f64_alerts";
const DB_EVENTS: &str = "granola_drift_monitor_f64_events";
const DB_DEGRADED: &str = "granola_drift_monitor_f64_degraded";

const DEFAULT_SIGMA_MULTIPLIER: f64 = 3.0;
const DEFAULT_MIN_SAMPLES: usize = 5;
const DEFAULT_SEASONAL_BUCKET: &str = "default";
const MRR_MIN_STDDEV: f64 = 0.02;
const ZERO_HIT_MIN_STDDEV: f64 = 0.02;
const P99_MIN_STDDEV_ABS: f64 = 5.0;

#[derive(Debug, Error)]
pub enum DriftMonitorError {
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("version conflict: expected {expected}, actual {actual}")]
    VersionConflict { expected: u64, actual: u64 },
    #[error("degraded: {0}")]
    Degraded(String),
    #[error("storage error: {0}")]
    Storage(String),
}

impl From<heed::Error> for DriftMonitorError {
    fn from(err: heed::Error) -> Self {
        Self::Storage(err.to_string())
    }
}

impl From<serde_json::Error> for DriftMonitorError {
    fn from(err: serde_json::Error) -> Self {
        Self::Storage(format!("serialization error: {err}"))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriftPolicy {
    pub id: String,
    pub tenant_id: String,
    pub name: String,
    pub index_uid: String,
    pub baseline_mrr: f64,
    pub baseline_p99_ms: f64,
    pub baseline_zero_hit_rate: f64,
    pub sigma_multiplier: f64,
    pub min_samples: usize,
    pub active: bool,
    pub version: u64,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateDriftPolicyRequest {
    pub name: String,
    pub index_uid: String,
    pub baseline_mrr: f64,
    pub baseline_p99_ms: f64,
    pub baseline_zero_hit_rate: f64,
    pub sigma_multiplier: Option<f64>,
    pub min_samples: Option<usize>,
    pub active: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateDriftPolicyRequest {
    pub expected_version: u64,
    pub name: Option<String>,
    pub baseline_mrr: Option<f64>,
    pub baseline_p99_ms: Option<f64>,
    pub baseline_zero_hit_rate: Option<f64>,
    pub sigma_multiplier: Option<f64>,
    pub active: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecordTelemetrySampleRequest {
    pub mrr: f64,
    pub p99_ms: f64,
    pub zero_hit_rate: f64,
    pub query_count: u64,
    pub seasonal_bucket: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriftAlert {
    pub alert_id: String,
    pub policy_id: String,
    pub metric: String,
    pub severity: String,
    pub observed_value: f64,
    pub baseline_value: f64,
    pub upper_band: f64,
    pub lower_band: f64,
    pub root_cause_hint: String,
    pub acknowledged: bool,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecordTelemetrySampleResponse {
    pub policy_id: String,
    pub sample_count: usize,
    pub anomaly_detected: bool,
    pub alerts: Vec<DriftAlert>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AckAlertRequest {
    pub alert_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriftCloudEvent {
    pub specversion: String,
    pub id: String,
    pub source: String,
    pub event_type: String,
    pub tenant_id: String,
    pub subject: String,
    pub time_ms: i64,
    pub data: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriftDegradedState {
    pub tenant_id: String,
    pub degraded: bool,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredTelemetrySample {
    seq: u64,
    mrr: f64,
    p99_ms: f64,
    zero_hit_rate: f64,
    query_count: u64,
    seasonal_bucket: String,
    recorded_at_ms: i64,
}

pub struct DriftMonitorStore {
    env: Env<WithoutTls>,
    policies: Database<'static, Str, Str>,
    idemp: Database<'static, Str, Str>,
    samples: Database<'static, Str, Str>,
    alerts: Database<'static, Str, Str>,
    events: Database<'static, Str, Str>,
    degraded: Database<'static, Str, Str>,
}

impl DriftMonitorStore {
    pub fn open<P: AsRef<Path>>(dir: P) -> Result<Self, DriftMonitorError> {
        let path = dir.as_ref();
        fs::create_dir_all(path).map_err(|e| DriftMonitorError::Storage(e.to_string()))?;

        let env = unsafe {
            EnvOpenOptions::new()
                .read_txn_without_tls()
                .map_size(64 * 1024 * 1024)
                .max_dbs(8)
                .open(path)?
        };

        let wtxn = env.write_txn()?;
        let CommitOrAbort::Commit((policies, idemp, samples, alerts, events, degraded)) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, heed::Error> {
                let policies = dbo.create_database::<Str, Str>(wtxn, Some(DB_POLICIES))?;
                let idemp = dbo.create_database::<Str, Str>(wtxn, Some(DB_IDEMP))?;
                let samples = dbo.create_database::<Str, Str>(wtxn, Some(DB_SAMPLES))?;
                let alerts = dbo.create_database::<Str, Str>(wtxn, Some(DB_ALERTS))?;
                let events = dbo.create_database::<Str, Str>(wtxn, Some(DB_EVENTS))?;
                let degraded = dbo.create_database::<Str, Str>(wtxn, Some(DB_DEGRADED))?;
                Ok(CommitOrAbort::<_, ()>::Commit((
                    policies, idemp, samples, alerts, events, degraded,
                )))
            })
            .map_err(|e| DriftMonitorError::Storage(format!("lmdb init failed: {e:?}")))?
        else {
            return Err(DriftMonitorError::Storage("lmdb init aborted".to_string()));
        };

        Ok(Self { env, policies, idemp, samples, alerts, events, degraded })
    }

    pub fn list_policies(&self, tenant_id: &str) -> Result<Vec<DriftPolicy>, DriftMonitorError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        let rtxn = self.env.read_txn()?;
        let prefix = format!("{tenant_id}::");
        let mut out = Vec::new();
        for item in self.policies.prefix_iter(&rtxn, &prefix)? {
            let (_key, val) = item?;
            let policy: DriftPolicy = serde_json::from_str(val)?;
            out.push(policy);
        }
        out.sort_by(|a, b| a.created_at_ms.cmp(&b.created_at_ms).then_with(|| a.id.cmp(&b.id)));
        Ok(out)
    }

    pub fn get_policy(&self, tenant_id: &str, id: &str) -> Result<DriftPolicy, DriftMonitorError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(id, "id")?;
        let rtxn = self.env.read_txn()?;
        let key = tenant_key(tenant_id, id);
        let raw = self
            .policies
            .get(&rtxn, &key)?
            .ok_or_else(|| DriftMonitorError::NotFound(format!("policy {id}")))?;
        Ok(serde_json::from_str(raw)?)
    }

    pub fn create_policy(
        &self,
        tenant_id: &str,
        actor: &str,
        idempotency_key: Option<&str>,
        req: CreateDriftPolicyRequest,
    ) -> Result<DriftPolicy, DriftMonitorError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(actor, "actor")?;
        let name = req.name.trim();
        let index_uid = req.index_uid.trim();
        validate_non_empty(name, "name")?;
        validate_non_empty(index_uid, "index_uid")?;
        validate_unit_interval(req.baseline_mrr, "baseline_mrr")?;
        validate_non_negative(req.baseline_p99_ms, "baseline_p99_ms")?;
        validate_unit_interval(req.baseline_zero_hit_rate, "baseline_zero_hit_rate")?;

        let sigma_multiplier = req.sigma_multiplier.unwrap_or(DEFAULT_SIGMA_MULTIPLIER);
        validate_positive(sigma_multiplier, "sigma_multiplier")?;
        let min_samples = req.min_samples.unwrap_or(DEFAULT_MIN_SAMPLES);
        if min_samples == 0 {
            return Err(DriftMonitorError::InvalidInput("min_samples must be >= 1".to_string()));
        }

        let mut wtxn = self.env.write_txn()?;
        self.ensure_not_degraded(&wtxn, tenant_id)?;

        let normalized_idemp = idempotency_key.map(str::trim).filter(|k| !k.is_empty());
        if let Some(ikey_raw) = normalized_idemp {
            let ikey = idemp_key(tenant_id, ikey_raw);
            if let Some(existing_id) = self.idemp.get(&wtxn, &ikey)? {
                let pkey = tenant_key(tenant_id, existing_id);
                if let Some(raw) = self.policies.get(&wtxn, &pkey)? {
                    return Ok(serde_json::from_str(raw)?);
                }
            }
        }

        let now = now_ms();
        let id = Uuid::new_v4().to_string();
        let policy = DriftPolicy {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            name: name.to_string(),
            index_uid: index_uid.to_string(),
            baseline_mrr: req.baseline_mrr,
            baseline_p99_ms: req.baseline_p99_ms,
            baseline_zero_hit_rate: req.baseline_zero_hit_rate,
            sigma_multiplier,
            min_samples,
            active: req.active.unwrap_or(true),
            version: 1,
            created_at_ms: now,
            updated_at_ms: now,
        };

        let pkey = tenant_key(tenant_id, &id);
        let serialized = serde_json::to_string(&policy)?;
        self.policies.put(&mut wtxn, &pkey, &serialized)?;

        if let Some(ikey_raw) = normalized_idemp {
            let ikey = idemp_key(tenant_id, ikey_raw);
            self.idemp.put(&mut wtxn, &ikey, &id)?;
        }

        self.append_event(
            &mut wtxn,
            tenant_id,
            "io.granola.drift.policy.created",
            &id,
            now,
            serde_json::json!({
                "actor": actor,
                "policy_id": id,
                "index_uid": policy.index_uid,
                "version": policy.version,
            }),
        )?;

        wtxn.commit()?;
        Ok(policy)
    }

    pub fn update_policy(
        &self,
        tenant_id: &str,
        actor: &str,
        id: &str,
        req: UpdateDriftPolicyRequest,
    ) -> Result<DriftPolicy, DriftMonitorError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(actor, "actor")?;
        validate_non_empty(id, "id")?;

        let mut wtxn = self.env.write_txn()?;
        self.ensure_not_degraded(&wtxn, tenant_id)?;

        let pkey = tenant_key(tenant_id, id);
        let raw = self
            .policies
            .get(&wtxn, &pkey)?
            .ok_or_else(|| DriftMonitorError::NotFound(format!("policy {id}")))?;
        let mut policy: DriftPolicy = serde_json::from_str(raw)?;

        if policy.version != req.expected_version {
            return Err(DriftMonitorError::VersionConflict {
                expected: req.expected_version,
                actual: policy.version,
            });
        }

        if let Some(name) = req.name {
            let trimmed = name.trim();
            validate_non_empty(trimmed, "name")?;
            policy.name = trimmed.to_string();
        }
        if let Some(mrr) = req.baseline_mrr {
            validate_unit_interval(mrr, "baseline_mrr")?;
            policy.baseline_mrr = mrr;
        }
        if let Some(p99) = req.baseline_p99_ms {
            validate_non_negative(p99, "baseline_p99_ms")?;
            policy.baseline_p99_ms = p99;
        }
        if let Some(zero_hit) = req.baseline_zero_hit_rate {
            validate_unit_interval(zero_hit, "baseline_zero_hit_rate")?;
            policy.baseline_zero_hit_rate = zero_hit;
        }
        if let Some(sigma) = req.sigma_multiplier {
            validate_positive(sigma, "sigma_multiplier")?;
            policy.sigma_multiplier = sigma;
        }
        if let Some(active) = req.active {
            policy.active = active;
        }

        let now = now_ms();
        policy.version += 1;
        policy.updated_at_ms = now;

        let serialized = serde_json::to_string(&policy)?;
        self.policies.put(&mut wtxn, &pkey, &serialized)?;

        self.append_event(
            &mut wtxn,
            tenant_id,
            "io.granola.drift.policy.updated",
            id,
            now,
            serde_json::json!({
                "actor": actor,
                "policy_id": id,
                "version": policy.version,
            }),
        )?;

        wtxn.commit()?;
        Ok(policy)
    }

    pub fn delete_policy(
        &self,
        tenant_id: &str,
        actor: &str,
        id: &str,
    ) -> Result<(), DriftMonitorError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(actor, "actor")?;
        validate_non_empty(id, "id")?;

        let mut wtxn = self.env.write_txn()?;
        self.ensure_not_degraded(&wtxn, tenant_id)?;

        let pkey = tenant_key(tenant_id, id);
        if !self.policies.delete(&mut wtxn, &pkey)? {
            return Err(DriftMonitorError::NotFound(format!("policy {id}")));
        }

        let sample_prefix = format!("{tenant_id}::{id}::");
        let sample_keys: Vec<String> = self
            .samples
            .prefix_iter(&wtxn, &sample_prefix)?
            .map(|res| res.map(|(k, _)| k.to_string()))
            .collect::<Result<_, _>>()?;
        for key in sample_keys {
            self.samples.delete(&mut wtxn, &key)?;
        }

        let alert_prefix = format!("{tenant_id}::{id}::");
        let alert_keys: Vec<String> = self
            .alerts
            .prefix_iter(&wtxn, &alert_prefix)?
            .map(|res| res.map(|(k, _)| k.to_string()))
            .collect::<Result<_, _>>()?;
        for key in alert_keys {
            self.alerts.delete(&mut wtxn, &key)?;
        }

        let now = now_ms();
        self.append_event(
            &mut wtxn,
            tenant_id,
            "io.granola.drift.policy.deleted",
            id,
            now,
            serde_json::json!({
                "actor": actor,
                "policy_id": id,
            }),
        )?;

        wtxn.commit()?;
        Ok(())
    }

    pub fn record_sample(
        &self,
        tenant_id: &str,
        actor: &str,
        id: &str,
        req: RecordTelemetrySampleRequest,
    ) -> Result<RecordTelemetrySampleResponse, DriftMonitorError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(actor, "actor")?;
        validate_non_empty(id, "id")?;
        validate_unit_interval(req.mrr, "mrr")?;
        validate_non_negative(req.p99_ms, "p99_ms")?;
        validate_unit_interval(req.zero_hit_rate, "zero_hit_rate")?;

        let bucket = req
            .seasonal_bucket
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase)
            .unwrap_or_else(|| DEFAULT_SEASONAL_BUCKET.to_string());

        let mut wtxn = self.env.write_txn()?;
        self.ensure_not_degraded(&wtxn, tenant_id)?;

        let pkey = tenant_key(tenant_id, id);
        let raw_policy = self
            .policies
            .get(&wtxn, &pkey)?
            .ok_or_else(|| DriftMonitorError::NotFound(format!("policy {id}")))?;
        let policy: DriftPolicy = serde_json::from_str(raw_policy)?;

        let prefix = format!("{tenant_id}::{id}::");
        let mut prior_bucket_samples = Vec::new();
        let mut max_seq: u64 = 0;
        for item in self.samples.prefix_iter(&wtxn, &prefix)? {
            let (_key, val) = item?;
            let stored: StoredTelemetrySample = serde_json::from_str(val)?;
            if stored.seq > max_seq {
                max_seq = stored.seq;
            }
            if stored.seasonal_bucket == bucket {
                prior_bucket_samples.push(stored);
            }
        }

        let now = now_ms();
        let next_seq = max_seq + 1;
        let current = StoredTelemetrySample {
            seq: next_seq,
            mrr: req.mrr,
            p99_ms: req.p99_ms,
            zero_hit_rate: req.zero_hit_rate,
            query_count: req.query_count,
            seasonal_bucket: bucket.clone(),
            recorded_at_ms: now,
        };

        let skey = format!("{tenant_id}::{id}::{next_seq:020}");
        let encoded_sample = serde_json::to_string(&current)?;
        self.samples.put(&mut wtxn, &skey, &encoded_sample)?;

        let sample_count = prior_bucket_samples.len() + 1;
        let mut emitted_alerts = Vec::new();

        if policy.active && sample_count >= policy.min_samples {
            let mrr_vals: Vec<f64> = prior_bucket_samples.iter().map(|s| s.mrr).collect();
            let p99_vals: Vec<f64> = prior_bucket_samples.iter().map(|s| s.p99_ms).collect();
            let zero_vals: Vec<f64> =
                prior_bucket_samples.iter().map(|s| s.zero_hit_rate).collect();

            let mrr_std = sample_stddev(&mrr_vals).max(MRR_MIN_STDDEV);
            let p99_floor = (policy.baseline_p99_ms * 0.05).max(P99_MIN_STDDEV_ABS);
            let p99_std = sample_stddev(&p99_vals).max(p99_floor);
            let zero_std = sample_stddev(&zero_vals).max(ZERO_HIT_MIN_STDDEV);

            let mrr_band = policy.sigma_multiplier * mrr_std;
            let mrr_lower = (policy.baseline_mrr - mrr_band).clamp(0.0, 1.0);
            let mrr_upper = (policy.baseline_mrr + mrr_band).clamp(0.0, 1.0);
            if current.mrr < mrr_lower {
                let severity = if current.mrr < policy.baseline_mrr - 2.0 * mrr_band
                    || (policy.baseline_mrr - current.mrr) >= 0.25
                {
                    "critical"
                } else {
                    "warning"
                };
                emitted_alerts.push(build_alert(AlertParams {
                    tenant_id,
                    policy_id: id,
                    seq: next_seq,
                    metric: "mrr",
                    severity,
                    observed_value: current.mrr,
                    baseline_value: policy.baseline_mrr,
                    upper_band: mrr_upper,
                    lower_band: mrr_lower,
                    root_cause_hint: "relevance_drop: inspect recent ranking/schema changes, synonym rules, or embedding drift",
                    created_at_ms: now,
                }));
            }

            let p99_band = policy.sigma_multiplier * p99_std;
            let p99_lower = (policy.baseline_p99_ms - p99_band).max(0.0);
            let p99_upper = policy.baseline_p99_ms + p99_band;
            if current.p99_ms > p99_upper {
                let severity = if current.p99_ms > policy.baseline_p99_ms + 2.0 * p99_band
                    || current.p99_ms >= policy.baseline_p99_ms * 2.0 + 1.0
                {
                    "critical"
                } else {
                    "warning"
                };
                emitted_alerts.push(build_alert(AlertParams {
                    tenant_id,
                    policy_id: id,
                    seq: next_seq,
                    metric: "p99_ms",
                    severity,
                    observed_value: current.p99_ms,
                    baseline_value: policy.baseline_p99_ms,
                    upper_band: p99_upper,
                    lower_band: p99_lower,
                    root_cause_hint: "latency_spike: inspect query complexity, cache hit rate, shard load, or indexing contention",
                    created_at_ms: now,
                }));
            }

            let zero_band = policy.sigma_multiplier * zero_std;
            let zero_lower = (policy.baseline_zero_hit_rate - zero_band).clamp(0.0, 1.0);
            let zero_upper = (policy.baseline_zero_hit_rate + zero_band).clamp(0.0, 1.0);
            if current.zero_hit_rate > zero_upper {
                let severity = if current.zero_hit_rate
                    > policy.baseline_zero_hit_rate + 2.0 * zero_band
                    || (current.zero_hit_rate - policy.baseline_zero_hit_rate) >= 0.20
                {
                    "critical"
                } else {
                    "warning"
                };
                emitted_alerts.push(build_alert(AlertParams {
                    tenant_id,
                    policy_id: id,
                    seq: next_seq,
                    metric: "zero_hit_rate",
                    severity,
                    observed_value: current.zero_hit_rate,
                    baseline_value: policy.baseline_zero_hit_rate,
                    upper_band: zero_upper,
                    lower_band: zero_lower,
                    root_cause_hint: "zero_hit_surge: inspect tokenizer/analyzer drift, missing documents, or restrictive filters",
                    created_at_ms: now,
                }));
            }
        }

        for alert in &emitted_alerts {
            let akey = alert_key(tenant_id, id, &alert.alert_id);
            let encoded_alert = serde_json::to_string(alert)?;
            self.alerts.put(&mut wtxn, &akey, &encoded_alert)?;
            self.append_event(
                &mut wtxn,
                tenant_id,
                "io.granola.drift.alert.triggered",
                &alert.alert_id,
                now,
                serde_json::json!({
                    "actor": actor,
                    "policy_id": id,
                    "metric": alert.metric,
                    "severity": alert.severity,
                    "seasonal_bucket": bucket,
                    "observed_value": alert.observed_value,
                    "baseline_value": alert.baseline_value,
                }),
            )?;
        }

        let anomaly_detected = !emitted_alerts.is_empty();
        self.append_event(
            &mut wtxn,
            tenant_id,
            "io.granola.drift.sample.recorded",
            id,
            now,
            serde_json::json!({
                "actor": actor,
                "policy_id": id,
                "sample_count": sample_count,
                "query_count": current.query_count,
                "seasonal_bucket": bucket,
                "anomaly_detected": anomaly_detected,
                "alert_count": emitted_alerts.len(),
            }),
        )?;

        wtxn.commit()?;

        Ok(RecordTelemetrySampleResponse {
            policy_id: id.to_string(),
            sample_count,
            anomaly_detected,
            alerts: emitted_alerts,
        })
    }

    pub fn list_alerts(
        &self,
        tenant_id: &str,
        policy_id: &str,
    ) -> Result<Vec<DriftAlert>, DriftMonitorError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(policy_id, "policy_id")?;
        let rtxn = self.env.read_txn()?;
        let pkey = tenant_key(tenant_id, policy_id);
        if self.policies.get(&rtxn, &pkey)?.is_none() {
            return Err(DriftMonitorError::NotFound(format!("policy {policy_id}")));
        }
        let prefix = format!("{tenant_id}::{policy_id}::");
        let mut out = Vec::new();
        for item in self.alerts.prefix_iter(&rtxn, &prefix)? {
            let (_key, val) = item?;
            let alert: DriftAlert = serde_json::from_str(val)?;
            out.push(alert);
        }
        out.sort_by(|a, b| {
            a.created_at_ms.cmp(&b.created_at_ms).then_with(|| a.alert_id.cmp(&b.alert_id))
        });
        Ok(out)
    }

    pub fn ack_alert(
        &self,
        tenant_id: &str,
        actor: &str,
        policy_id: &str,
        alert_id: &str,
    ) -> Result<DriftAlert, DriftMonitorError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(actor, "actor")?;
        validate_non_empty(policy_id, "policy_id")?;
        validate_non_empty(alert_id, "alert_id")?;

        let mut wtxn = self.env.write_txn()?;
        self.ensure_not_degraded(&wtxn, tenant_id)?;

        let akey = alert_key(tenant_id, policy_id, alert_id);
        let raw = self
            .alerts
            .get(&wtxn, &akey)?
            .ok_or_else(|| DriftMonitorError::NotFound(format!("alert {alert_id}")))?;
        let mut alert: DriftAlert = serde_json::from_str(raw)?;
        alert.acknowledged = true;

        let encoded = serde_json::to_string(&alert)?;
        self.alerts.put(&mut wtxn, &akey, &encoded)?;

        let now = now_ms();
        self.append_event(
            &mut wtxn,
            tenant_id,
            "io.granola.drift.alert.acknowledged",
            alert_id,
            now,
            serde_json::json!({
                "actor": actor,
                "policy_id": policy_id,
                "alert_id": alert_id,
            }),
        )?;

        wtxn.commit()?;
        Ok(alert)
    }

    pub fn list_events(&self, tenant_id: &str) -> Result<Vec<DriftCloudEvent>, DriftMonitorError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        let rtxn = self.env.read_txn()?;
        let prefix = format!("{tenant_id}::");
        let mut out = Vec::new();
        for item in self.events.prefix_iter(&rtxn, &prefix)? {
            let (_key, val) = item?;
            let event: DriftCloudEvent = serde_json::from_str(val)?;
            out.push(event);
        }
        out.sort_by(|a, b| a.time_ms.cmp(&b.time_ms).then_with(|| a.id.cmp(&b.id)));
        Ok(out)
    }

    pub fn set_degraded(
        &self,
        tenant_id: &str,
        actor: &str,
        degraded: bool,
    ) -> Result<DriftDegradedState, DriftMonitorError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(actor, "actor")?;

        let mut wtxn = self.env.write_txn()?;
        let now = now_ms();
        let state =
            DriftDegradedState { tenant_id: tenant_id.to_string(), degraded, updated_at_ms: now };
        let dkey = degraded_key(tenant_id);
        let encoded = serde_json::to_string(&state)?;
        self.degraded.put(&mut wtxn, &dkey, &encoded)?;

        self.append_event(
            &mut wtxn,
            tenant_id,
            "io.granola.drift.degraded.changed",
            tenant_id,
            now,
            serde_json::json!({
                "actor": actor,
                "degraded": degraded,
            }),
        )?;

        wtxn.commit()?;
        Ok(state)
    }

    pub fn is_degraded(&self, tenant_id: &str) -> Result<bool, DriftMonitorError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        let rtxn = self.env.read_txn()?;
        self.read_degraded(&rtxn, tenant_id)
    }

    fn read_degraded(
        &self,
        txn: &heed::RoTxn<'_>,
        tenant_id: &str,
    ) -> Result<bool, DriftMonitorError> {
        let dkey = degraded_key(tenant_id);
        match self.degraded.get(txn, &dkey)? {
            Some(raw) => {
                let state: DriftDegradedState = serde_json::from_str(raw)?;
                Ok(state.degraded)
            }
            None => Ok(false),
        }
    }

    fn ensure_not_degraded(
        &self,
        txn: &heed::RoTxn<'_>,
        tenant_id: &str,
    ) -> Result<(), DriftMonitorError> {
        if self.read_degraded(txn, tenant_id)? {
            return Err(DriftMonitorError::Degraded(format!(
                "drift monitor is in degraded mode for tenant {tenant_id}"
            )));
        }
        Ok(())
    }

    fn append_event(
        &self,
        wtxn: &mut heed::RwTxn<'_>,
        tenant_id: &str,
        event_type: &str,
        subject: &str,
        time_ms: i64,
        data: serde_json::Value,
    ) -> Result<(), DriftMonitorError> {
        let event_id = Uuid::new_v4().to_string();
        let event = DriftCloudEvent {
            specversion: "1.0".to_string(),
            id: event_id.clone(),
            source: EVENT_SOURCE.to_string(),
            event_type: event_type.to_string(),
            tenant_id: tenant_id.to_string(),
            subject: subject.to_string(),
            time_ms,
            data,
        };
        let key = format!("{tenant_id}::{time_ms:020}::{event_id}");
        let encoded = serde_json::to_string(&event)?;
        self.events.put(wtxn, &key, &encoded)?;
        Ok(())
    }
}

fn tenant_key(tenant_id: &str, id: &str) -> String {
    format!("{tenant_id}::{id}")
}

fn idemp_key(tenant_id: &str, key: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(tenant_id.as_bytes());
    hasher.update(b"::");
    hasher.update(key.as_bytes());
    let digest = hex::encode(hasher.finalize());
    format!("{tenant_id}::{digest}")
}

fn alert_key(tenant_id: &str, policy_id: &str, alert_id: &str) -> String {
    format!("{tenant_id}::{policy_id}::{alert_id}")
}

fn degraded_key(tenant_id: &str) -> String {
    format!("{tenant_id}::degraded")
}

struct AlertParams<'a> {
    tenant_id: &'a str,
    policy_id: &'a str,
    seq: u64,
    metric: &'a str,
    severity: &'a str,
    observed_value: f64,
    baseline_value: f64,
    upper_band: f64,
    lower_band: f64,
    root_cause_hint: &'a str,
    created_at_ms: i64,
}

fn build_alert(params: AlertParams<'_>) -> DriftAlert {
    let mut hasher = Sha256::new();
    hasher.update(params.tenant_id.as_bytes());
    hasher.update(b"::");
    hasher.update(params.policy_id.as_bytes());
    hasher.update(b"::");
    hasher.update(params.seq.to_be_bytes());
    hasher.update(b"::");
    hasher.update(params.metric.as_bytes());
    let digest = hex::encode(hasher.finalize());
    let alert_id = format!("alert-{}", &digest[..16]);

    DriftAlert {
        alert_id,
        policy_id: params.policy_id.to_string(),
        metric: params.metric.to_string(),
        severity: params.severity.to_string(),
        observed_value: params.observed_value,
        baseline_value: params.baseline_value,
        upper_band: params.upper_band,
        lower_band: params.lower_band,
        root_cause_hint: params.root_cause_hint.to_string(),
        acknowledged: false,
        created_at_ms: params.created_at_ms,
    }
}

fn sample_stddev(values: &[f64]) -> f64 {
    if values.len() < 2 {
        return 0.0;
    }
    let n = values.len() as f64;
    let mean = values.iter().sum::<f64>() / n;
    let variance = values.iter().map(|v| (v - mean).powi(2)).sum::<f64>() / (n - 1.0);
    variance.sqrt()
}

fn validate_non_empty(value: &str, field: &str) -> Result<(), DriftMonitorError> {
    if value.trim().is_empty() {
        return Err(DriftMonitorError::InvalidInput(format!("{field} must not be empty")));
    }
    Ok(())
}

fn validate_unit_interval(value: f64, field: &str) -> Result<(), DriftMonitorError> {
    if !value.is_finite() || !(0.0..=1.0).contains(&value) {
        return Err(DriftMonitorError::InvalidInput(format!(
            "{field} must be finite and within 0.0..=1.0"
        )));
    }
    Ok(())
}

fn validate_non_negative(value: f64, field: &str) -> Result<(), DriftMonitorError> {
    if !value.is_finite() || value < 0.0 {
        return Err(DriftMonitorError::InvalidInput(format!("{field} must be finite and >= 0.0")));
    }
    Ok(())
}

fn validate_positive(value: f64, field: &str) -> Result<(), DriftMonitorError> {
    if !value.is_finite() || value <= 0.0 {
        return Err(DriftMonitorError::InvalidInput(format!("{field} must be finite and > 0.0")));
    }
    Ok(())
}

fn now_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn open_store() -> (tempfile::TempDir, DriftMonitorStore) {
        let dir = tempdir().expect("tempdir");
        let store = DriftMonitorStore::open(dir.path()).expect("open store");
        (dir, store)
    }

    fn base_create_req() -> CreateDriftPolicyRequest {
        CreateDriftPolicyRequest {
            name: "Primary Search Drift".to_string(),
            index_uid: "products".to_string(),
            baseline_mrr: 0.85,
            baseline_p99_ms: 40.0,
            baseline_zero_hit_rate: 0.05,
            sigma_multiplier: Some(3.0),
            min_samples: Some(3),
            active: Some(true),
        }
    }

    #[test]
    fn test_policy_crud_lifecycle() {
        let (_dir, store) = open_store();
        let created =
            store.create_policy("tenant-a", "admin", None, base_create_req()).expect("create");
        assert_eq!(created.version, 1);
        assert_eq!(created.tenant_id, "tenant-a");

        let fetched = store.get_policy("tenant-a", &created.id).expect("get");
        assert_eq!(fetched.name, "Primary Search Drift");

        let listed = store.list_policies("tenant-a").expect("list");
        assert_eq!(listed.len(), 1);

        let updated = store
            .update_policy(
                "tenant-a",
                "admin",
                &created.id,
                UpdateDriftPolicyRequest {
                    expected_version: 1,
                    name: Some("Updated Drift".to_string()),
                    baseline_mrr: Some(0.88),
                    baseline_p99_ms: None,
                    baseline_zero_hit_rate: None,
                    sigma_multiplier: Some(2.5),
                    active: Some(true),
                },
            )
            .expect("update");
        assert_eq!(updated.version, 2);
        assert_eq!(updated.name, "Updated Drift");
        assert!((updated.baseline_mrr - 0.88).abs() < f64::EPSILON);

        store.delete_policy("tenant-a", "admin", &created.id).expect("delete");
        assert!(matches!(
            store.get_policy("tenant-a", &created.id),
            Err(DriftMonitorError::NotFound(_))
        ));
    }

    #[test]
    fn test_create_policy_idempotency() {
        let (_dir, store) = open_store();
        let first = store
            .create_policy("tenant-a", "admin", Some("idem-key-1"), base_create_req())
            .expect("first create");
        let second = store
            .create_policy("tenant-a", "admin", Some("idem-key-1"), base_create_req())
            .expect("second create");
        assert_eq!(first.id, second.id);
        assert_eq!(store.list_policies("tenant-a").expect("list").len(), 1);
    }

    #[test]
    fn test_update_policy_optimistic_lock_conflict() {
        let (_dir, store) = open_store();
        let created =
            store.create_policy("tenant-a", "admin", None, base_create_req()).expect("create");
        let err = store
            .update_policy(
                "tenant-a",
                "admin",
                &created.id,
                UpdateDriftPolicyRequest {
                    expected_version: 99,
                    name: Some("Stale Update".to_string()),
                    baseline_mrr: None,
                    baseline_p99_ms: None,
                    baseline_zero_hit_rate: None,
                    sigma_multiplier: None,
                    active: None,
                },
            )
            .expect_err("expected conflict");
        assert!(matches!(err, DriftMonitorError::VersionConflict { expected: 99, actual: 1 }));
    }

    #[test]
    fn test_metric_validation_rejects_out_of_range() {
        let (_dir, store) = open_store();
        let created =
            store.create_policy("tenant-a", "admin", None, base_create_req()).expect("create");

        assert!(matches!(
            store.record_sample(
                "tenant-a",
                "agent",
                &created.id,
                RecordTelemetrySampleRequest {
                    mrr: 1.5,
                    p99_ms: 40.0,
                    zero_hit_rate: 0.05,
                    query_count: 100,
                    seasonal_bucket: None,
                },
            ),
            Err(DriftMonitorError::InvalidInput(_))
        ));

        assert!(matches!(
            store.record_sample(
                "tenant-a",
                "agent",
                &created.id,
                RecordTelemetrySampleRequest {
                    mrr: 0.85,
                    p99_ms: -1.0,
                    zero_hit_rate: 0.05,
                    query_count: 100,
                    seasonal_bucket: None,
                },
            ),
            Err(DriftMonitorError::InvalidInput(_))
        ));

        assert!(matches!(
            store.record_sample(
                "tenant-a",
                "agent",
                &created.id,
                RecordTelemetrySampleRequest {
                    mrr: 0.85,
                    p99_ms: 40.0,
                    zero_hit_rate: 1.1,
                    query_count: 100,
                    seasonal_bucket: None,
                },
            ),
            Err(DriftMonitorError::InvalidInput(_))
        ));
    }

    #[test]
    fn test_anomaly_detection_mrr_p99_zero_hit() {
        let (_dir, store) = open_store();
        let policy =
            store.create_policy("tenant-a", "admin", None, base_create_req()).expect("create");

        for _ in 0..2 {
            let resp = store
                .record_sample(
                    "tenant-a",
                    "telemetry",
                    &policy.id,
                    RecordTelemetrySampleRequest {
                        mrr: 0.85,
                        p99_ms: 40.0,
                        zero_hit_rate: 0.05,
                        query_count: 500,
                        seasonal_bucket: Some("weekday-peak".to_string()),
                    },
                )
                .expect("baseline sample");
            assert!(!resp.anomaly_detected);
        }

        let anomaly = store
            .record_sample(
                "tenant-a",
                "telemetry",
                &policy.id,
                RecordTelemetrySampleRequest {
                    mrr: 0.40,
                    p99_ms: 150.0,
                    zero_hit_rate: 0.45,
                    query_count: 500,
                    seasonal_bucket: Some("weekday-peak".to_string()),
                },
            )
            .expect("anomaly sample");
        assert!(anomaly.anomaly_detected);
        assert_eq!(anomaly.sample_count, 3);
        assert_eq!(anomaly.alerts.len(), 3);
        assert!(anomaly.alerts.iter().any(|a| a.metric == "mrr" && a.severity == "critical"));
        assert!(anomaly.alerts.iter().any(|a| a.metric == "p99_ms" && a.severity == "critical"));
        assert!(anomaly
            .alerts
            .iter()
            .any(|a| a.metric == "zero_hit_rate" && a.severity == "critical"));
    }

    #[test]
    fn test_alert_acknowledgment() {
        let (_dir, store) = open_store();
        let policy =
            store.create_policy("tenant-a", "admin", None, base_create_req()).expect("create");

        for _ in 0..2 {
            store
                .record_sample(
                    "tenant-a",
                    "telemetry",
                    &policy.id,
                    RecordTelemetrySampleRequest {
                        mrr: 0.85,
                        p99_ms: 40.0,
                        zero_hit_rate: 0.05,
                        query_count: 100,
                        seasonal_bucket: None,
                    },
                )
                .expect("sample");
        }

        let resp = store
            .record_sample(
                "tenant-a",
                "telemetry",
                &policy.id,
                RecordTelemetrySampleRequest {
                    mrr: 0.70,
                    p99_ms: 40.0,
                    zero_hit_rate: 0.05,
                    query_count: 100,
                    seasonal_bucket: None,
                },
            )
            .expect("anomaly");
        assert_eq!(resp.alerts.len(), 1);
        let alert_id = resp.alerts[0].alert_id.clone();
        assert!(!resp.alerts[0].acknowledged);

        let acked = store.ack_alert("tenant-a", "oncall", &policy.id, &alert_id).expect("ack");
        assert!(acked.acknowledged);

        let alerts = store.list_alerts("tenant-a", &policy.id).expect("list alerts");
        assert_eq!(alerts.len(), 1);
        assert!(alerts[0].acknowledged);
    }

    #[test]
    fn test_degraded_mode_blocks_mutations() {
        let (_dir, store) = open_store();
        assert!(!store.is_degraded("tenant-a").expect("initial degraded"));
        let state = store.set_degraded("tenant-a", "sre", true).expect("set degraded");
        assert!(state.degraded);
        assert!(store.is_degraded("tenant-a").expect("is degraded"));

        let err = store
            .create_policy("tenant-a", "admin", None, base_create_req())
            .expect_err("should block in degraded mode");
        assert!(matches!(err, DriftMonitorError::Degraded(_)));

        let recovered = store.set_degraded("tenant-a", "sre", false).expect("recover");
        assert!(!recovered.degraded);
        let policy = store
            .create_policy("tenant-a", "admin", None, base_create_req())
            .expect("create after recovery");
        assert_eq!(policy.version, 1);
    }

    #[test]
    fn test_cascading_delete_removes_samples_and_alerts() {
        let (_dir, store) = open_store();
        let policy =
            store.create_policy("tenant-a", "admin", None, base_create_req()).expect("create");

        for _ in 0..2 {
            store
                .record_sample(
                    "tenant-a",
                    "telemetry",
                    &policy.id,
                    RecordTelemetrySampleRequest {
                        mrr: 0.85,
                        p99_ms: 40.0,
                        zero_hit_rate: 0.05,
                        query_count: 100,
                        seasonal_bucket: None,
                    },
                )
                .expect("sample");
        }
        let anomaly = store
            .record_sample(
                "tenant-a",
                "telemetry",
                &policy.id,
                RecordTelemetrySampleRequest {
                    mrr: 0.30,
                    p99_ms: 40.0,
                    zero_hit_rate: 0.05,
                    query_count: 100,
                    seasonal_bucket: None,
                },
            )
            .expect("anomaly");
        assert!(!anomaly.alerts.is_empty());

        store.delete_policy("tenant-a", "admin", &policy.id).expect("delete");
        assert!(matches!(
            store.list_alerts("tenant-a", &policy.id),
            Err(DriftMonitorError::NotFound(_))
        ));

        let rtxn = store.env.read_txn().expect("rtxn");
        let prefix = format!("tenant-a::{}::", policy.id);
        let remaining_samples =
            store.samples.prefix_iter(&rtxn, &prefix).expect("sample iter").count();
        let remaining_alerts =
            store.alerts.prefix_iter(&rtxn, &prefix).expect("alert iter").count();
        assert_eq!(remaining_samples, 0);
        assert_eq!(remaining_alerts, 0);
    }

    #[test]
    fn test_tenant_isolation() {
        let (_dir, store) = open_store();
        let p_a = store
            .create_policy("tenant-a", "admin", None, base_create_req())
            .expect("create tenant-a");
        let p_b = store
            .create_policy("tenant-ab", "admin", None, base_create_req())
            .expect("create tenant-ab");

        let list_a = store.list_policies("tenant-a").expect("list a");
        let list_b = store.list_policies("tenant-ab").expect("list ab");
        assert_eq!(list_a.len(), 1);
        assert_eq!(list_a[0].id, p_a.id);
        assert_eq!(list_b.len(), 1);
        assert_eq!(list_b[0].id, p_b.id);

        assert!(matches!(
            store.get_policy("tenant-a", &p_b.id),
            Err(DriftMonitorError::NotFound(_))
        ));
        assert!(!store.list_events("tenant-a").expect("events a").is_empty());
        assert!(store
            .list_events("tenant-a")
            .expect("events a")
            .iter()
            .all(|e| e.tenant_id == "tenant-a"));
    }
}
