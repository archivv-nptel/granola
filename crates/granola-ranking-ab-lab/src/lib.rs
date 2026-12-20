//! Granola `R24-F49` — R16 Search Ranking & Relevance A/B Experiment Lab.
//!
//! Provides ACID LMDB (`heed 0.23.0`) persistence for tenant-scoped search ranking A/B experiments
//! with deterministic cookie-less SHA-256 bucketing, arm-level metric aggregation, CTR lift
//! evaluation against the `+11%` target, `Idempotency-Key` deduplication, optimistic locking,
//! cascading deletes without resurrection, per-tenant degraded mode fallback, and an immutable
//! CloudEvents 1.0 audit ledger.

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

pub const SCHEMA_VERSION: &str = "20261219_batch10_f49_v1";
pub const EVENT_TYPE: &str = "com.strataiq.r24.r16_search_ranking_relevance_a_b_experiment_lab.v1";

const LMDB_MAP_SIZE: usize = 64 * 1024 * 1024;
const MAX_LMDB_DBS: u32 = 12;
const DEFAULT_STATUS: &str = "active";
const TARGET_LIFT_PCT: f64 = 11.0;

const DB_EXPERIMENTS: &str = "granola_f49_experiments";
const DB_IDEMPOTENCY: &str = "granola_f49_idempotency";
const DB_EVENTS: &str = "granola_f49_events";
const DB_DEGRADED: &str = "granola_f49_degraded";

#[derive(Debug, Error)]
pub enum RankingAbError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("storage error: {0}")]
    Storage(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ExperimentArm {
    pub arm_id: String,
    pub weight_pct: u32,
    pub bm25_weight: f64,
    pub vector_weight: f64,
    pub impressions: u64,
    pub clicks: u64,
    pub conversions: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RankingExperimentRecord {
    pub id: String,
    pub tenant_id: String,
    pub experiment_name: String,
    pub cookie_less_hash_salt: String,
    pub arms: Vec<ExperimentArm>,
    pub status: String,
    pub experiment_digest_sha256: String,
    pub version: u64,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CreateExperimentInput {
    pub id: Option<String>,
    pub experiment_name: String,
    pub cookie_less_hash_salt: String,
    pub arms: Vec<ExperimentArm>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct UpdateExperimentInput {
    pub expected_version: u64,
    pub experiment_name: Option<String>,
    pub status: Option<String>,
    pub arms: Option<Vec<ExperimentArm>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AssignBucketInput {
    pub subject_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AssignBucketResult {
    pub experiment_id: String,
    pub subject_key: String,
    pub bucket_0_to_99: u32,
    pub assigned_arm_id: String,
    pub degraded_mode: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecordMetricInput {
    pub arm_id: String,
    pub impressions_delta: u64,
    pub clicks_delta: u64,
    pub conversions_delta: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ExperimentSummary {
    pub experiment_id: String,
    pub control_ctr: f64,
    pub best_treatment_arm: String,
    pub best_treatment_ctr: f64,
    pub ctr_lift_pct: f64,
    pub target_11pct_lift_met: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DegradedModeState {
    pub tenant_id: String,
    pub degraded: bool,
    pub reason: Option<String>,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CloudEventEnvelope {
    pub specversion: String,
    pub id: String,
    pub source: String,
    #[serde(rename = "type")]
    pub event_type: String,
    pub subject: String,
    pub time_ms: u64,
    pub datacontenttype: String,
    pub tenant_id: String,
    pub schema_version: String,
    pub action: String,
    pub data: serde_json::Value,
}

pub struct RankingAbStore {
    env: Env<WithoutTls>,
    experiments: Database<'static, Str, SerdeJson<RankingExperimentRecord>>,
    idempotency: Database<'static, Str, Str>,
    events: Database<'static, Str, SerdeJson<CloudEventEnvelope>>,
    degraded: Database<'static, Str, SerdeJson<DegradedModeState>>,
}

impl RankingAbStore {
    pub fn open(path: &Path) -> Result<Self, RankingAbError> {
        fs::create_dir_all(path).map_err(|e| RankingAbError::Storage(e.to_string()))?;
        let mut opts = EnvOpenOptions::new().read_txn_without_tls();
        opts.map_size(LMDB_MAP_SIZE).max_dbs(MAX_LMDB_DBS);
        // SAFETY: Environment is owned exclusively by this store instance with WithoutTls enabled.
        let env = unsafe { opts.open(path) }.map_err(|e| RankingAbError::Storage(e.to_string()))?;
        let wtxn = env.write_txn().map_err(|e| RankingAbError::Storage(e.to_string()))?;
        let heed::CommitOrAbort::Commit((experiments, idempotency, events, degraded)) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, heed::Error> {
                let experiments = dbo.create_database(wtxn, Some(DB_EXPERIMENTS))?;
                let idempotency = dbo.create_database(wtxn, Some(DB_IDEMPOTENCY))?;
                let events = dbo.create_database(wtxn, Some(DB_EVENTS))?;
                let degraded = dbo.create_database(wtxn, Some(DB_DEGRADED))?;
                Ok(heed::CommitOrAbort::<_, ()>::Commit((
                    experiments,
                    idempotency,
                    events,
                    degraded,
                )))
            })
            .map_err(|e| RankingAbError::Storage(format!("lmdb init failed: {e:?}")))?
        else {
            return Err(RankingAbError::Storage("lmdb init aborted".to_string()));
        };
        Ok(Self { env, experiments, idempotency, events, degraded })
    }

    pub fn create_experiment(
        &self,
        tenant_id: &str,
        idempotency_key: Option<&str>,
        input: CreateExperimentInput,
    ) -> Result<(RankingExperimentRecord, bool), RankingAbError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("experiment_name", &input.experiment_name)?;
        validate_non_empty("cookie_less_hash_salt", &input.cookie_less_hash_salt)?;
        validate_arms(&input.arms)?;

        let mut wtxn = self.env.write_txn().map_err(|e| RankingAbError::Storage(e.to_string()))?;

        if let Some(key) = idempotency_key {
            validate_non_empty("idempotency_key", key)?;
            let idem_db_key = tenant_key(tenant_id, key);
            if let Some(existing_id) =
                self.idempotency.get(&wtxn, &idem_db_key).map_err(storage_err)?
            {
                let exp_db_key = tenant_key(tenant_id, existing_id);
                if let Some(existing) =
                    self.experiments.get(&wtxn, &exp_db_key).map_err(storage_err)?
                {
                    return Ok((existing, false));
                }
            }
        }

        let id = match input.id {
            Some(explicit_id) => {
                validate_non_empty("id", &explicit_id)?;
                explicit_id
            }
            None => Uuid::new_v4().to_string(),
        };

        let exp_db_key = tenant_key(tenant_id, &id);
        if self.experiments.get(&wtxn, &exp_db_key).map_err(storage_err)?.is_some() {
            return Err(RankingAbError::Conflict(format!(
                "experiment '{id}' already exists for tenant '{tenant_id}'"
            )));
        }

        let now = now_ms();
        let status = DEFAULT_STATUS.to_string();
        let digest = compute_experiment_digest(
            &input.experiment_name,
            &input.cookie_less_hash_salt,
            &status,
            &input.arms,
        );

        let record = RankingExperimentRecord {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            experiment_name: input.experiment_name,
            cookie_less_hash_salt: input.cookie_less_hash_salt,
            arms: input.arms,
            status,
            experiment_digest_sha256: digest,
            version: 1,
            created_at_ms: now,
            updated_at_ms: now,
        };

        self.experiments.put(&mut wtxn, &exp_db_key, &record).map_err(storage_err)?;

        if let Some(key) = idempotency_key {
            let idem_db_key = tenant_key(tenant_id, key);
            self.idempotency.put(&mut wtxn, &idem_db_key, &id).map_err(storage_err)?;
        }

        let event = build_event(
            tenant_id,
            &id,
            "experiment.created",
            serde_json::json!({
                "experiment_id": record.id,
                "version": record.version,
                "experiment_digest_sha256": record.experiment_digest_sha256,
            }),
            now,
        );
        self.append_event(&mut wtxn, &event)?;
        wtxn.commit().map_err(storage_err)?;

        Ok((record, true))
    }

    pub fn get_experiment(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<RankingExperimentRecord, RankingAbError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("id", id)?;
        let rtxn = self.env.read_txn().map_err(storage_err)?;
        let key = tenant_key(tenant_id, id);
        self.experiments
            .get(&rtxn, &key)
            .map_err(storage_err)?
            .ok_or_else(|| RankingAbError::NotFound(format!("experiment '{id}' not found")))
    }

    pub fn list_experiments(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<RankingExperimentRecord>, RankingAbError> {
        validate_non_empty("tenant_id", tenant_id)?;
        let rtxn = self.env.read_txn().map_err(storage_err)?;
        let prefix = format!("{tenant_id}\0");
        let mut results = Vec::new();
        for item in self.experiments.prefix_iter(&rtxn, &prefix).map_err(storage_err)? {
            let (_, record) = item.map_err(storage_err)?;
            results.push(record);
        }
        Ok(results)
    }

    pub fn update_experiment(
        &self,
        tenant_id: &str,
        id: &str,
        input: UpdateExperimentInput,
    ) -> Result<RankingExperimentRecord, RankingAbError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("id", id)?;

        let mut wtxn = self.env.write_txn().map_err(storage_err)?;
        let key = tenant_key(tenant_id, id);
        let mut record = self
            .experiments
            .get(&wtxn, &key)
            .map_err(storage_err)?
            .ok_or_else(|| RankingAbError::NotFound(format!("experiment '{id}' not found")))?;

        if record.version != input.expected_version {
            return Err(RankingAbError::Conflict(format!(
                "version conflict for experiment '{id}': expected {}, actual {}",
                input.expected_version, record.version
            )));
        }

        if let Some(name) = input.experiment_name {
            validate_non_empty("experiment_name", &name)?;
            record.experiment_name = name;
        }
        if let Some(status) = input.status {
            validate_non_empty("status", &status)?;
            record.status = status;
        }
        if let Some(arms) = input.arms {
            validate_arms(&arms)?;
            record.arms = arms;
        }

        let now = now_ms();
        record.version = record.version.saturating_add(1);
        record.updated_at_ms = now;
        record.experiment_digest_sha256 = compute_experiment_digest(
            &record.experiment_name,
            &record.cookie_less_hash_salt,
            &record.status,
            &record.arms,
        );

        self.experiments.put(&mut wtxn, &key, &record).map_err(storage_err)?;

        let event = build_event(
            tenant_id,
            id,
            "experiment.updated",
            serde_json::json!({
                "experiment_id": record.id,
                "version": record.version,
                "status": record.status,
                "experiment_digest_sha256": record.experiment_digest_sha256,
            }),
            now,
        );
        self.append_event(&mut wtxn, &event)?;
        wtxn.commit().map_err(storage_err)?;

        Ok(record)
    }

    pub fn delete_experiment(&self, tenant_id: &str, id: &str) -> Result<(), RankingAbError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("id", id)?;

        let mut wtxn = self.env.write_txn().map_err(storage_err)?;
        let key = tenant_key(tenant_id, id);
        let existed = self.experiments.delete(&mut wtxn, &key).map_err(storage_err)?;
        if !existed {
            return Err(RankingAbError::NotFound(format!("experiment '{id}' not found")));
        }

        let prefix = format!("{tenant_id}\0");
        let mut keys_to_delete = Vec::new();
        for item in self.idempotency.prefix_iter(&wtxn, &prefix).map_err(storage_err)? {
            let (idem_key, exp_id) = item.map_err(storage_err)?;
            if exp_id == id {
                keys_to_delete.push(idem_key.to_string());
            }
        }
        for idem_key in keys_to_delete {
            self.idempotency.delete(&mut wtxn, &idem_key).map_err(storage_err)?;
        }

        let now = now_ms();
        let event = build_event(
            tenant_id,
            id,
            "experiment.deleted",
            serde_json::json!({
                "experiment_id": id,
                "cascaded_idempotency": true,
            }),
            now,
        );
        self.append_event(&mut wtxn, &event)?;
        wtxn.commit().map_err(storage_err)?;

        Ok(())
    }

    pub fn assign_bucket(
        &self,
        tenant_id: &str,
        experiment_id: &str,
        input: AssignBucketInput,
    ) -> Result<AssignBucketResult, RankingAbError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("experiment_id", experiment_id)?;
        validate_non_empty("subject_key", &input.subject_key)?;

        let rtxn = self.env.read_txn().map_err(storage_err)?;
        let key = tenant_key(tenant_id, experiment_id);
        let record = self.experiments.get(&rtxn, &key).map_err(storage_err)?.ok_or_else(|| {
            RankingAbError::NotFound(format!("experiment '{experiment_id}' not found"))
        })?;

        let degraded_mode =
            self.degraded.get(&rtxn, tenant_id).map_err(storage_err)?.is_some_and(|s| s.degraded);

        let bucket_0_to_99 = deterministic_bucket(
            tenant_id,
            experiment_id,
            &record.cookie_less_hash_salt,
            &input.subject_key,
        );

        let assigned_arm_id = if degraded_mode {
            record.arms[0].arm_id.clone()
        } else {
            select_arm_for_bucket(&record.arms, bucket_0_to_99).to_string()
        };

        Ok(AssignBucketResult {
            experiment_id: record.id,
            subject_key: input.subject_key,
            bucket_0_to_99,
            assigned_arm_id,
            degraded_mode,
        })
    }

    pub fn record_metrics(
        &self,
        tenant_id: &str,
        experiment_id: &str,
        input: RecordMetricInput,
    ) -> Result<ExperimentSummary, RankingAbError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("experiment_id", experiment_id)?;
        validate_non_empty("arm_id", &input.arm_id)?;

        let mut wtxn = self.env.write_txn().map_err(storage_err)?;
        let key = tenant_key(tenant_id, experiment_id);
        let mut record =
            self.experiments.get(&wtxn, &key).map_err(storage_err)?.ok_or_else(|| {
                RankingAbError::NotFound(format!("experiment '{experiment_id}' not found"))
            })?;

        let arm = record.arms.iter_mut().find(|a| a.arm_id == input.arm_id).ok_or_else(|| {
            RankingAbError::NotFound(format!(
                "arm '{}' not found in experiment '{experiment_id}'",
                input.arm_id
            ))
        })?;

        arm.impressions = arm.impressions.saturating_add(input.impressions_delta);
        arm.clicks = arm.clicks.saturating_add(input.clicks_delta);
        arm.conversions = arm.conversions.saturating_add(input.conversions_delta);

        let now = now_ms();
        record.updated_at_ms = now;
        self.experiments.put(&mut wtxn, &key, &record).map_err(storage_err)?;

        let summary = compute_summary(&record);

        let event = build_event(
            tenant_id,
            experiment_id,
            "experiment.metrics_recorded",
            serde_json::json!({
                "experiment_id": record.id,
                "arm_id": input.arm_id,
                "impressions_delta": input.impressions_delta,
                "clicks_delta": input.clicks_delta,
                "conversions_delta": input.conversions_delta,
                "ctr_lift_pct": summary.ctr_lift_pct,
                "target_11pct_lift_met": summary.target_11pct_lift_met,
            }),
            now,
        );
        self.append_event(&mut wtxn, &event)?;
        wtxn.commit().map_err(storage_err)?;

        Ok(summary)
    }

    pub fn set_degraded_mode(
        &self,
        tenant_id: &str,
        degraded: bool,
        reason: Option<String>,
    ) -> Result<DegradedModeState, RankingAbError> {
        validate_non_empty("tenant_id", tenant_id)?;
        let now = now_ms();
        let state = DegradedModeState {
            tenant_id: tenant_id.to_string(),
            degraded,
            reason: reason.clone(),
            updated_at_ms: now,
        };

        let mut wtxn = self.env.write_txn().map_err(storage_err)?;
        self.degraded.put(&mut wtxn, tenant_id, &state).map_err(storage_err)?;

        let event = build_event(
            tenant_id,
            tenant_id,
            "tenant.degraded_mode_changed",
            serde_json::json!({
                "degraded": degraded,
                "reason": reason,
            }),
            now,
        );
        self.append_event(&mut wtxn, &event)?;
        wtxn.commit().map_err(storage_err)?;

        Ok(state)
    }

    pub fn is_degraded(&self, tenant_id: &str) -> Result<bool, RankingAbError> {
        validate_non_empty("tenant_id", tenant_id)?;
        let rtxn = self.env.read_txn().map_err(storage_err)?;
        Ok(self.degraded.get(&rtxn, tenant_id).map_err(storage_err)?.is_some_and(|s| s.degraded))
    }

    pub fn list_events(&self, tenant_id: &str) -> Result<Vec<CloudEventEnvelope>, RankingAbError> {
        validate_non_empty("tenant_id", tenant_id)?;
        let rtxn = self.env.read_txn().map_err(storage_err)?;
        let prefix = format!("{tenant_id}\0");
        let mut results = Vec::new();
        for item in self.events.prefix_iter(&rtxn, &prefix).map_err(storage_err)? {
            let (_, event) = item.map_err(storage_err)?;
            results.push(event);
        }
        Ok(results)
    }

    fn append_event(
        &self,
        wtxn: &mut heed::RwTxn<'_>,
        event: &CloudEventEnvelope,
    ) -> Result<(), RankingAbError> {
        let key = format!("{}\0{:020}\0{}", event.tenant_id, event.time_ms, event.id);
        self.events.put(wtxn, &key, event).map_err(storage_err)
    }
}

fn storage_err(err: heed::Error) -> RankingAbError {
    RankingAbError::Storage(err.to_string())
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

fn tenant_key(tenant_id: &str, id: &str) -> String {
    format!("{tenant_id}\0{id}")
}

fn validate_non_empty(field: &str, value: &str) -> Result<(), RankingAbError> {
    if value.trim().is_empty() {
        return Err(RankingAbError::Validation(format!("{field} must not be empty")));
    }
    Ok(())
}

fn validate_arms(arms: &[ExperimentArm]) -> Result<(), RankingAbError> {
    if arms.len() < 2 {
        return Err(RankingAbError::Validation(
            "experiment must define at least 2 arms".to_string(),
        ));
    }

    let mut seen_ids = HashSet::new();
    let mut weight_sum: u64 = 0;

    for arm in arms {
        validate_non_empty("arm_id", &arm.arm_id)?;
        if !seen_ids.insert(arm.arm_id.as_str()) {
            return Err(RankingAbError::Validation(format!("duplicate arm_id '{}'", arm.arm_id)));
        }
        if !arm.bm25_weight.is_finite() || arm.bm25_weight < 0.0 {
            return Err(RankingAbError::Validation(format!(
                "arm '{}' bm25_weight must be finite and non-negative",
                arm.arm_id
            )));
        }
        if !arm.vector_weight.is_finite() || arm.vector_weight < 0.0 {
            return Err(RankingAbError::Validation(format!(
                "arm '{}' vector_weight must be finite and non-negative",
                arm.arm_id
            )));
        }
        weight_sum = weight_sum.saturating_add(u64::from(arm.weight_pct));
    }

    if weight_sum != 100 {
        return Err(RankingAbError::Validation(format!(
            "sum of arm weight_pct must equal 100, got {weight_sum}"
        )));
    }

    Ok(())
}

fn compute_experiment_digest(
    experiment_name: &str,
    cookie_less_hash_salt: &str,
    status: &str,
    arms: &[ExperimentArm],
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(SCHEMA_VERSION.as_bytes());
    hasher.update([0u8]);
    hasher.update(experiment_name.as_bytes());
    hasher.update([0u8]);
    hasher.update(cookie_less_hash_salt.as_bytes());
    hasher.update([0u8]);
    hasher.update(status.as_bytes());
    for arm in arms {
        hasher.update([0u8]);
        hasher.update(arm.arm_id.as_bytes());
        hasher.update(arm.weight_pct.to_be_bytes());
        hasher.update(arm.bm25_weight.to_bits().to_be_bytes());
        hasher.update(arm.vector_weight.to_bits().to_be_bytes());
    }
    hex::encode(hasher.finalize())
}

fn deterministic_bucket(
    tenant_id: &str,
    experiment_id: &str,
    salt: &str,
    subject_key: &str,
) -> u32 {
    let mut hasher = Sha256::new();
    hasher.update(tenant_id.as_bytes());
    hasher.update([0u8]);
    hasher.update(experiment_id.as_bytes());
    hasher.update([0u8]);
    hasher.update(salt.as_bytes());
    hasher.update([0u8]);
    hasher.update(subject_key.as_bytes());
    let digest = hasher.finalize();
    u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]) % 100
}

fn select_arm_for_bucket(arms: &[ExperimentArm], bucket_0_to_99: u32) -> &str {
    let mut cumulative: u32 = 0;
    for arm in arms {
        cumulative = cumulative.saturating_add(arm.weight_pct);
        if bucket_0_to_99 < cumulative {
            return &arm.arm_id;
        }
    }
    &arms[arms.len() - 1].arm_id
}

fn arm_ctr(arm: &ExperimentArm) -> f64 {
    if arm.impressions == 0 {
        0.0
    } else {
        arm.clicks as f64 / arm.impressions as f64
    }
}

fn compute_summary(record: &RankingExperimentRecord) -> ExperimentSummary {
    let control_idx = record.arms.iter().position(|a| a.arm_id == "control").unwrap_or(0);
    let control_ctr = arm_ctr(&record.arms[control_idx]);

    let mut best_treatment_arm = String::new();
    let mut best_treatment_ctr = -1.0_f64;

    for (idx, arm) in record.arms.iter().enumerate() {
        if idx == control_idx {
            continue;
        }
        let ctr = arm_ctr(arm);
        if ctr > best_treatment_ctr {
            best_treatment_ctr = ctr;
            best_treatment_arm = arm.arm_id.clone();
        }
    }

    if best_treatment_ctr < 0.0 {
        best_treatment_ctr = 0.0;
    }

    let ctr_lift_pct = if control_ctr > 0.0 {
        ((best_treatment_ctr - control_ctr) / control_ctr) * 100.0
    } else if best_treatment_ctr > 0.0 {
        100.0
    } else {
        0.0
    };

    let target_11pct_lift_met = ctr_lift_pct >= TARGET_LIFT_PCT;

    ExperimentSummary {
        experiment_id: record.id.clone(),
        control_ctr,
        best_treatment_arm,
        best_treatment_ctr,
        ctr_lift_pct,
        target_11pct_lift_met,
    }
}

fn build_event(
    tenant_id: &str,
    subject: &str,
    action: &str,
    data: serde_json::Value,
    time_ms: u64,
) -> CloudEventEnvelope {
    CloudEventEnvelope {
        specversion: "1.0".to_string(),
        id: Uuid::new_v4().to_string(),
        source: "granola-ranking-ab-lab".to_string(),
        event_type: EVENT_TYPE.to_string(),
        subject: subject.to_string(),
        time_ms,
        datacontenttype: "application/json".to_string(),
        tenant_id: tenant_id.to_string(),
        schema_version: SCHEMA_VERSION.to_string(),
        action: action.to_string(),
        data,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use tempfile::TempDir;

    fn sample_arms(control_weight: u32, treatment_weight: u32) -> Vec<ExperimentArm> {
        vec![
            ExperimentArm {
                arm_id: "control".to_string(),
                weight_pct: control_weight,
                bm25_weight: 0.7,
                vector_weight: 0.3,
                impressions: 0,
                clicks: 0,
                conversions: 0,
            },
            ExperimentArm {
                arm_id: "hybrid_v2".to_string(),
                weight_pct: treatment_weight,
                bm25_weight: 0.4,
                vector_weight: 0.6,
                impressions: 0,
                clicks: 0,
                conversions: 0,
            },
        ]
    }

    fn create_input(id: Option<&str>, name: &str, salt: &str) -> CreateExperimentInput {
        CreateExperimentInput {
            id: id.map(str::to_string),
            experiment_name: name.to_string(),
            cookie_less_hash_salt: salt.to_string(),
            arms: sample_arms(50, 50),
        }
    }

    #[test]
    fn test_crud_and_reopen_persistence() {
        let dir = TempDir::new().expect("tempdir");
        let created_id: String;

        {
            let store = RankingAbStore::open(dir.path()).expect("open");
            let (rec, created) = store
                .create_experiment(
                    "tenant_a",
                    None,
                    create_input(Some("exp-1"), "bm25-vs-hybrid", "salt-2026"),
                )
                .expect("create");
            assert!(created);
            assert_eq!(rec.id, "exp-1");
            assert_eq!(rec.version, 1);
            assert_eq!(rec.status, "active");
            assert_eq!(rec.experiment_digest_sha256.len(), 64);
            created_id = rec.id;

            let updated = store
                .update_experiment(
                    "tenant_a",
                    &created_id,
                    UpdateExperimentInput {
                        expected_version: 1,
                        experiment_name: Some("bm25-vs-hybrid-v2".to_string()),
                        status: Some("running".to_string()),
                        arms: None,
                    },
                )
                .expect("update");
            assert_eq!(updated.version, 2);
            assert_eq!(updated.status, "running");
        }

        let reopened = RankingAbStore::open(dir.path()).expect("reopen");
        let fetched = reopened.get_experiment("tenant_a", &created_id).expect("get");
        assert_eq!(fetched.experiment_name, "bm25-vs-hybrid-v2");
        assert_eq!(fetched.status, "running");
        assert_eq!(fetched.version, 2);

        let all = reopened.list_experiments("tenant_a").expect("list");
        assert_eq!(all.len(), 1);
    }

    #[test]
    fn test_arm_weight_sum_validation() {
        let dir = TempDir::new().expect("tempdir");
        let store = RankingAbStore::open(dir.path()).expect("open");

        let bad_sum = CreateExperimentInput {
            id: None,
            experiment_name: "bad-weights".to_string(),
            cookie_less_hash_salt: "s".to_string(),
            arms: sample_arms(40, 50),
        };
        let err = store.create_experiment("tenant_a", None, bad_sum).unwrap_err();
        assert!(matches!(err, RankingAbError::Validation(_)));

        let too_few = CreateExperimentInput {
            id: None,
            experiment_name: "one-arm".to_string(),
            cookie_less_hash_salt: "s".to_string(),
            arms: vec![sample_arms(100, 0)[0].clone()],
        };
        let err2 = store.create_experiment("tenant_a", None, too_few).unwrap_err();
        assert!(matches!(err2, RankingAbError::Validation(_)));
    }

    #[test]
    fn test_deterministic_sha256_bucketing_stability_and_distribution() {
        let dir = TempDir::new().expect("tempdir");
        let store = RankingAbStore::open(dir.path()).expect("open");

        let (rec, _) = store
            .create_experiment(
                "tenant_a",
                None,
                create_input(Some("exp-bucket"), "bucket-test", "fixed-salt-49"),
            )
            .expect("create");

        let first = store
            .assign_bucket(
                "tenant_a",
                &rec.id,
                AssignBucketInput { subject_key: "anon-user-123".to_string() },
            )
            .expect("assign 1");
        let second = store
            .assign_bucket(
                "tenant_a",
                &rec.id,
                AssignBucketInput { subject_key: "anon-user-123".to_string() },
            )
            .expect("assign 2");
        assert_eq!(first, second);
        assert!(first.bucket_0_to_99 < 100);
        assert!(!first.degraded_mode);

        let mut counts: HashMap<String, usize> = HashMap::new();
        for i in 0..1000 {
            let res = store
                .assign_bucket(
                    "tenant_a",
                    &rec.id,
                    AssignBucketInput { subject_key: format!("subject-{i}") },
                )
                .expect("assign");
            *counts.entry(res.assigned_arm_id).or_insert(0) += 1;
        }
        let control_count = *counts.get("control").unwrap_or(&0);
        let treatment_count = *counts.get("hybrid_v2").unwrap_or(&0);
        assert_eq!(control_count + treatment_count, 1000);
        assert!((400..=600).contains(&control_count));
        assert!((400..=600).contains(&treatment_count));
    }

    #[test]
    fn test_ctr_lift_calculation_and_target_11pct() {
        let dir = TempDir::new().expect("tempdir");
        let store = RankingAbStore::open(dir.path()).expect("open");
        let (rec, _) = store
            .create_experiment(
                "tenant_a",
                None,
                create_input(Some("exp-ctr"), "ctr-test", "salt-ctr"),
            )
            .expect("create");

        let s1 = store
            .record_metrics(
                "tenant_a",
                &rec.id,
                RecordMetricInput {
                    arm_id: "control".to_string(),
                    impressions_delta: 1000,
                    clicks_delta: 100,
                    conversions_delta: 10,
                },
            )
            .expect("metrics control");
        assert!((s1.control_ctr - 0.10).abs() < 1e-9);
        assert!(!s1.target_11pct_lift_met);

        let s2 = store
            .record_metrics(
                "tenant_a",
                &rec.id,
                RecordMetricInput {
                    arm_id: "hybrid_v2".to_string(),
                    impressions_delta: 1000,
                    clicks_delta: 108,
                    conversions_delta: 12,
                },
            )
            .expect("metrics treatment below target");
        assert!((s2.ctr_lift_pct - 8.0).abs() < 1e-6);
        assert!(!s2.target_11pct_lift_met);

        let s3 = store
            .record_metrics(
                "tenant_a",
                &rec.id,
                RecordMetricInput {
                    arm_id: "hybrid_v2".to_string(),
                    impressions_delta: 0,
                    clicks_delta: 4,
                    conversions_delta: 1,
                },
            )
            .expect("metrics treatment meeting target");
        assert_eq!(s3.best_treatment_arm, "hybrid_v2");
        assert!((s3.ctr_lift_pct - 12.0).abs() < 1e-6);
        assert!(s3.target_11pct_lift_met);
    }

    #[test]
    fn test_idempotency_replay_returns_existing() {
        let dir = TempDir::new().expect("tempdir");
        let store = RankingAbStore::open(dir.path()).expect("open");

        let (first, created1) = store
            .create_experiment(
                "tenant_a",
                Some("idem-key-1"),
                create_input(None, "idem-exp", "salt-idem"),
            )
            .expect("create 1");
        let (second, created2) = store
            .create_experiment(
                "tenant_a",
                Some("idem-key-1"),
                create_input(None, "idem-exp", "salt-idem"),
            )
            .expect("create 2");

        assert!(created1);
        assert!(!created2);
        assert_eq!(first.id, second.id);
        assert_eq!(store.list_experiments("tenant_a").expect("list").len(), 1);
    }

    #[test]
    fn test_optimistic_locking_conflict() {
        let dir = TempDir::new().expect("tempdir");
        let store = RankingAbStore::open(dir.path()).expect("open");

        let (rec, _) = store
            .create_experiment("tenant_a", None, create_input(Some("exp-lock"), "lock", "salt"))
            .expect("create");
        let err = store
            .update_experiment(
                "tenant_a",
                &rec.id,
                UpdateExperimentInput {
                    expected_version: 99,
                    experiment_name: Some("stale-update".to_string()),
                    status: None,
                    arms: None,
                },
            )
            .unwrap_err();
        assert!(matches!(err, RankingAbError::Conflict(_)));
    }

    #[test]
    fn test_cross_tenant_isolation() {
        let dir = TempDir::new().expect("tempdir");
        let store = RankingAbStore::open(dir.path()).expect("open");

        let (rec_a, _) = store
            .create_experiment("tenant_a", None, create_input(Some("shared-id"), "exp-a", "sa"))
            .expect("create a");
        let (rec_b, _) = store
            .create_experiment("tenant_b", None, create_input(Some("shared-id"), "exp-b", "sb"))
            .expect("create b");

        assert_eq!(rec_a.experiment_name, "exp-a");
        assert_eq!(rec_b.experiment_name, "exp-b");
        assert_eq!(store.list_experiments("tenant_a").expect("list a").len(), 1);
        assert_eq!(store.list_experiments("tenant_b").expect("list b").len(), 1);

        let err = store.get_experiment("tenant_c", "shared-id").unwrap_err();
        assert!(matches!(err, RankingAbError::NotFound(_)));
    }

    #[test]
    fn test_delete_cascades_idempotency_and_preserves_events() {
        let dir = TempDir::new().expect("tempdir");
        let store = RankingAbStore::open(dir.path()).expect("open");

        let (rec, _) = store
            .create_experiment(
                "tenant_a",
                Some("idem-del"),
                create_input(Some("exp-del"), "del-test", "salt-del"),
            )
            .expect("create");
        store.delete_experiment("tenant_a", &rec.id).expect("delete");

        assert!(matches!(
            store.get_experiment("tenant_a", &rec.id).unwrap_err(),
            RankingAbError::NotFound(_)
        ));

        let events = store.list_events("tenant_a").expect("events");
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].action, "experiment.created");
        assert_eq!(events[1].action, "experiment.deleted");
        assert_eq!(events[0].event_type, EVENT_TYPE);

        let (recreated, is_new) = store
            .create_experiment(
                "tenant_a",
                Some("idem-del"),
                create_input(Some("exp-del-2"), "del-test-2", "salt-del-2"),
            )
            .expect("recreate");
        assert!(is_new);
        assert_eq!(recreated.id, "exp-del-2");
    }

    #[test]
    fn test_degraded_mode_routes_to_control_arm() {
        let dir = TempDir::new().expect("tempdir");
        let store = RankingAbStore::open(dir.path()).expect("open");

        let (rec, _) = store
            .create_experiment(
                "tenant_a",
                None,
                create_input(Some("exp-deg"), "deg-test", "salt-deg"),
            )
            .expect("create");

        assert!(!store.is_degraded("tenant_a").expect("is_degraded"));
        let state = store
            .set_degraded_mode("tenant_a", true, Some("vector index latency".to_string()))
            .expect("set degraded");
        assert!(state.degraded);
        assert!(store.is_degraded("tenant_a").expect("is_degraded true"));

        for i in 0..50 {
            let res = store
                .assign_bucket(
                    "tenant_a",
                    &rec.id,
                    AssignBucketInput { subject_key: format!("deg-subj-{i}") },
                )
                .expect("assign degraded");
            assert!(res.degraded_mode);
            assert_eq!(res.assigned_arm_id, "control");
        }
    }

    #[test]
    fn test_three_arm_weight_distribution_and_duplicate_arm_rejected() {
        let dir = TempDir::new().expect("tempdir");
        let store = RankingAbStore::open(dir.path()).expect("open");

        let dup_input = CreateExperimentInput {
            id: None,
            experiment_name: "dup".to_string(),
            cookie_less_hash_salt: "s".to_string(),
            arms: vec![
                ExperimentArm {
                    arm_id: "control".to_string(),
                    weight_pct: 50,
                    bm25_weight: 0.7,
                    vector_weight: 0.3,
                    impressions: 0,
                    clicks: 0,
                    conversions: 0,
                },
                ExperimentArm {
                    arm_id: "control".to_string(),
                    weight_pct: 50,
                    bm25_weight: 0.5,
                    vector_weight: 0.5,
                    impressions: 0,
                    clicks: 0,
                    conversions: 0,
                },
            ],
        };
        assert!(matches!(
            store.create_experiment("tenant_a", None, dup_input).unwrap_err(),
            RankingAbError::Validation(_)
        ));

        let three_arms = CreateExperimentInput {
            id: Some("exp-3arm".to_string()),
            experiment_name: "three-way".to_string(),
            cookie_less_hash_salt: "salt-3".to_string(),
            arms: vec![
                ExperimentArm {
                    arm_id: "control".to_string(),
                    weight_pct: 20,
                    bm25_weight: 0.8,
                    vector_weight: 0.2,
                    impressions: 0,
                    clicks: 0,
                    conversions: 0,
                },
                ExperimentArm {
                    arm_id: "arm_b".to_string(),
                    weight_pct: 30,
                    bm25_weight: 0.5,
                    vector_weight: 0.5,
                    impressions: 0,
                    clicks: 0,
                    conversions: 0,
                },
                ExperimentArm {
                    arm_id: "arm_c".to_string(),
                    weight_pct: 50,
                    bm25_weight: 0.2,
                    vector_weight: 0.8,
                    impressions: 0,
                    clicks: 0,
                    conversions: 0,
                },
            ],
        };
        let (rec, created) = store.create_experiment("tenant_a", None, three_arms).expect("create");
        assert!(created);
        assert_eq!(rec.arms.len(), 3);

        let r0 = select_arm_for_bucket(&rec.arms, 0);
        let r19 = select_arm_for_bucket(&rec.arms, 19);
        let r20 = select_arm_for_bucket(&rec.arms, 20);
        let r49 = select_arm_for_bucket(&rec.arms, 49);
        let r50 = select_arm_for_bucket(&rec.arms, 50);
        let r99 = select_arm_for_bucket(&rec.arms, 99);
        assert_eq!(r0, "control");
        assert_eq!(r19, "control");
        assert_eq!(r20, "arm_b");
        assert_eq!(r49, "arm_b");
        assert_eq!(r50, "arm_c");
        assert_eq!(r99, "arm_c");
    }
}
