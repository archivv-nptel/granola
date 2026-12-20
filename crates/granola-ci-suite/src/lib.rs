//! Granola R24-F15: Automated Contract, Load & Regression CI Suite.
//!
//! Provides a tenant-isolated, ACID LMDB-backed CI quality snapshot store and immutable
//! evidence ledger (`Core-Unique`, `internal.core.v1`):
//! - Deterministic contract schema drift detection (`expected_endpoints` minus `observed_endpoints`)
//! - SLA latency budget enforcement (`p95_latency_ms <= sla_budget_ms`) and IDOR matrix gating
//! - Immutable `evidence_ledger` LMDB database surviving snapshot deletion
//! - Optimistic locking (`expected_version` -> `VersionConflict`), `Idempotency-Key` deduplication,
//!   cascading delete without resurrection, CloudEvents 1.0 envelopes, and canonical SHA-256 checksums.

#![deny(clippy::todo)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use heed::types::{SerdeJson, Str};
use heed::{CommitOrAbort, Database, Env, EnvOpenOptions, WithoutTls};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub const EVENT_TYPE_F15: &str = "com.strataiq.r24.automated_contract_load_regression_ci_suite.v1";
pub const CLOUDEVENT_SOURCE: &str = "urn:granola:ci-suite:f15";
pub const CONTRACT_SCHEMA_VERSION: &str = "internal.core.v1";

#[derive(Debug, Error)]
pub enum CiSuiteError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("CI quality snapshot not found: {0}")]
    NotFound(String),
    #[error("optimistic lock conflict: expected version {expected}, actual version {actual}")]
    VersionConflict { expected: u64, actual: u64 },
    #[error("storage error: {0}")]
    Storage(String),
}

impl From<heed::Error> for CiSuiteError {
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
pub struct CiQualitySnapshot {
    pub id: String,
    pub tenant_id: String,
    pub idempotency_key: String,
    pub version: u64,
    pub status: String,
    pub suite_name: String,
    pub target_contract: String,
    pub expected_endpoints: Vec<String>,
    pub observed_endpoints: Vec<String>,
    pub drift_detected: bool,
    pub missing_endpoints: Vec<String>,
    pub p95_latency_ms: u32,
    pub sla_budget_ms: u32,
    pub idor_matrix_passed: bool,
    pub runs_executed: u64,
    pub degraded_mode: bool,
    pub payload_json: serde_json::Value,
    pub cloudevent: CloudEventEnvelope,
    pub audit_checksum: String,
    pub created_at_epoch_ms: u64,
    pub updated_at_epoch_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CiEvidenceLedgerEntry {
    pub entry_id: String,
    pub tenant_id: String,
    pub snapshot_id: String,
    pub suite_name: String,
    pub verdict: String,
    pub drift_count: usize,
    pub idor_failures: usize,
    pub p95_latency_ms: u32,
    pub evidence_sha256: String,
    pub recorded_at_epoch_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateCiSnapshotRequest {
    pub suite_name: String,
    pub target_contract: String,
    pub expected_endpoints: Vec<String>,
    pub observed_endpoints: Vec<String>,
    pub p95_latency_ms: u32,
    pub sla_budget_ms: u32,
    pub idor_matrix_passed: bool,
    pub payload_json: serde_json::Value,
    #[serde(default)]
    pub simulate_degraded: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateCiSnapshotRequest {
    pub expected_version: u64,
    pub status: Option<String>,
    pub observed_endpoints: Option<Vec<String>>,
    pub p95_latency_ms: Option<u32>,
    pub idor_matrix_passed: Option<bool>,
    pub payload_json: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvaluateSuiteRequest {
    pub observed_endpoints: Vec<String>,
    pub p95_latency_ms: u32,
    pub idor_matrix_passed: bool,
}

#[derive(Clone)]
pub struct CiSuiteStore {
    env: Env<WithoutTls>,
    snapshots: Database<'static, Str, SerdeJson<CiQualitySnapshot>>,
    idempotency: Database<'static, Str, Str>,
    evidence_ledger: Database<'static, Str, SerdeJson<CiEvidenceLedgerEntry>>,
}

impl CiSuiteStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, CiSuiteError> {
        let dir = path.as_ref();
        fs::create_dir_all(dir)
            .map_err(|e| CiSuiteError::Storage(format!("create_dir_all failed: {e}")))?;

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
                .map_err(|e| CiSuiteError::Storage(format!("lmdb open failed: {e}")))?
        };

        let wtxn =
            env.write_txn().map_err(|e| CiSuiteError::Storage(format!("write_txn failed: {e}")))?;
        let (snapshots, idempotency, evidence_ledger) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, CiSuiteError> {
                let snapshots =
                    dbo.create_database(wtxn, Some("granola_ci_quality_snapshots_f15")).map_err(
                        |e| CiSuiteError::Storage(format!("create snapshots db failed: {e}")),
                    )?;
                let idempotency =
                    dbo.create_database(wtxn, Some("granola_f15_idempotency")).map_err(|e| {
                        CiSuiteError::Storage(format!("create idempotency db failed: {e}"))
                    })?;
                let evidence_ledger =
                    dbo.create_database(wtxn, Some("evidence_ledger")).map_err(|e| {
                        CiSuiteError::Storage(format!("create evidence_ledger db failed: {e}"))
                    })?;
                Ok(CommitOrAbort::<_, ()>::Commit((snapshots, idempotency, evidence_ledger)))
            })
            .map_err(|e| CiSuiteError::Storage(format!("create dbs failed: {e}")))?
            .unwrap_commit();

        Ok(Self { env, snapshots, idempotency, evidence_ledger })
    }

    pub fn create_snapshot(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
        req: CreateCiSnapshotRequest,
    ) -> Result<CiQualitySnapshot, CiSuiteError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("idempotency_key", idempotency_key)?;
        validate_non_empty("suite_name", &req.suite_name)?;
        validate_non_empty("target_contract", &req.target_contract)?;
        validate_endpoints("expected_endpoints", &req.expected_endpoints, true)?;
        validate_endpoints("observed_endpoints", &req.observed_endpoints, false)?;
        if req.sla_budget_ms == 0 {
            return Err(CiSuiteError::Validation(
                "sla_budget_ms must be greater than 0".to_string(),
            ));
        }

        let idem_key = idempotency_composite_key(tenant_id, idempotency_key);
        let mut wtxn = self
            .env
            .write_txn()
            .map_err(|e| CiSuiteError::Storage(format!("write_txn failed: {e}")))?;

        if let Some(existing_id) = self
            .idempotency
            .get(&wtxn, &idem_key)
            .map_err(|e| CiSuiteError::Storage(format!("idempotency get failed: {e}")))?
        {
            let existing_key = composite_key(tenant_id, existing_id);
            if let Some(existing) = self
                .snapshots
                .get(&wtxn, &existing_key)
                .map_err(|e| CiSuiteError::Storage(format!("snapshot get failed: {e}")))?
            {
                return Ok(existing);
            }
        }

        let eval = evaluate_contract(
            &req.expected_endpoints,
            &req.observed_endpoints,
            req.p95_latency_ms,
            req.sla_budget_ms,
            req.idor_matrix_passed,
        );

        let id = format!("ci-{}", Uuid::new_v4());
        let now = now_epoch_ms();
        let status =
            if req.simulate_degraded { "degraded".to_string() } else { eval.verdict.to_string() };

        let cloudevent = build_cloudevent(tenant_id, &id, now);
        let mut snapshot = CiQualitySnapshot {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            idempotency_key: idempotency_key.to_string(),
            version: 1,
            status,
            suite_name: req.suite_name,
            target_contract: req.target_contract,
            expected_endpoints: req.expected_endpoints,
            observed_endpoints: req.observed_endpoints,
            drift_detected: eval.drift_detected,
            missing_endpoints: eval.missing_endpoints,
            p95_latency_ms: req.p95_latency_ms,
            sla_budget_ms: req.sla_budget_ms,
            idor_matrix_passed: req.idor_matrix_passed,
            runs_executed: 1,
            degraded_mode: req.simulate_degraded,
            payload_json: req.payload_json,
            cloudevent,
            audit_checksum: String::new(),
            created_at_epoch_ms: now,
            updated_at_epoch_ms: now,
        };
        snapshot.audit_checksum = compute_snapshot_checksum(&snapshot);

        let ledger_entry = build_evidence_entry(
            tenant_id,
            &snapshot.id,
            &snapshot.suite_name,
            eval.verdict,
            snapshot.missing_endpoints.len(),
            snapshot.idor_matrix_passed,
            snapshot.p95_latency_ms,
            now,
        );
        let ledger_key = evidence_composite_key(tenant_id, now, &ledger_entry.entry_id);

        let key = composite_key(tenant_id, &id);
        self.snapshots
            .put(&mut wtxn, &key, &snapshot)
            .map_err(|e| CiSuiteError::Storage(format!("put snapshot failed: {e}")))?;
        self.idempotency
            .put(&mut wtxn, &idem_key, &id)
            .map_err(|e| CiSuiteError::Storage(format!("put idempotency failed: {e}")))?;
        self.evidence_ledger
            .put(&mut wtxn, &ledger_key, &ledger_entry)
            .map_err(|e| CiSuiteError::Storage(format!("put evidence_ledger failed: {e}")))?;
        wtxn.commit()
            .map_err(|e| CiSuiteError::Storage(format!("commit create_snapshot failed: {e}")))?;

        Ok(snapshot)
    }

    pub fn list_snapshots(&self, tenant_id: &str) -> Result<Vec<CiQualitySnapshot>, CiSuiteError> {
        validate_non_empty("tenant_id", tenant_id)?;
        let rtxn = self
            .env
            .read_txn()
            .map_err(|e| CiSuiteError::Storage(format!("read_txn failed: {e}")))?;
        let prefix = format!("{tenant_id}::");
        let mut results = Vec::new();
        let iter = self
            .snapshots
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| CiSuiteError::Storage(format!("prefix_iter failed: {e}")))?;
        for entry in iter {
            let (_, val) =
                entry.map_err(|e| CiSuiteError::Storage(format!("iter entry failed: {e}")))?;
            if val.tenant_id == tenant_id {
                results.push(val);
            }
        }
        results.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(results)
    }

    pub fn get_snapshot(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<CiQualitySnapshot, CiSuiteError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("id", id)?;
        let rtxn = self
            .env
            .read_txn()
            .map_err(|e| CiSuiteError::Storage(format!("read_txn failed: {e}")))?;
        let key = composite_key(tenant_id, id);
        self.snapshots
            .get(&rtxn, &key)
            .map_err(|e| CiSuiteError::Storage(format!("get snapshot failed: {e}")))?
            .ok_or_else(|| CiSuiteError::NotFound(id.to_string()))
    }

    pub fn update_snapshot(
        &self,
        tenant_id: &str,
        id: &str,
        req: UpdateCiSnapshotRequest,
    ) -> Result<CiQualitySnapshot, CiSuiteError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("id", id)?;
        if let Some(ref status) = req.status {
            validate_status(status)?;
        }
        if let Some(ref observed) = req.observed_endpoints {
            validate_endpoints("observed_endpoints", observed, false)?;
        }

        let key = composite_key(tenant_id, id);
        let mut wtxn = self
            .env
            .write_txn()
            .map_err(|e| CiSuiteError::Storage(format!("write_txn failed: {e}")))?;
        let mut snapshot = self
            .snapshots
            .get(&wtxn, &key)
            .map_err(|e| CiSuiteError::Storage(format!("get snapshot failed: {e}")))?
            .ok_or_else(|| CiSuiteError::NotFound(id.to_string()))?;

        if snapshot.version != req.expected_version {
            return Err(CiSuiteError::VersionConflict {
                expected: req.expected_version,
                actual: snapshot.version,
            });
        }

        let mut recompute_metrics = false;
        if let Some(observed_endpoints) = req.observed_endpoints {
            snapshot.observed_endpoints = observed_endpoints;
            recompute_metrics = true;
        }
        if let Some(p95_latency_ms) = req.p95_latency_ms {
            snapshot.p95_latency_ms = p95_latency_ms;
            recompute_metrics = true;
        }
        if let Some(idor_matrix_passed) = req.idor_matrix_passed {
            snapshot.idor_matrix_passed = idor_matrix_passed;
            recompute_metrics = true;
        }
        if let Some(payload_json) = req.payload_json {
            snapshot.payload_json = payload_json;
        }

        if recompute_metrics {
            let eval = evaluate_contract(
                &snapshot.expected_endpoints,
                &snapshot.observed_endpoints,
                snapshot.p95_latency_ms,
                snapshot.sla_budget_ms,
                snapshot.idor_matrix_passed,
            );
            snapshot.missing_endpoints = eval.missing_endpoints;
            snapshot.drift_detected = eval.drift_detected;
            if req.status.is_none() && !snapshot.degraded_mode {
                snapshot.status = eval.verdict.to_string();
            }
        }

        if let Some(status) = req.status {
            snapshot.degraded_mode = status == "degraded";
            snapshot.status = status;
        }

        let now = now_epoch_ms();
        snapshot.version += 1;
        snapshot.updated_at_epoch_ms = now;
        snapshot.cloudevent = build_cloudevent(tenant_id, &snapshot.id, now);
        snapshot.audit_checksum = compute_snapshot_checksum(&snapshot);

        self.snapshots
            .put(&mut wtxn, &key, &snapshot)
            .map_err(|e| CiSuiteError::Storage(format!("put update_snapshot failed: {e}")))?;
        wtxn.commit()
            .map_err(|e| CiSuiteError::Storage(format!("commit update_snapshot failed: {e}")))?;

        Ok(snapshot)
    }

    pub fn delete_snapshot(&self, tenant_id: &str, id: &str) -> Result<(), CiSuiteError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("id", id)?;
        let key = composite_key(tenant_id, id);
        let mut wtxn = self
            .env
            .write_txn()
            .map_err(|e| CiSuiteError::Storage(format!("write_txn failed: {e}")))?;
        let snapshot = self
            .snapshots
            .get(&wtxn, &key)
            .map_err(|e| CiSuiteError::Storage(format!("get snapshot failed: {e}")))?
            .ok_or_else(|| CiSuiteError::NotFound(id.to_string()))?;

        let idem_key = idempotency_composite_key(tenant_id, &snapshot.idempotency_key);
        self.snapshots
            .delete(&mut wtxn, &key)
            .map_err(|e| CiSuiteError::Storage(format!("delete snapshot failed: {e}")))?;
        self.idempotency
            .delete(&mut wtxn, &idem_key)
            .map_err(|e| CiSuiteError::Storage(format!("delete idempotency failed: {e}")))?;
        // Note: `evidence_ledger` is strictly immutable and intentionally survives snapshot deletion.
        wtxn.commit()
            .map_err(|e| CiSuiteError::Storage(format!("commit delete_snapshot failed: {e}")))?;
        Ok(())
    }

    pub fn evaluate_suite(
        &self,
        tenant_id: &str,
        id: &str,
        req: EvaluateSuiteRequest,
    ) -> Result<CiQualitySnapshot, CiSuiteError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("id", id)?;
        validate_endpoints("observed_endpoints", &req.observed_endpoints, false)?;

        let key = composite_key(tenant_id, id);
        let mut wtxn = self
            .env
            .write_txn()
            .map_err(|e| CiSuiteError::Storage(format!("write_txn failed: {e}")))?;
        let mut snapshot = self
            .snapshots
            .get(&wtxn, &key)
            .map_err(|e| CiSuiteError::Storage(format!("get snapshot failed: {e}")))?
            .ok_or_else(|| CiSuiteError::NotFound(id.to_string()))?;

        let eval = evaluate_contract(
            &snapshot.expected_endpoints,
            &req.observed_endpoints,
            req.p95_latency_ms,
            snapshot.sla_budget_ms,
            req.idor_matrix_passed,
        );

        let now = now_epoch_ms();
        snapshot.observed_endpoints = req.observed_endpoints;
        snapshot.missing_endpoints = eval.missing_endpoints;
        snapshot.drift_detected = eval.drift_detected;
        snapshot.p95_latency_ms = req.p95_latency_ms;
        snapshot.idor_matrix_passed = req.idor_matrix_passed;
        snapshot.runs_executed += 1;
        snapshot.version += 1;
        snapshot.status =
            if snapshot.degraded_mode { "degraded".to_string() } else { eval.verdict.to_string() };
        snapshot.updated_at_epoch_ms = now;
        snapshot.cloudevent = build_cloudevent(tenant_id, &snapshot.id, now);
        snapshot.audit_checksum = compute_snapshot_checksum(&snapshot);

        let ledger_entry = build_evidence_entry(
            tenant_id,
            &snapshot.id,
            &snapshot.suite_name,
            eval.verdict,
            snapshot.missing_endpoints.len(),
            snapshot.idor_matrix_passed,
            snapshot.p95_latency_ms,
            now,
        );
        let ledger_key = evidence_composite_key(tenant_id, now, &ledger_entry.entry_id);

        self.snapshots
            .put(&mut wtxn, &key, &snapshot)
            .map_err(|e| CiSuiteError::Storage(format!("put evaluate_suite failed: {e}")))?;
        self.evidence_ledger
            .put(&mut wtxn, &ledger_key, &ledger_entry)
            .map_err(|e| CiSuiteError::Storage(format!("put evidence_ledger failed: {e}")))?;
        wtxn.commit()
            .map_err(|e| CiSuiteError::Storage(format!("commit evaluate_suite failed: {e}")))?;

        Ok(snapshot)
    }

    pub fn list_evidence_ledger(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<CiEvidenceLedgerEntry>, CiSuiteError> {
        validate_non_empty("tenant_id", tenant_id)?;
        let rtxn = self
            .env
            .read_txn()
            .map_err(|e| CiSuiteError::Storage(format!("read_txn failed: {e}")))?;
        let prefix = format!("{tenant_id}::");
        let mut results = Vec::new();
        let iter = self
            .evidence_ledger
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| CiSuiteError::Storage(format!("evidence prefix_iter failed: {e}")))?;
        for entry in iter {
            let (_, val) = entry
                .map_err(|e| CiSuiteError::Storage(format!("evidence iter entry failed: {e}")))?;
            if val.tenant_id == tenant_id {
                results.push(val);
            }
        }
        results.sort_by(|a, b| {
            a.recorded_at_epoch_ms
                .cmp(&b.recorded_at_epoch_ms)
                .then_with(|| a.entry_id.cmp(&b.entry_id))
        });
        Ok(results)
    }
}

struct ContractEvaluation {
    missing_endpoints: Vec<String>,
    drift_detected: bool,
    verdict: &'static str,
}

fn evaluate_contract(
    expected_endpoints: &[String],
    observed_endpoints: &[String],
    p95_latency_ms: u32,
    sla_budget_ms: u32,
    idor_matrix_passed: bool,
) -> ContractEvaluation {
    let observed_set: BTreeSet<&str> = observed_endpoints.iter().map(String::as_str).collect();
    let mut seen_missing: BTreeSet<&str> = BTreeSet::new();
    let mut missing_endpoints = Vec::new();
    for endpoint in expected_endpoints {
        if !observed_set.contains(endpoint.as_str()) && seen_missing.insert(endpoint.as_str()) {
            missing_endpoints.push(endpoint.clone());
        }
    }
    let drift_detected = !missing_endpoints.is_empty();
    let verdict = if !drift_detected && idor_matrix_passed && p95_latency_ms <= sla_budget_ms {
        "passed"
    } else {
        "failed"
    };
    ContractEvaluation { missing_endpoints, drift_detected, verdict }
}

fn build_cloudevent(tenant_id: &str, snapshot_id: &str, now: u64) -> CloudEventEnvelope {
    CloudEventEnvelope {
        specversion: "1.0".to_string(),
        id: format!("evt-{}", Uuid::new_v4()),
        source: CLOUDEVENT_SOURCE.to_string(),
        event_type: EVENT_TYPE_F15.to_string(),
        subject: format!("{tenant_id}/{snapshot_id}"),
        time_epoch_ms: now,
        datacontenttype: "application/json".to_string(),
    }
}

#[allow(clippy::too_many_arguments)]
fn build_evidence_entry(
    tenant_id: &str,
    snapshot_id: &str,
    suite_name: &str,
    verdict: &str,
    drift_count: usize,
    idor_matrix_passed: bool,
    p95_latency_ms: u32,
    recorded_at_epoch_ms: u64,
) -> CiEvidenceLedgerEntry {
    let entry_id = format!("evd-{}", Uuid::new_v4());
    let idor_failures = usize::from(!idor_matrix_passed);
    let mut entry = CiEvidenceLedgerEntry {
        entry_id,
        tenant_id: tenant_id.to_string(),
        snapshot_id: snapshot_id.to_string(),
        suite_name: suite_name.to_string(),
        verdict: verdict.to_string(),
        drift_count,
        idor_failures,
        p95_latency_ms,
        evidence_sha256: String::new(),
        recorded_at_epoch_ms,
    };
    entry.evidence_sha256 = compute_evidence_checksum(&entry);
    entry
}

fn composite_key(tenant_id: &str, id: &str) -> String {
    format!("{tenant_id}::{id}")
}

fn idempotency_composite_key(tenant_id: &str, idempotency_key: &str) -> String {
    format!("{tenant_id}::idem::{idempotency_key}")
}

fn evidence_composite_key(tenant_id: &str, recorded_at_epoch_ms: u64, entry_id: &str) -> String {
    format!("{tenant_id}::{recorded_at_epoch_ms:020}::{entry_id}")
}

fn validate_non_empty(field: &str, value: &str) -> Result<(), CiSuiteError> {
    if value.trim().is_empty() {
        return Err(CiSuiteError::Validation(format!("{field} must not be empty")));
    }
    Ok(())
}

fn validate_endpoints(
    field: &str,
    endpoints: &[String],
    require_non_empty: bool,
) -> Result<(), CiSuiteError> {
    if require_non_empty && endpoints.is_empty() {
        return Err(CiSuiteError::Validation(format!(
            "{field} must contain at least one endpoint"
        )));
    }
    for endpoint in endpoints {
        if endpoint.trim().is_empty() {
            return Err(CiSuiteError::Validation(format!(
                "{field} must not contain empty endpoint entries"
            )));
        }
    }
    Ok(())
}

fn validate_status(status: &str) -> Result<(), CiSuiteError> {
    match status {
        "passed" | "failed" | "degraded" => Ok(()),
        _ => Err(CiSuiteError::Validation(
            "status must be one of: passed, failed, degraded".to_string(),
        )),
    }
}

fn now_epoch_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

fn canonicalize_json(value: &serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(map) => {
            let mut sorted = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k.clone(), canonicalize_json(v));
            }
            let mut out = serde_json::Map::new();
            for (k, v) in sorted {
                out.insert(k, v);
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(arr) => {
            serde_json::Value::Array(arr.iter().map(canonicalize_json).collect())
        }
        other => other.clone(),
    }
}

fn compute_snapshot_checksum(snapshot: &CiQualitySnapshot) -> String {
    let mut normalized = snapshot.clone();
    normalized.audit_checksum.clear();
    let raw = serde_json::json!({
        "contract_schema_version": CONTRACT_SCHEMA_VERSION,
        "snapshot": normalized,
    });
    let canonical = canonicalize_json(&raw);
    let bytes = serde_json::to_vec(&canonical).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn compute_evidence_checksum(entry: &CiEvidenceLedgerEntry) -> String {
    let mut normalized = entry.clone();
    normalized.evidence_sha256.clear();
    let raw = serde_json::json!({
        "contract_schema_version": CONTRACT_SCHEMA_VERSION,
        "evidence": normalized,
    });
    let canonical = canonicalize_json(&raw);
    let bytes = serde_json::to_vec(&canonical).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tempfile::TempDir;

    fn open_temp_store() -> (TempDir, CiSuiteStore) {
        let dir = TempDir::new().expect("tempdir");
        let store = CiSuiteStore::open(dir.path()).expect("open store");
        (dir, store)
    }

    fn passing_request() -> CreateCiSnapshotRequest {
        CreateCiSnapshotRequest {
            suite_name: "r24-contract-load-suite".to_string(),
            target_contract: CONTRACT_SCHEMA_VERSION.to_string(),
            expected_endpoints: vec![
                "GET /api/v2/health".to_string(),
                "POST /api/v2/snapshots".to_string(),
                "GET /api/v2/evidence".to_string(),
            ],
            observed_endpoints: vec![
                "GET /api/v2/health".to_string(),
                "POST /api/v2/snapshots".to_string(),
                "GET /api/v2/evidence".to_string(),
            ],
            p95_latency_ms: 42,
            sla_budget_ms: 100,
            idor_matrix_passed: true,
            payload_json: json!({ "runner": "github-actions", "commit": "abc1234" }),
            simulate_degraded: false,
        }
    }

    #[test]
    fn test_crud_lifecycle_and_checksum() {
        let (_dir, store) = open_temp_store();
        let created = store
            .create_snapshot("tenant-a", "idem-crud-1", passing_request())
            .expect("create snapshot");

        assert_eq!(created.version, 1);
        assert_eq!(created.status, "passed");
        assert!(!created.drift_detected);
        assert!(created.missing_endpoints.is_empty());
        assert_eq!(created.runs_executed, 1);
        assert_eq!(created.cloudevent.event_type, EVENT_TYPE_F15);
        assert_eq!(created.cloudevent.source, CLOUDEVENT_SOURCE);
        assert_eq!(created.audit_checksum.len(), 64);

        let fetched = store.get_snapshot("tenant-a", &created.id).expect("get snapshot");
        assert_eq!(fetched, created);

        let listed = store.list_snapshots("tenant-a").expect("list snapshots");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, created.id);

        let updated = store
            .update_snapshot(
                "tenant-a",
                &created.id,
                UpdateCiSnapshotRequest {
                    expected_version: 1,
                    status: None,
                    observed_endpoints: None,
                    p95_latency_ms: Some(55),
                    idor_matrix_passed: None,
                    payload_json: Some(json!({ "runner": "ci-nightly", "commit": "def5678" })),
                },
            )
            .expect("update snapshot");
        assert_eq!(updated.version, 2);
        assert_eq!(updated.p95_latency_ms, 55);
        assert_eq!(updated.status, "passed");
        assert_ne!(updated.audit_checksum, created.audit_checksum);

        store.delete_snapshot("tenant-a", &created.id).expect("delete snapshot");
        assert!(matches!(
            store.get_snapshot("tenant-a", &created.id),
            Err(CiSuiteError::NotFound(_))
        ));
        assert!(store.list_snapshots("tenant-a").expect("list after delete").is_empty());
    }

    #[test]
    fn test_idempotency_key_replay_returns_same_snapshot_without_duplicate_ledger() {
        let (_dir, store) = open_temp_store();
        let first = store
            .create_snapshot("tenant-a", "idem-replay-1", passing_request())
            .expect("first create");
        let replay = store
            .create_snapshot("tenant-a", "idem-replay-1", passing_request())
            .expect("replay create");

        assert_eq!(first, replay);
        assert_eq!(store.list_snapshots("tenant-a").expect("list").len(), 1);
        assert_eq!(store.list_evidence_ledger("tenant-a").expect("ledger").len(), 1);
    }

    #[test]
    fn test_idor_tenant_isolation() {
        let (_dir, store) = open_temp_store();
        let snap_a = store
            .create_snapshot("tenant-a", "idem-iso-1", passing_request())
            .expect("create tenant-a");

        assert!(matches!(
            store.get_snapshot("tenant-b", &snap_a.id),
            Err(CiSuiteError::NotFound(_))
        ));
        assert!(store.list_snapshots("tenant-b").expect("list b").is_empty());
        assert!(store.list_evidence_ledger("tenant-b").expect("ledger b").is_empty());

        let update_err = store.update_snapshot(
            "tenant-b",
            &snap_a.id,
            UpdateCiSnapshotRequest {
                expected_version: 1,
                status: Some("failed".to_string()),
                observed_endpoints: None,
                p95_latency_ms: None,
                idor_matrix_passed: None,
                payload_json: None,
            },
        );
        assert!(matches!(update_err, Err(CiSuiteError::NotFound(_))));

        let eval_err = store.evaluate_suite(
            "tenant-b",
            &snap_a.id,
            EvaluateSuiteRequest {
                observed_endpoints: vec!["GET /api/v2/health".to_string()],
                p95_latency_ms: 20,
                idor_matrix_passed: true,
            },
        );
        assert!(matches!(eval_err, Err(CiSuiteError::NotFound(_))));

        let del_err = store.delete_snapshot("tenant-b", &snap_a.id);
        assert!(matches!(del_err, Err(CiSuiteError::NotFound(_))));
    }

    #[test]
    fn test_optimistic_lock_version_conflict() {
        let (_dir, store) = open_temp_store();
        let created =
            store.create_snapshot("tenant-a", "idem-lock-1", passing_request()).expect("create");

        let err = store.update_snapshot(
            "tenant-a",
            &created.id,
            UpdateCiSnapshotRequest {
                expected_version: 99,
                status: Some("failed".to_string()),
                observed_endpoints: None,
                p95_latency_ms: None,
                idor_matrix_passed: None,
                payload_json: None,
            },
        );
        assert!(matches!(err, Err(CiSuiteError::VersionConflict { expected: 99, actual: 1 })));
    }

    #[test]
    fn test_schema_drift_detection_marks_failed_and_records_missing_endpoints() {
        let (_dir, store) = open_temp_store();
        let mut req = passing_request();
        req.observed_endpoints = vec!["GET /api/v2/health".to_string()];

        let snap = store.create_snapshot("tenant-a", "idem-drift-1", req).expect("create drift");
        assert!(snap.drift_detected);
        assert_eq!(
            snap.missing_endpoints,
            vec!["POST /api/v2/snapshots".to_string(), "GET /api/v2/evidence".to_string()]
        );
        assert_eq!(snap.status, "failed");

        let ledger = store.list_evidence_ledger("tenant-a").expect("ledger");
        assert_eq!(ledger.len(), 1);
        assert_eq!(ledger[0].verdict, "failed");
        assert_eq!(ledger[0].drift_count, 2);
        assert_eq!(ledger[0].idor_failures, 0);
        assert_eq!(ledger[0].evidence_sha256.len(), 64);
    }

    #[test]
    fn test_sla_breach_verdict_failed() {
        let (_dir, store) = open_temp_store();
        let mut req = passing_request();
        req.p95_latency_ms = 145;
        req.sla_budget_ms = 100;

        let snap = store.create_snapshot("tenant-a", "idem-sla-1", req).expect("create sla");
        assert!(!snap.drift_detected);
        assert_eq!(snap.status, "failed");

        let ledger = store.list_evidence_ledger("tenant-a").expect("ledger");
        assert_eq!(ledger.len(), 1);
        assert_eq!(ledger[0].verdict, "failed");
        assert_eq!(ledger[0].p95_latency_ms, 145);
        assert_eq!(ledger[0].drift_count, 0);
    }

    #[test]
    fn test_idor_matrix_failure_verdict_failed() {
        let (_dir, store) = open_temp_store();
        let mut req = passing_request();
        req.idor_matrix_passed = false;

        let snap = store.create_snapshot("tenant-a", "idem-idor-1", req).expect("create idor");
        assert!(!snap.drift_detected);
        assert!(!snap.idor_matrix_passed);
        assert_eq!(snap.status, "failed");

        let ledger = store.list_evidence_ledger("tenant-a").expect("ledger");
        assert_eq!(ledger.len(), 1);
        assert_eq!(ledger[0].verdict, "failed");
        assert_eq!(ledger[0].idor_failures, 1);
    }

    #[test]
    fn test_evaluate_suite_updates_snapshot_and_appends_evidence_ledger() {
        let (_dir, store) = open_temp_store();
        let created =
            store.create_snapshot("tenant-a", "idem-eval-1", passing_request()).expect("create");
        assert_eq!(created.status, "passed");
        assert_eq!(created.runs_executed, 1);

        let evaluated = store
            .evaluate_suite(
                "tenant-a",
                &created.id,
                EvaluateSuiteRequest {
                    observed_endpoints: vec![
                        "GET /api/v2/health".to_string(),
                        "POST /api/v2/snapshots".to_string(),
                    ],
                    p95_latency_ms: 120,
                    idor_matrix_passed: false,
                },
            )
            .expect("evaluate suite");

        assert_eq!(evaluated.version, 2);
        assert_eq!(evaluated.runs_executed, 2);
        assert!(evaluated.drift_detected);
        assert_eq!(evaluated.missing_endpoints, vec!["GET /api/v2/evidence".to_string()]);
        assert_eq!(evaluated.status, "failed");

        let ledger = store.list_evidence_ledger("tenant-a").expect("ledger");
        assert_eq!(ledger.len(), 2);
        assert_eq!(ledger[0].verdict, "passed");
        assert_eq!(ledger[1].verdict, "failed");
        assert_eq!(ledger[1].drift_count, 1);
        assert_eq!(ledger[1].idor_failures, 1);
        assert_eq!(ledger[1].p95_latency_ms, 120);
    }

    #[test]
    fn test_immutable_evidence_ledger_survives_delete_without_resurrection() {
        let (_dir, store) = open_temp_store();
        let created =
            store.create_snapshot("tenant-a", "idem-del-1", passing_request()).expect("create");
        store
            .evaluate_suite(
                "tenant-a",
                &created.id,
                EvaluateSuiteRequest {
                    observed_endpoints: passing_request().observed_endpoints,
                    p95_latency_ms: 35,
                    idor_matrix_passed: true,
                },
            )
            .expect("evaluate");

        store.delete_snapshot("tenant-a", &created.id).expect("delete");
        assert!(matches!(
            store.get_snapshot("tenant-a", &created.id),
            Err(CiSuiteError::NotFound(_))
        ));

        // Evidence ledger entries survive deletion immutably.
        let ledger = store.list_evidence_ledger("tenant-a").expect("ledger after delete");
        assert_eq!(ledger.len(), 2);
        assert!(ledger.iter().all(|e| e.snapshot_id == created.id));

        // Reusing the same idempotency key after delete creates a brand-new snapshot (no resurrection).
        let recreated =
            store.create_snapshot("tenant-a", "idem-del-1", passing_request()).expect("recreate");
        assert_ne!(recreated.id, created.id);
        assert_eq!(recreated.version, 1);
        assert_eq!(store.list_evidence_ledger("tenant-a").expect("ledger after recreate").len(), 3);
    }

    #[test]
    fn test_degraded_mode_status_and_ledger_verdict() {
        let (_dir, store) = open_temp_store();
        let mut req = passing_request();
        req.simulate_degraded = true;

        let snap = store.create_snapshot("tenant-a", "idem-deg-1", req).expect("create degraded");
        assert!(snap.degraded_mode);
        assert_eq!(snap.status, "degraded");

        let ledger = store.list_evidence_ledger("tenant-a").expect("ledger");
        assert_eq!(ledger.len(), 1);
        assert_eq!(ledger[0].verdict, "passed");

        let after_eval = store
            .evaluate_suite(
                "tenant-a",
                &snap.id,
                EvaluateSuiteRequest {
                    observed_endpoints: vec!["GET /api/v2/health".to_string()],
                    p95_latency_ms: 50,
                    idor_matrix_passed: true,
                },
            )
            .expect("eval degraded");
        assert!(after_eval.degraded_mode);
        assert_eq!(after_eval.status, "degraded");

        let ledger = store.list_evidence_ledger("tenant-a").expect("ledger after eval");
        assert_eq!(ledger.len(), 2);
        assert_eq!(ledger[1].verdict, "failed");
    }

    #[test]
    fn test_validation_errors_400() {
        let (_dir, store) = open_temp_store();

        assert!(matches!(
            store.create_snapshot("", "idem-1", passing_request()),
            Err(CiSuiteError::Validation(_))
        ));
        assert!(matches!(
            store.create_snapshot("tenant-a", "   ", passing_request()),
            Err(CiSuiteError::Validation(_))
        ));

        let mut bad_suite = passing_request();
        bad_suite.suite_name = " ".to_string();
        assert!(matches!(
            store.create_snapshot("tenant-a", "idem-2", bad_suite),
            Err(CiSuiteError::Validation(_))
        ));

        let mut bad_contract = passing_request();
        bad_contract.target_contract = String::new();
        assert!(matches!(
            store.create_snapshot("tenant-a", "idem-3", bad_contract),
            Err(CiSuiteError::Validation(_))
        ));

        let mut empty_expected = passing_request();
        empty_expected.expected_endpoints.clear();
        assert!(matches!(
            store.create_snapshot("tenant-a", "idem-4", empty_expected),
            Err(CiSuiteError::Validation(_))
        ));

        let mut zero_sla = passing_request();
        zero_sla.sla_budget_ms = 0;
        assert!(matches!(
            store.create_snapshot("tenant-a", "idem-5", zero_sla),
            Err(CiSuiteError::Validation(_))
        ));

        let valid = store
            .create_snapshot("tenant-a", "idem-valid", passing_request())
            .expect("create valid");
        let bad_status = store.update_snapshot(
            "tenant-a",
            &valid.id,
            UpdateCiSnapshotRequest {
                expected_version: 1,
                status: Some("unknown".to_string()),
                observed_endpoints: None,
                p95_latency_ms: None,
                idor_matrix_passed: None,
                payload_json: None,
            },
        );
        assert!(matches!(bad_status, Err(CiSuiteError::Validation(_))));
    }

    #[test]
    fn test_reopen_store_persists_snapshots_and_evidence_ledger() {
        let dir = TempDir::new().expect("tempdir");
        let created_id = {
            let store = CiSuiteStore::open(dir.path()).expect("open 1");
            let snap = store
                .create_snapshot("tenant-a", "idem-persist-1", passing_request())
                .expect("create");
            snap.id
        };

        let reopened = CiSuiteStore::open(dir.path()).expect("open 2");
        let fetched = reopened.get_snapshot("tenant-a", &created_id).expect("get after reopen");
        assert_eq!(fetched.id, created_id);
        let ledger = reopened.list_evidence_ledger("tenant-a").expect("ledger after reopen");
        assert_eq!(ledger.len(), 1);
        assert_eq!(ledger[0].snapshot_id, created_id);
    }
}
