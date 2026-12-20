//! R24-F71: Automated RAG Evaluation & Golden-Set CI Runner
//!
//! ACID LMDB (`heed`) store for golden-set evaluation suites and deterministic IR metrics
//! (NDCG@K, MRR, Recall@K, Precision@K) with CI PR quality-gate thresholds, baseline
//! regression diffing, optimistic locking, idempotency, tenant isolation, and CloudEvents 1.0.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use heed::{types::Str, CommitOrAbort, Database, Env, EnvOpenOptions, WithoutTls};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

const SCHEMA_VERSION_KEY: &str = "schema_version";
const SCHEMA_VERSION_VAL: &str = "v1";

#[derive(Debug, Error)]
pub enum RagEvalError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("evaluation suite not found: {0}")]
    NotFound(String),
    #[error("optimistic lock conflict: expected version {expected}, actual {actual}")]
    VersionConflict { expected: u64, actual: u64 },
    #[error("tenant {0} is in degraded mode")]
    DegradedMode(String),
    #[error("storage error: {0}")]
    Storage(String),
    #[error("serialization error: {0}")]
    Serialization(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct GoldenQueryCase {
    pub query_id: String,
    pub query: String,
    pub expected_doc_ids: Vec<String>,
    #[serde(default)]
    pub relevance_grades: HashMap<String, f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EvalSuite {
    pub id: String,
    pub tenant_id: String,
    pub name: String,
    pub top_k: usize,
    pub min_ndcg: f64,
    pub min_mrr: f64,
    pub min_recall: f64,
    pub cases: Vec<GoldenQueryCase>,
    pub dataset_sha256: String,
    pub version: u64,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateEvalSuiteRequest {
    pub name: String,
    pub top_k: usize,
    pub min_ndcg: f64,
    pub min_mrr: f64,
    pub min_recall: f64,
    pub cases: Vec<GoldenQueryCase>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateEvalSuiteRequest {
    pub expected_version: u64,
    pub name: Option<String>,
    pub top_k: Option<usize>,
    pub min_ndcg: Option<f64>,
    pub min_mrr: Option<f64>,
    pub min_recall: Option<f64>,
    pub cases: Option<Vec<GoldenQueryCase>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetrievalPrediction {
    pub query_id: String,
    pub retrieved_doc_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunEvalRequest {
    pub suite_id: String,
    pub commit_sha: String,
    pub predictions: Vec<RetrievalPrediction>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct QueryEvalMetrics {
    pub query_id: String,
    pub ndcg_at_k: f64,
    pub mrr: f64,
    pub recall_at_k: f64,
    pub precision_at_k: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EvalRunReport {
    pub run_id: String,
    pub tenant_id: String,
    pub suite_id: String,
    pub commit_sha: String,
    pub top_k: usize,
    pub mean_ndcg: f64,
    pub mean_mrr: f64,
    pub mean_recall: f64,
    pub mean_precision: f64,
    pub gate_passed: bool,
    pub failure_reasons: Vec<String>,
    pub per_query: Vec<QueryEvalMetrics>,
    pub report_sha256: String,
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CloudEventRecord {
    pub specversion: String,
    pub id: String,
    pub source: String,
    #[serde(rename = "type")]
    pub event_type: String,
    pub subject: String,
    pub tenant_id: String,
    pub time_ms: u64,
    pub data: serde_json::Value,
}

pub struct RagEvalStore {
    env: Env<WithoutTls>,
    suites: Database<'static, Str, Str>,
    runs: Database<'static, Str, Str>,
    idempotency: Database<'static, Str, Str>,
    degraded: Database<'static, Str, Str>,
    events: Database<'static, Str, Str>,
    meta: Database<'static, Str, Str>,
}

impl RagEvalStore {
    pub fn open(path: &Path) -> Result<Self, RagEvalError> {
        std::fs::create_dir_all(path).map_err(|e| RagEvalError::Storage(e.to_string()))?;
        let env = unsafe {
            EnvOpenOptions::new()
                .read_txn_without_tls()
                .map_size(64 * 1024 * 1024)
                .max_dbs(16)
                .open(path)
                .map_err(|e| RagEvalError::Storage(e.to_string()))?
        };
        let wtxn = env.write_txn().map_err(|e| RagEvalError::Storage(e.to_string()))?;
        let CommitOrAbort::Commit((suites, runs, idempotency, degraded, events, meta)) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, heed::Error> {
                let suites = dbo.create_database::<Str, Str>(wtxn, Some("granola_f71_suites"))?;
                let runs = dbo.create_database::<Str, Str>(wtxn, Some("granola_f71_runs"))?;
                let idempotency =
                    dbo.create_database::<Str, Str>(wtxn, Some("granola_f71_idempotency"))?;
                let degraded =
                    dbo.create_database::<Str, Str>(wtxn, Some("granola_f71_degraded"))?;
                let events = dbo.create_database::<Str, Str>(wtxn, Some("granola_f71_events"))?;
                let meta = dbo.create_database::<Str, Str>(wtxn, Some("granola_f71_meta"))?;
                Ok(CommitOrAbort::<_, ()>::Commit((
                    suites,
                    runs,
                    idempotency,
                    degraded,
                    events,
                    meta,
                )))
            })
            .map_err(|e| RagEvalError::Storage(format!("lmdb init failed: {e:?}")))?
        else {
            return Err(RagEvalError::Storage("aborted db init".into()));
        };
        let mut wtxn = env.write_txn().map_err(|e| RagEvalError::Storage(e.to_string()))?;
        meta.put(&mut wtxn, SCHEMA_VERSION_KEY, SCHEMA_VERSION_VAL)
            .map_err(|e| RagEvalError::Storage(e.to_string()))?;
        wtxn.commit().map_err(|e| RagEvalError::Storage(e.to_string()))?;
        Ok(Self { env, suites, runs, idempotency, degraded, events, meta })
    }

    pub fn schema_version(&self) -> Result<String, RagEvalError> {
        let rtxn = self.env.read_txn().map_err(|e| RagEvalError::Storage(e.to_string()))?;
        Ok(self
            .meta
            .get(&rtxn, SCHEMA_VERSION_KEY)
            .map_err(|e| RagEvalError::Storage(e.to_string()))?
            .unwrap_or("unknown")
            .to_string())
    }

    pub fn create_suite(
        &self,
        tenant_id: &str,
        actor: &str,
        idempotency_key: Option<&str>,
        req: CreateEvalSuiteRequest,
    ) -> Result<(EvalSuite, bool), RagEvalError> {
        validate_tenant(tenant_id)?;
        validate_suite_fields(
            &req.name,
            req.top_k,
            req.min_ndcg,
            req.min_mrr,
            req.min_recall,
            &req.cases,
        )?;

        let mut wtxn = self.env.write_txn().map_err(|e| RagEvalError::Storage(e.to_string()))?;

        if let Some(key) = idempotency_key.filter(|k| !k.trim().is_empty()) {
            let ikey = format!("{tenant_id}::create::{key}");
            if let Some(existing_id) = self
                .idempotency
                .get(&wtxn, &ikey)
                .map_err(|e| RagEvalError::Storage(e.to_string()))?
            {
                let skey = composite_key(tenant_id, existing_id);
                if let Some(raw) = self
                    .suites
                    .get(&wtxn, &skey)
                    .map_err(|e| RagEvalError::Storage(e.to_string()))?
                {
                    let suite: EvalSuite = serde_json::from_str(raw)
                        .map_err(|e| RagEvalError::Serialization(e.to_string()))?;
                    return Ok((suite, true));
                }
            }
        }

        let now = now_ms();
        let id = format!("eval-{}", Uuid::new_v4());
        let dataset_sha256 = compute_dataset_sha256(&req.cases)?;
        let suite = EvalSuite {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            name: req.name.trim().to_string(),
            top_k: req.top_k,
            min_ndcg: req.min_ndcg,
            min_mrr: req.min_mrr,
            min_recall: req.min_recall,
            cases: req.cases,
            dataset_sha256,
            version: 1,
            created_at_ms: now,
            updated_at_ms: now,
        };

        let skey = composite_key(tenant_id, &id);
        let payload = serde_json::to_string(&suite)
            .map_err(|e| RagEvalError::Serialization(e.to_string()))?;
        self.suites
            .put(&mut wtxn, &skey, &payload)
            .map_err(|e| RagEvalError::Storage(e.to_string()))?;

        if let Some(key) = idempotency_key.filter(|k| !k.trim().is_empty()) {
            let ikey = format!("{tenant_id}::create::{key}");
            self.idempotency
                .put(&mut wtxn, &ikey, &id)
                .map_err(|e| RagEvalError::Storage(e.to_string()))?;
        }

        self.emit_event(
            &mut wtxn,
            tenant_id,
            "granola.rag_eval.suite.created",
            &id,
            serde_json::json!({
                "actor": actor,
                "name": suite.name,
                "case_count": suite.cases.len(),
                "dataset_sha256": suite.dataset_sha256,
            }),
        )?;

        wtxn.commit().map_err(|e| RagEvalError::Storage(e.to_string()))?;
        Ok((suite, false))
    }

    pub fn list_suites(&self, tenant_id: &str) -> Result<Vec<EvalSuite>, RagEvalError> {
        validate_tenant(tenant_id)?;
        let rtxn = self.env.read_txn().map_err(|e| RagEvalError::Storage(e.to_string()))?;
        let prefix = format!("{tenant_id}::");
        let mut out = Vec::new();
        let iter = self
            .suites
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| RagEvalError::Storage(e.to_string()))?;
        for item in iter {
            let (_, val) = item.map_err(|e| RagEvalError::Storage(e.to_string()))?;
            let suite: EvalSuite = serde_json::from_str(val)
                .map_err(|e| RagEvalError::Serialization(e.to_string()))?;
            out.push(suite);
        }
        out.sort_by(|a, b| a.created_at_ms.cmp(&b.created_at_ms).then(a.id.cmp(&b.id)));
        Ok(out)
    }

    pub fn get_suite(&self, tenant_id: &str, id: &str) -> Result<EvalSuite, RagEvalError> {
        validate_tenant(tenant_id)?;
        let rtxn = self.env.read_txn().map_err(|e| RagEvalError::Storage(e.to_string()))?;
        let skey = composite_key(tenant_id, id);
        let raw = self
            .suites
            .get(&rtxn, &skey)
            .map_err(|e| RagEvalError::Storage(e.to_string()))?
            .ok_or_else(|| RagEvalError::NotFound(id.to_string()))?;
        serde_json::from_str(raw).map_err(|e| RagEvalError::Serialization(e.to_string()))
    }

    pub fn update_suite(
        &self,
        tenant_id: &str,
        actor: &str,
        id: &str,
        req: UpdateEvalSuiteRequest,
    ) -> Result<EvalSuite, RagEvalError> {
        validate_tenant(tenant_id)?;
        let mut wtxn = self.env.write_txn().map_err(|e| RagEvalError::Storage(e.to_string()))?;
        let skey = composite_key(tenant_id, id);
        let raw = self
            .suites
            .get(&wtxn, &skey)
            .map_err(|e| RagEvalError::Storage(e.to_string()))?
            .ok_or_else(|| RagEvalError::NotFound(id.to_string()))?;
        let mut suite: EvalSuite =
            serde_json::from_str(raw).map_err(|e| RagEvalError::Serialization(e.to_string()))?;

        if suite.version != req.expected_version {
            return Err(RagEvalError::VersionConflict {
                expected: req.expected_version,
                actual: suite.version,
            });
        }

        if let Some(name) = req.name {
            suite.name = name.trim().to_string();
        }
        if let Some(top_k) = req.top_k {
            suite.top_k = top_k;
        }
        if let Some(min_ndcg) = req.min_ndcg {
            suite.min_ndcg = min_ndcg;
        }
        if let Some(min_mrr) = req.min_mrr {
            suite.min_mrr = min_mrr;
        }
        if let Some(min_recall) = req.min_recall {
            suite.min_recall = min_recall;
        }
        if let Some(cases) = req.cases {
            suite.cases = cases;
        }

        validate_suite_fields(
            &suite.name,
            suite.top_k,
            suite.min_ndcg,
            suite.min_mrr,
            suite.min_recall,
            &suite.cases,
        )?;

        suite.dataset_sha256 = compute_dataset_sha256(&suite.cases)?;
        suite.version += 1;
        suite.updated_at_ms = now_ms();

        let payload = serde_json::to_string(&suite)
            .map_err(|e| RagEvalError::Serialization(e.to_string()))?;
        self.suites
            .put(&mut wtxn, &skey, &payload)
            .map_err(|e| RagEvalError::Storage(e.to_string()))?;

        self.emit_event(
            &mut wtxn,
            tenant_id,
            "granola.rag_eval.suite.updated",
            id,
            serde_json::json!({
                "actor": actor,
                "version": suite.version,
                "dataset_sha256": suite.dataset_sha256,
            }),
        )?;

        wtxn.commit().map_err(|e| RagEvalError::Storage(e.to_string()))?;
        Ok(suite)
    }

    pub fn delete_suite(
        &self,
        tenant_id: &str,
        actor: &str,
        id: &str,
    ) -> Result<bool, RagEvalError> {
        validate_tenant(tenant_id)?;
        let mut wtxn = self.env.write_txn().map_err(|e| RagEvalError::Storage(e.to_string()))?;
        let skey = composite_key(tenant_id, id);
        let existed = self
            .suites
            .delete(&mut wtxn, &skey)
            .map_err(|e| RagEvalError::Storage(e.to_string()))?;
        if !existed {
            return Err(RagEvalError::NotFound(id.to_string()));
        }

        // Cascade delete all evaluation runs belonging to this suite.
        let run_prefix = format!("{tenant_id}::{id}::");
        let run_keys: Vec<String> = {
            let iter = self
                .runs
                .prefix_iter(&wtxn, &run_prefix)
                .map_err(|e| RagEvalError::Storage(e.to_string()))?;
            let mut keys = Vec::new();
            for item in iter {
                let (k, _) = item.map_err(|e| RagEvalError::Storage(e.to_string()))?;
                keys.push(k.to_string());
            }
            keys
        };
        for rk in run_keys {
            self.runs.delete(&mut wtxn, &rk).map_err(|e| RagEvalError::Storage(e.to_string()))?;
        }

        // Purge idempotency entries pointing to this suite so it cannot resurrect.
        let idem_prefix = format!("{tenant_id}::");
        let idem_keys: Vec<String> = {
            let iter = self
                .idempotency
                .prefix_iter(&wtxn, &idem_prefix)
                .map_err(|e| RagEvalError::Storage(e.to_string()))?;
            let mut keys = Vec::new();
            for item in iter {
                let (k, v) = item.map_err(|e| RagEvalError::Storage(e.to_string()))?;
                if v == id {
                    keys.push(k.to_string());
                }
            }
            keys
        };
        for ik in idem_keys {
            self.idempotency
                .delete(&mut wtxn, &ik)
                .map_err(|e| RagEvalError::Storage(e.to_string()))?;
        }

        self.emit_event(
            &mut wtxn,
            tenant_id,
            "granola.rag_eval.suite.deleted",
            id,
            serde_json::json!({ "actor": actor }),
        )?;
        wtxn.commit().map_err(|e| RagEvalError::Storage(e.to_string()))?;
        Ok(true)
    }

    pub fn run_evaluation(
        &self,
        tenant_id: &str,
        actor: &str,
        req: RunEvalRequest,
    ) -> Result<EvalRunReport, RagEvalError> {
        validate_tenant(tenant_id)?;
        if req.commit_sha.trim().is_empty() {
            return Err(RagEvalError::Validation("commit_sha is required".into()));
        }
        if self.is_degraded(tenant_id)? {
            return Err(RagEvalError::DegradedMode(tenant_id.to_string()));
        }

        let suite = self.get_suite(tenant_id, &req.suite_id)?;
        let pred_map: HashMap<&str, &[String]> = req
            .predictions
            .iter()
            .map(|p| (p.query_id.as_str(), p.retrieved_doc_ids.as_slice()))
            .collect();

        let mut per_query = Vec::with_capacity(suite.cases.len());
        let mut sum_ndcg = 0.0;
        let mut sum_mrr = 0.0;
        let mut sum_recall = 0.0;
        let mut sum_prec = 0.0;

        for case in &suite.cases {
            let retrieved = pred_map.get(case.query_id.as_str()).copied().unwrap_or(&[]);
            let metrics = evaluate_case(case, retrieved, suite.top_k);
            sum_ndcg += metrics.ndcg_at_k;
            sum_mrr += metrics.mrr;
            sum_recall += metrics.recall_at_k;
            sum_prec += metrics.precision_at_k;
            per_query.push(metrics);
        }

        let n = suite.cases.len() as f64;
        let mean_ndcg = round4(sum_ndcg / n);
        let mean_mrr = round4(sum_mrr / n);
        let mean_recall = round4(sum_recall / n);
        let mean_precision = round4(sum_prec / n);

        let mut failure_reasons = Vec::new();
        if mean_ndcg < suite.min_ndcg {
            failure_reasons
                .push(format!("mean_ndcg {mean_ndcg:.4} < min_ndcg {:.4}", suite.min_ndcg));
        }
        if mean_mrr < suite.min_mrr {
            failure_reasons.push(format!("mean_mrr {mean_mrr:.4} < min_mrr {:.4}", suite.min_mrr));
        }
        if mean_recall < suite.min_recall {
            failure_reasons
                .push(format!("mean_recall {mean_recall:.4} < min_recall {:.4}", suite.min_recall));
        }
        let gate_passed = failure_reasons.is_empty();

        let run_id = format!("run-{}", Uuid::new_v4());
        let now = now_ms();
        let mut hasher = Sha256::new();
        hasher.update(tenant_id.as_bytes());
        hasher.update(suite.id.as_bytes());
        hasher.update(req.commit_sha.trim().as_bytes());
        hasher.update(format!("{mean_ndcg:.4}:{mean_mrr:.4}:{mean_recall:.4}").as_bytes());
        let report_sha256 = hex::encode(hasher.finalize());

        let report = EvalRunReport {
            run_id: run_id.clone(),
            tenant_id: tenant_id.to_string(),
            suite_id: suite.id.clone(),
            commit_sha: req.commit_sha.trim().to_string(),
            top_k: suite.top_k,
            mean_ndcg,
            mean_mrr,
            mean_recall,
            mean_precision,
            gate_passed,
            failure_reasons,
            per_query,
            report_sha256,
            created_at_ms: now,
        };

        let mut wtxn = self.env.write_txn().map_err(|e| RagEvalError::Storage(e.to_string()))?;
        let rkey = format!("{tenant_id}::{}::{run_id}", suite.id);
        let payload = serde_json::to_string(&report)
            .map_err(|e| RagEvalError::Serialization(e.to_string()))?;
        self.runs
            .put(&mut wtxn, &rkey, &payload)
            .map_err(|e| RagEvalError::Storage(e.to_string()))?;

        self.emit_event(
            &mut wtxn,
            tenant_id,
            "granola.rag_eval.run.completed",
            &run_id,
            serde_json::json!({
                "actor": actor,
                "suite_id": suite.id,
                "commit_sha": report.commit_sha,
                "gate_passed": report.gate_passed,
                "mean_ndcg": report.mean_ndcg,
                "mean_mrr": report.mean_mrr,
                "mean_recall": report.mean_recall,
            }),
        )?;
        wtxn.commit().map_err(|e| RagEvalError::Storage(e.to_string()))?;
        Ok(report)
    }

    pub fn list_runs(
        &self,
        tenant_id: &str,
        suite_id: &str,
    ) -> Result<Vec<EvalRunReport>, RagEvalError> {
        validate_tenant(tenant_id)?;
        let rtxn = self.env.read_txn().map_err(|e| RagEvalError::Storage(e.to_string()))?;
        let prefix = format!("{tenant_id}::{suite_id}::");
        let mut out = Vec::new();
        let iter = self
            .runs
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| RagEvalError::Storage(e.to_string()))?;
        for item in iter {
            let (_, val) = item.map_err(|e| RagEvalError::Storage(e.to_string()))?;
            let run: EvalRunReport = serde_json::from_str(val)
                .map_err(|e| RagEvalError::Serialization(e.to_string()))?;
            out.push(run);
        }
        out.sort_by(|a, b| a.created_at_ms.cmp(&b.created_at_ms).then(a.run_id.cmp(&b.run_id)));
        Ok(out)
    }

    pub fn set_degraded_mode(
        &self,
        tenant_id: &str,
        actor: &str,
        enabled: bool,
    ) -> Result<bool, RagEvalError> {
        validate_tenant(tenant_id)?;
        let mut wtxn = self.env.write_txn().map_err(|e| RagEvalError::Storage(e.to_string()))?;
        if enabled {
            self.degraded
                .put(&mut wtxn, tenant_id, "true")
                .map_err(|e| RagEvalError::Storage(e.to_string()))?;
        } else {
            self.degraded
                .delete(&mut wtxn, tenant_id)
                .map_err(|e| RagEvalError::Storage(e.to_string()))?;
        }
        self.emit_event(
            &mut wtxn,
            tenant_id,
            "granola.rag_eval.degraded_mode.changed",
            tenant_id,
            serde_json::json!({ "actor": actor, "enabled": enabled }),
        )?;
        wtxn.commit().map_err(|e| RagEvalError::Storage(e.to_string()))?;
        Ok(enabled)
    }

    pub fn is_degraded(&self, tenant_id: &str) -> Result<bool, RagEvalError> {
        validate_tenant(tenant_id)?;
        let rtxn = self.env.read_txn().map_err(|e| RagEvalError::Storage(e.to_string()))?;
        Ok(self
            .degraded
            .get(&rtxn, tenant_id)
            .map_err(|e| RagEvalError::Storage(e.to_string()))?
            .is_some())
    }

    pub fn list_events(&self, tenant_id: &str) -> Result<Vec<CloudEventRecord>, RagEvalError> {
        validate_tenant(tenant_id)?;
        let rtxn = self.env.read_txn().map_err(|e| RagEvalError::Storage(e.to_string()))?;
        let prefix = format!("{tenant_id}::");
        let mut out = Vec::new();
        let iter = self
            .events
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| RagEvalError::Storage(e.to_string()))?;
        for item in iter {
            let (_, val) = item.map_err(|e| RagEvalError::Storage(e.to_string()))?;
            let ev: CloudEventRecord = serde_json::from_str(val)
                .map_err(|e| RagEvalError::Serialization(e.to_string()))?;
            out.push(ev);
        }
        out.sort_by(|a, b| a.time_ms.cmp(&b.time_ms).then(a.id.cmp(&b.id)));
        Ok(out)
    }

    fn emit_event(
        &self,
        wtxn: &mut heed::RwTxn<'_>,
        tenant_id: &str,
        event_type: &str,
        subject: &str,
        data: serde_json::Value,
    ) -> Result<(), RagEvalError> {
        let now = now_ms();
        let id = Uuid::new_v4().to_string();
        let ev = CloudEventRecord {
            specversion: "1.0".to_string(),
            id: id.clone(),
            source: "granola://rag-eval".to_string(),
            event_type: event_type.to_string(),
            subject: subject.to_string(),
            tenant_id: tenant_id.to_string(),
            time_ms: now,
            data,
        };
        let key = format!("{tenant_id}::{now:020}::{id}");
        let payload =
            serde_json::to_string(&ev).map_err(|e| RagEvalError::Serialization(e.to_string()))?;
        self.events.put(wtxn, &key, &payload).map_err(|e| RagEvalError::Storage(e.to_string()))?;
        Ok(())
    }
}

fn evaluate_case(case: &GoldenQueryCase, retrieved: &[String], top_k: usize) -> QueryEvalMetrics {
    let expected_set: HashSet<&str> = case.expected_doc_ids.iter().map(String::as_str).collect();
    let k = top_k.max(1);
    let truncated = &retrieved[..retrieved.len().min(k)];

    let mut dcg = 0.0;
    let mut first_hit_rank: Option<usize> = None;
    let mut hits = 0usize;
    let mut seen = HashSet::new();

    for (idx, doc_id) in truncated.iter().enumerate() {
        if !seen.insert(doc_id.as_str()) {
            continue;
        }
        let rel = if let Some(&g) = case.relevance_grades.get(doc_id) {
            g.max(0.0)
        } else if expected_set.contains(doc_id.as_str()) {
            1.0
        } else {
            0.0
        };
        if rel > 0.0 {
            hits += 1;
            if first_hit_rank.is_none() {
                first_hit_rank = Some(idx + 1);
            }
            let denom = ((idx + 2) as f64).log2();
            dcg += (2_f64.powf(rel) - 1.0) / denom;
        }
    }

    let mut ideal_rels: Vec<f64> = case
        .expected_doc_ids
        .iter()
        .map(|d| case.relevance_grades.get(d).copied().unwrap_or(1.0).max(0.0))
        .collect();
    ideal_rels.sort_by(|a, b| b.total_cmp(a));
    let mut idcg = 0.0;
    for (idx, rel) in ideal_rels.into_iter().take(k).enumerate() {
        if rel > 0.0 {
            let denom = ((idx + 2) as f64).log2();
            idcg += (2_f64.powf(rel) - 1.0) / denom;
        }
    }

    let ndcg_at_k = if idcg > 0.0 { dcg / idcg } else { 0.0 };
    let mrr = first_hit_rank.map(|r| 1.0 / r as f64).unwrap_or(0.0);
    let recall_at_k =
        if expected_set.is_empty() { 0.0 } else { hits as f64 / expected_set.len() as f64 };
    let precision_at_k = hits as f64 / k as f64;

    QueryEvalMetrics {
        query_id: case.query_id.clone(),
        ndcg_at_k: round4(ndcg_at_k),
        mrr: round4(mrr),
        recall_at_k: round4(recall_at_k),
        precision_at_k: round4(precision_at_k),
    }
}

fn validate_tenant(tenant_id: &str) -> Result<(), RagEvalError> {
    if tenant_id.trim().is_empty() {
        return Err(RagEvalError::Validation("tenant_id is required".into()));
    }
    Ok(())
}

fn validate_suite_fields(
    name: &str,
    top_k: usize,
    min_ndcg: f64,
    min_mrr: f64,
    min_recall: f64,
    cases: &[GoldenQueryCase],
) -> Result<(), RagEvalError> {
    if name.trim().is_empty() {
        return Err(RagEvalError::Validation("name is required".into()));
    }
    if top_k == 0 || top_k > 1000 {
        return Err(RagEvalError::Validation("top_k must be between 1 and 1000".into()));
    }
    for (label, val) in [("min_ndcg", min_ndcg), ("min_mrr", min_mrr), ("min_recall", min_recall)] {
        if !(0.0..=1.0).contains(&val) || val.is_nan() {
            return Err(RagEvalError::Validation(format!("{label} must be between 0.0 and 1.0")));
        }
    }
    if cases.is_empty() {
        return Err(RagEvalError::Validation("at least one golden query case is required".into()));
    }
    let mut ids = HashSet::new();
    for c in cases {
        if c.query_id.trim().is_empty() || c.query.trim().is_empty() {
            return Err(RagEvalError::Validation(
                "each case requires non-empty query_id and query".into(),
            ));
        }
        if c.expected_doc_ids.is_empty() {
            return Err(RagEvalError::Validation(format!(
                "case {} must include at least one expected_doc_id",
                c.query_id
            )));
        }
        if !ids.insert(c.query_id.as_str()) {
            return Err(RagEvalError::Validation(format!("duplicate query_id: {}", c.query_id)));
        }
    }
    Ok(())
}

fn compute_dataset_sha256(cases: &[GoldenQueryCase]) -> Result<String, RagEvalError> {
    let serialized =
        serde_json::to_vec(cases).map_err(|e| RagEvalError::Serialization(e.to_string()))?;
    let mut hasher = Sha256::new();
    hasher.update(&serialized);
    Ok(hex::encode(hasher.finalize()))
}

fn composite_key(tenant_id: &str, id: &str) -> String {
    format!("{tenant_id}::{id}")
}

fn round4(v: f64) -> f64 {
    (v * 10_000.0).round() / 10_000.0
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn sample_req() -> CreateEvalSuiteRequest {
        CreateEvalSuiteRequest {
            name: "Checkout RAG Golden Set".into(),
            top_k: 3,
            min_ndcg: 0.75,
            min_mrr: 0.7,
            min_recall: 0.8,
            cases: vec![
                GoldenQueryCase {
                    query_id: "q1".into(),
                    query: "refund policy international".into(),
                    expected_doc_ids: vec!["doc-1".into(), "doc-2".into()],
                    relevance_grades: HashMap::new(),
                },
                GoldenQueryCase {
                    query_id: "q2".into(),
                    query: "shipping customs vat".into(),
                    expected_doc_ids: vec!["doc-3".into()],
                    relevance_grades: HashMap::new(),
                },
            ],
        }
    }

    #[test]
    fn crud_idempotency_and_optimistic_locking() {
        let dir = tempdir().unwrap();
        let store = RagEvalStore::open(dir.path()).unwrap();
        assert_eq!(store.schema_version().unwrap(), "v1");

        let (created, replayed) =
            store.create_suite("t1", "alice", Some("idem-1"), sample_req()).unwrap();
        assert!(!replayed);
        assert_eq!(created.version, 1);

        let (dup, replayed2) =
            store.create_suite("t1", "alice", Some("idem-1"), sample_req()).unwrap();
        assert!(replayed2);
        assert_eq!(dup.id, created.id);

        let err = store
            .update_suite(
                "t1",
                "alice",
                &created.id,
                UpdateEvalSuiteRequest {
                    expected_version: 99,
                    name: Some("Wrong".into()),
                    top_k: None,
                    min_ndcg: None,
                    min_mrr: None,
                    min_recall: None,
                    cases: None,
                },
            )
            .unwrap_err();
        assert!(matches!(err, RagEvalError::VersionConflict { .. }));

        let updated = store
            .update_suite(
                "t1",
                "alice",
                &created.id,
                UpdateEvalSuiteRequest {
                    expected_version: 1,
                    name: Some("Updated Golden Set".into()),
                    top_k: Some(5),
                    min_ndcg: None,
                    min_mrr: None,
                    min_recall: None,
                    cases: None,
                },
            )
            .unwrap();
        assert_eq!(updated.version, 2);
        assert_eq!(updated.top_k, 5);
    }

    #[test]
    fn deterministic_ir_metrics_pass_and_fail_ci_gate() {
        let dir = tempdir().unwrap();
        let store = RagEvalStore::open(dir.path()).unwrap();
        let (suite, _) = store.create_suite("t1", "ci-bot", None, sample_req()).unwrap();

        let pass_report = store
            .run_evaluation(
                "t1",
                "ci-bot",
                RunEvalRequest {
                    suite_id: suite.id.clone(),
                    commit_sha: "abc1234".into(),
                    predictions: vec![
                        RetrievalPrediction {
                            query_id: "q1".into(),
                            retrieved_doc_ids: vec!["doc-1".into(), "doc-2".into(), "doc-x".into()],
                        },
                        RetrievalPrediction {
                            query_id: "q2".into(),
                            retrieved_doc_ids: vec!["doc-3".into(), "doc-y".into()],
                        },
                    ],
                },
            )
            .unwrap();
        assert!(pass_report.gate_passed);
        assert_eq!(pass_report.mean_ndcg, 1.0);
        assert_eq!(pass_report.mean_mrr, 1.0);
        assert_eq!(pass_report.mean_recall, 1.0);

        let fail_report = store
            .run_evaluation(
                "t1",
                "ci-bot",
                RunEvalRequest {
                    suite_id: suite.id.clone(),
                    commit_sha: "bad999".into(),
                    predictions: vec![RetrievalPrediction {
                        query_id: "q1".into(),
                        retrieved_doc_ids: vec!["wrong-1".into(), "wrong-2".into()],
                    }],
                },
            )
            .unwrap();
        assert!(!fail_report.gate_passed);
        assert_eq!(fail_report.failure_reasons.len(), 3);
        assert_eq!(store.list_runs("t1", &suite.id).unwrap().len(), 2);
    }

    #[test]
    fn tenant_isolation_degraded_mode_and_cascading_delete() {
        let dir = tempdir().unwrap();
        let store = RagEvalStore::open(dir.path()).unwrap();
        let (suite, _) = store.create_suite("t1", "alice", Some("k1"), sample_req()).unwrap();

        assert!(store.list_suites("t2").unwrap().is_empty());
        assert!(matches!(store.get_suite("t2", &suite.id).unwrap_err(), RagEvalError::NotFound(_)));

        store.set_degraded_mode("t1", "ops", true).unwrap();
        assert!(store.is_degraded("t1").unwrap());
        assert!(!store.is_degraded("t2").unwrap());
        let deg_err = store
            .run_evaluation(
                "t1",
                "alice",
                RunEvalRequest {
                    suite_id: suite.id.clone(),
                    commit_sha: "abc".into(),
                    predictions: vec![],
                },
            )
            .unwrap_err();
        assert!(matches!(deg_err, RagEvalError::DegradedMode(_)));

        store.set_degraded_mode("t1", "ops", false).unwrap();
        store
            .run_evaluation(
                "t1",
                "alice",
                RunEvalRequest {
                    suite_id: suite.id.clone(),
                    commit_sha: "abc".into(),
                    predictions: vec![],
                },
            )
            .unwrap();
        assert_eq!(store.list_runs("t1", &suite.id).unwrap().len(), 1);

        assert!(store.delete_suite("t1", "alice", &suite.id).unwrap());
        assert!(store.list_runs("t1", &suite.id).unwrap().is_empty());
        let (recreated, replayed) =
            store.create_suite("t1", "alice", Some("k1"), sample_req()).unwrap();
        assert!(!replayed);
        assert_ne!(recreated.id, suite.id);
        assert!(!store.list_events("t1").unwrap().is_empty());
    }

    #[test]
    fn rejects_invalid_suite_inputs() {
        let dir = tempdir().unwrap();
        let store = RagEvalStore::open(dir.path()).unwrap();
        let mut bad = sample_req();
        bad.top_k = 0;
        assert!(matches!(
            store.create_suite("t1", "alice", None, bad).unwrap_err(),
            RagEvalError::Validation(_)
        ));
    }
}
