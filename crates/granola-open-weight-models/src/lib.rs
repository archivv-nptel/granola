//! R24-F79: Open-Weight AI Model Research (Hybrid Embeddings, Cross-Encoder Reranking & Query Expansion)
//!
//! ACID LMDB (`heed 0.23.0`) store for open-weight model registry entries, benchmark runs,
//! composite scoring, optimistic locking, idempotency, tenant isolation, degraded-mode guards,
//! cascading deletes, and CloudEvents 1.0 audit records.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use heed::{types::Str, CommitOrAbort, Database, Env, EnvOpenOptions, WithoutTls};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

const SCHEMA_VERSION_KEY: &str = "schema_version";
const SCHEMA_VERSION_VAL: &str = "v1";
const CLOUD_EVENT_SOURCE: &str = "granola://open-weight-models";

#[derive(Debug, Error)]
pub enum ModelResearchError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("model registry entry not found: {0}")]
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

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ModelTask {
    HybridEmbedding,
    CrossEncoderRerank,
    QueryExpansion,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ModelRegistryEntry {
    pub id: String,
    pub tenant_id: String,
    pub name: String,
    pub task: ModelTask,
    pub license: String,
    pub quantization: String,
    pub dimensions: u32,
    pub sha256_digest: String,
    pub promoted: bool,
    pub version: u64,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateModelEntryRequest {
    pub name: String,
    pub task: ModelTask,
    pub license: String,
    pub quantization: String,
    pub dimensions: u32,
    pub sha256_digest: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateModelEntryRequest {
    pub expected_version: u64,
    pub name: Option<String>,
    pub task: Option<ModelTask>,
    pub license: Option<String>,
    pub quantization: Option<String>,
    pub dimensions: Option<u32>,
    pub sha256_digest: Option<String>,
    pub promoted: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecordBenchmarkRequest {
    pub model_id: String,
    pub ndcg_at_10: f64,
    pub p99_latency_ms: f64,
    pub memory_mb: f64,
    pub cost_per_1m_tokens_usd: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BenchmarkRun {
    pub id: String,
    pub tenant_id: String,
    pub model_id: String,
    pub ndcg_at_10: f64,
    pub p99_latency_ms: f64,
    pub memory_mb: f64,
    pub cost_per_1m_tokens_usd: f64,
    pub composite_score: f64,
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

pub struct OpenWeightModelStore {
    env: Env<WithoutTls>,
    models: Database<'static, Str, Str>,
    benchmarks: Database<'static, Str, Str>,
    idempotency: Database<'static, Str, Str>,
    degraded: Database<'static, Str, Str>,
    events: Database<'static, Str, Str>,
    meta: Database<'static, Str, Str>,
}

impl OpenWeightModelStore {
    pub fn open(path: &Path) -> Result<Self, ModelResearchError> {
        std::fs::create_dir_all(path).map_err(|e| ModelResearchError::Storage(e.to_string()))?;
        let env = unsafe {
            EnvOpenOptions::new()
                .read_txn_without_tls()
                .map_size(64 * 1024 * 1024)
                .max_dbs(16)
                .open(path)
                .map_err(|e| ModelResearchError::Storage(e.to_string()))?
        };
        let wtxn = env.write_txn().map_err(|e| ModelResearchError::Storage(e.to_string()))?;
        let CommitOrAbort::Commit((models, benchmarks, idempotency, degraded, events, meta)) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, heed::Error> {
                let models = dbo.create_database::<Str, Str>(wtxn, Some("granola_f79_models"))?;
                let benchmarks =
                    dbo.create_database::<Str, Str>(wtxn, Some("granola_f79_benchmarks"))?;
                let idempotency =
                    dbo.create_database::<Str, Str>(wtxn, Some("granola_f79_idempotency"))?;
                let degraded =
                    dbo.create_database::<Str, Str>(wtxn, Some("granola_f79_degraded"))?;
                let events = dbo.create_database::<Str, Str>(wtxn, Some("granola_f79_events"))?;
                let meta = dbo.create_database::<Str, Str>(wtxn, Some("granola_f79_meta"))?;
                Ok(CommitOrAbort::<_, ()>::Commit((models, benchmarks, idempotency, degraded, events, meta)))
            })
            .map_err(|e| ModelResearchError::Storage(e.to_string()))?
        else {
            return Err(ModelResearchError::Storage(
                "database initialization transaction aborted".to_string(),
            ));
        };

        let mut wtxn = env.write_txn().map_err(|e| ModelResearchError::Storage(e.to_string()))?;
        if meta
            .get(&wtxn, SCHEMA_VERSION_KEY)
            .map_err(|e| ModelResearchError::Storage(e.to_string()))?
            .is_none()
        {
            meta.put(&mut wtxn, SCHEMA_VERSION_KEY, SCHEMA_VERSION_VAL)
                .map_err(|e| ModelResearchError::Storage(e.to_string()))?;
        }
        wtxn.commit().map_err(|e| ModelResearchError::Storage(e.to_string()))?;

        Ok(Self { env, models, benchmarks, idempotency, degraded, events, meta })
    }

    pub fn schema_version(&self) -> Result<String, ModelResearchError> {
        let rtxn = self.env.read_txn().map_err(|e| ModelResearchError::Storage(e.to_string()))?;
        let val = self
            .meta
            .get(&rtxn, SCHEMA_VERSION_KEY)
            .map_err(|e| ModelResearchError::Storage(e.to_string()))?
            .unwrap_or(SCHEMA_VERSION_VAL);
        Ok(val.to_string())
    }

    pub fn create_model(
        &self,
        tenant_id: &str,
        actor: &str,
        idempotency_key: Option<&str>,
        req: CreateModelEntryRequest,
    ) -> Result<(ModelRegistryEntry, bool), ModelResearchError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("actor", actor)?;
        validate_non_empty("name", &req.name)?;
        validate_non_empty("license", &req.license)?;
        validate_non_empty("quantization", &req.quantization)?;
        let normalized_digest = validate_sha256_digest(&req.sha256_digest)?;

        let mut wtxn =
            self.env.write_txn().map_err(|e| ModelResearchError::Storage(e.to_string()))?;

        let trimmed_idem_key = idempotency_key.map(str::trim).filter(|s| !s.is_empty());
        if let Some(idem_key) = trimmed_idem_key {
            let scoped_idem_key = composite_key(tenant_id, idem_key);
            if let Some(existing_model_id) = self
                .idempotency
                .get(&wtxn, &scoped_idem_key)
                .map_err(|e| ModelResearchError::Storage(e.to_string()))?
            {
                let model_key = composite_key(tenant_id, existing_model_id);
                if let Some(raw) = self
                    .models
                    .get(&wtxn, &model_key)
                    .map_err(|e| ModelResearchError::Storage(e.to_string()))?
                {
                    let entry: ModelRegistryEntry = serde_json::from_str(raw)
                        .map_err(|e| ModelResearchError::Serialization(e.to_string()))?;
                    wtxn.commit().map_err(|e| ModelResearchError::Storage(e.to_string()))?;
                    return Ok((entry, true));
                }
            }
        }

        let now = now_ms();
        let entry = ModelRegistryEntry {
            id: Uuid::new_v4().to_string(),
            tenant_id: tenant_id.to_string(),
            name: req.name.trim().to_string(),
            task: req.task,
            license: req.license.trim().to_string(),
            quantization: req.quantization.trim().to_string(),
            dimensions: req.dimensions,
            sha256_digest: normalized_digest,
            promoted: false,
            version: 1,
            created_at_ms: now,
            updated_at_ms: now,
        };

        let key = composite_key(tenant_id, &entry.id);
        let payload = serde_json::to_string(&entry)
            .map_err(|e| ModelResearchError::Serialization(e.to_string()))?;
        self.models
            .put(&mut wtxn, &key, &payload)
            .map_err(|e| ModelResearchError::Storage(e.to_string()))?;

        if let Some(idem_key) = trimmed_idem_key {
            let scoped_idem_key = composite_key(tenant_id, idem_key);
            self.idempotency
                .put(&mut wtxn, &scoped_idem_key, &entry.id)
                .map_err(|e| ModelResearchError::Storage(e.to_string()))?;
        }

        let event_data = serde_json::json!({
            "actor": actor,
            "model_id": entry.id,
            "name": entry.name,
            "task": entry.task,
            "version": entry.version,
            "entry_sha256": sha256_hex(payload.as_bytes()),
        });
        self.append_event(
            &mut wtxn,
            tenant_id,
            "granola.open_weight_models.model.created",
            &entry.id,
            now,
            event_data,
        )?;

        wtxn.commit().map_err(|e| ModelResearchError::Storage(e.to_string()))?;
        Ok((entry, false))
    }

    pub fn list_models(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<ModelRegistryEntry>, ModelResearchError> {
        validate_non_empty("tenant_id", tenant_id)?;
        let prefix = tenant_prefix(tenant_id);
        let rtxn = self.env.read_txn().map_err(|e| ModelResearchError::Storage(e.to_string()))?;
        let mut results = Vec::new();
        let iter = self
            .models
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| ModelResearchError::Storage(e.to_string()))?;
        for item in iter {
            let (_, raw) = item.map_err(|e| ModelResearchError::Storage(e.to_string()))?;
            let entry: ModelRegistryEntry = serde_json::from_str(raw)
                .map_err(|e| ModelResearchError::Serialization(e.to_string()))?;
            results.push(entry);
        }
        Ok(results)
    }

    pub fn get_model(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<ModelRegistryEntry, ModelResearchError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("id", id)?;
        let key = composite_key(tenant_id, id);
        let rtxn = self.env.read_txn().map_err(|e| ModelResearchError::Storage(e.to_string()))?;
        let Some(raw) =
            self.models.get(&rtxn, &key).map_err(|e| ModelResearchError::Storage(e.to_string()))?
        else {
            return Err(ModelResearchError::NotFound(id.to_string()));
        };
        serde_json::from_str(raw).map_err(|e| ModelResearchError::Serialization(e.to_string()))
    }

    pub fn update_model(
        &self,
        tenant_id: &str,
        actor: &str,
        id: &str,
        req: UpdateModelEntryRequest,
    ) -> Result<ModelRegistryEntry, ModelResearchError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("actor", actor)?;
        validate_non_empty("id", id)?;

        let key = composite_key(tenant_id, id);
        let mut wtxn =
            self.env.write_txn().map_err(|e| ModelResearchError::Storage(e.to_string()))?;
        let Some(raw) =
            self.models.get(&wtxn, &key).map_err(|e| ModelResearchError::Storage(e.to_string()))?
        else {
            return Err(ModelResearchError::NotFound(id.to_string()));
        };
        let mut entry: ModelRegistryEntry = serde_json::from_str(raw)
            .map_err(|e| ModelResearchError::Serialization(e.to_string()))?;

        if entry.version != req.expected_version {
            return Err(ModelResearchError::VersionConflict {
                expected: req.expected_version,
                actual: entry.version,
            });
        }

        if let Some(name) = req.name {
            validate_non_empty("name", &name)?;
            entry.name = name.trim().to_string();
        }
        if let Some(task) = req.task {
            entry.task = task;
        }
        if let Some(license) = req.license {
            validate_non_empty("license", &license)?;
            entry.license = license.trim().to_string();
        }
        if let Some(quantization) = req.quantization {
            validate_non_empty("quantization", &quantization)?;
            entry.quantization = quantization.trim().to_string();
        }
        if let Some(dimensions) = req.dimensions {
            entry.dimensions = dimensions;
        }
        if let Some(sha256_digest) = req.sha256_digest {
            entry.sha256_digest = validate_sha256_digest(&sha256_digest)?;
        }
        if let Some(promoted) = req.promoted {
            entry.promoted = promoted;
        }

        let now = now_ms();
        entry.version += 1;
        entry.updated_at_ms = now;

        let payload = serde_json::to_string(&entry)
            .map_err(|e| ModelResearchError::Serialization(e.to_string()))?;
        self.models
            .put(&mut wtxn, &key, &payload)
            .map_err(|e| ModelResearchError::Storage(e.to_string()))?;

        let event_data = serde_json::json!({
            "actor": actor,
            "model_id": entry.id,
            "promoted": entry.promoted,
            "version": entry.version,
        });
        self.append_event(
            &mut wtxn,
            tenant_id,
            "granola.open_weight_models.model.updated",
            &entry.id,
            now,
            event_data,
        )?;

        wtxn.commit().map_err(|e| ModelResearchError::Storage(e.to_string()))?;
        Ok(entry)
    }

    pub fn delete_model(
        &self,
        tenant_id: &str,
        actor: &str,
        id: &str,
    ) -> Result<bool, ModelResearchError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("actor", actor)?;
        validate_non_empty("id", id)?;

        let key = composite_key(tenant_id, id);
        let mut wtxn =
            self.env.write_txn().map_err(|e| ModelResearchError::Storage(e.to_string()))?;
        let existed = self
            .models
            .delete(&mut wtxn, &key)
            .map_err(|e| ModelResearchError::Storage(e.to_string()))?;
        if !existed {
            wtxn.commit().map_err(|e| ModelResearchError::Storage(e.to_string()))?;
            return Ok(false);
        }

        let prefix = tenant_prefix(tenant_id);

        // Cascade delete benchmarks referencing this model within the tenant.
        let mut bench_keys_to_delete = Vec::new();
        {
            let iter = self
                .benchmarks
                .prefix_iter(&wtxn, &prefix)
                .map_err(|e| ModelResearchError::Storage(e.to_string()))?;
            for item in iter {
                let (k, raw) = item.map_err(|e| ModelResearchError::Storage(e.to_string()))?;
                let bench: BenchmarkRun = serde_json::from_str(raw)
                    .map_err(|e| ModelResearchError::Serialization(e.to_string()))?;
                if bench.model_id == id {
                    bench_keys_to_delete.push(k.to_string());
                }
            }
        }
        for bench_key in &bench_keys_to_delete {
            self.benchmarks
                .delete(&mut wtxn, bench_key)
                .map_err(|e| ModelResearchError::Storage(e.to_string()))?;
        }

        // Cascade delete idempotency keys pointing to this model within the tenant.
        let mut idem_keys_to_delete = Vec::new();
        {
            let iter = self
                .idempotency
                .prefix_iter(&wtxn, &prefix)
                .map_err(|e| ModelResearchError::Storage(e.to_string()))?;
            for item in iter {
                let (k, v) = item.map_err(|e| ModelResearchError::Storage(e.to_string()))?;
                if v == id {
                    idem_keys_to_delete.push(k.to_string());
                }
            }
        }
        for idem_key in &idem_keys_to_delete {
            self.idempotency
                .delete(&mut wtxn, idem_key)
                .map_err(|e| ModelResearchError::Storage(e.to_string()))?;
        }

        let now = now_ms();
        let event_data = serde_json::json!({
            "actor": actor,
            "model_id": id,
            "deleted_benchmarks": bench_keys_to_delete.len(),
            "deleted_idempotency_keys": idem_keys_to_delete.len(),
        });
        self.append_event(
            &mut wtxn,
            tenant_id,
            "granola.open_weight_models.model.deleted",
            id,
            now,
            event_data,
        )?;

        wtxn.commit().map_err(|e| ModelResearchError::Storage(e.to_string()))?;
        Ok(true)
    }

    pub fn record_benchmark(
        &self,
        tenant_id: &str,
        actor: &str,
        req: RecordBenchmarkRequest,
    ) -> Result<BenchmarkRun, ModelResearchError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("actor", actor)?;
        validate_non_empty("model_id", &req.model_id)?;

        if !req.ndcg_at_10.is_finite() || !(0.0..=1.0).contains(&req.ndcg_at_10) {
            return Err(ModelResearchError::Validation(
                "ndcg_at_10 must be within 0.0..=1.0".to_string(),
            ));
        }
        if !req.p99_latency_ms.is_finite() || req.p99_latency_ms <= 0.0 {
            return Err(ModelResearchError::Validation(
                "p99_latency_ms must be greater than 0.0".to_string(),
            ));
        }
        if !req.memory_mb.is_finite() || req.memory_mb <= 0.0 {
            return Err(ModelResearchError::Validation(
                "memory_mb must be greater than 0.0".to_string(),
            ));
        }
        if !req.cost_per_1m_tokens_usd.is_finite() || req.cost_per_1m_tokens_usd < 0.0 {
            return Err(ModelResearchError::Validation(
                "cost_per_1m_tokens_usd must be non-negative".to_string(),
            ));
        }

        let mut wtxn =
            self.env.write_txn().map_err(|e| ModelResearchError::Storage(e.to_string()))?;

        if self.is_degraded_in_txn(&wtxn, tenant_id)? {
            return Err(ModelResearchError::DegradedMode(tenant_id.to_string()));
        }

        let model_key = composite_key(tenant_id, &req.model_id);
        if self
            .models
            .get(&wtxn, &model_key)
            .map_err(|e| ModelResearchError::Storage(e.to_string()))?
            .is_none()
        {
            return Err(ModelResearchError::NotFound(req.model_id));
        }

        let composite_score =
            compute_composite_score(req.ndcg_at_10, req.p99_latency_ms, req.memory_mb);
        let now = now_ms();
        let run = BenchmarkRun {
            id: Uuid::new_v4().to_string(),
            tenant_id: tenant_id.to_string(),
            model_id: req.model_id,
            ndcg_at_10: req.ndcg_at_10,
            p99_latency_ms: req.p99_latency_ms,
            memory_mb: req.memory_mb,
            cost_per_1m_tokens_usd: req.cost_per_1m_tokens_usd,
            composite_score,
            created_at_ms: now,
        };

        let bench_key = composite_key(tenant_id, &run.id);
        let payload = serde_json::to_string(&run)
            .map_err(|e| ModelResearchError::Serialization(e.to_string()))?;
        self.benchmarks
            .put(&mut wtxn, &bench_key, &payload)
            .map_err(|e| ModelResearchError::Storage(e.to_string()))?;

        let event_data = serde_json::json!({
            "actor": actor,
            "benchmark_id": run.id,
            "model_id": run.model_id,
            "ndcg_at_10": run.ndcg_at_10,
            "composite_score": run.composite_score,
        });
        self.append_event(
            &mut wtxn,
            tenant_id,
            "granola.open_weight_models.benchmark.recorded",
            &run.id,
            now,
            event_data,
        )?;

        wtxn.commit().map_err(|e| ModelResearchError::Storage(e.to_string()))?;
        Ok(run)
    }

    pub fn list_benchmarks(
        &self,
        tenant_id: &str,
        model_id: &str,
    ) -> Result<Vec<BenchmarkRun>, ModelResearchError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("model_id", model_id)?;

        let prefix = tenant_prefix(tenant_id);
        let rtxn = self.env.read_txn().map_err(|e| ModelResearchError::Storage(e.to_string()))?;
        let mut results = Vec::new();
        let iter = self
            .benchmarks
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| ModelResearchError::Storage(e.to_string()))?;
        for item in iter {
            let (_, raw) = item.map_err(|e| ModelResearchError::Storage(e.to_string()))?;
            let run: BenchmarkRun = serde_json::from_str(raw)
                .map_err(|e| ModelResearchError::Serialization(e.to_string()))?;
            if run.model_id == model_id {
                results.push(run);
            }
        }
        Ok(results)
    }

    pub fn set_degraded_mode(
        &self,
        tenant_id: &str,
        actor: &str,
        enabled: bool,
    ) -> Result<bool, ModelResearchError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("actor", actor)?;

        let mut wtxn =
            self.env.write_txn().map_err(|e| ModelResearchError::Storage(e.to_string()))?;
        let val = if enabled { "true" } else { "false" };
        self.degraded
            .put(&mut wtxn, tenant_id, val)
            .map_err(|e| ModelResearchError::Storage(e.to_string()))?;

        let now = now_ms();
        let event_data = serde_json::json!({
            "actor": actor,
            "enabled": enabled,
        });
        self.append_event(
            &mut wtxn,
            tenant_id,
            "granola.open_weight_models.degraded_mode.changed",
            tenant_id,
            now,
            event_data,
        )?;

        wtxn.commit().map_err(|e| ModelResearchError::Storage(e.to_string()))?;
        Ok(enabled)
    }

    pub fn is_degraded(&self, tenant_id: &str) -> Result<bool, ModelResearchError> {
        validate_non_empty("tenant_id", tenant_id)?;
        let rtxn = self.env.read_txn().map_err(|e| ModelResearchError::Storage(e.to_string()))?;
        self.is_degraded_in_txn(&rtxn, tenant_id)
    }

    pub fn list_events(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<CloudEventRecord>, ModelResearchError> {
        validate_non_empty("tenant_id", tenant_id)?;
        let prefix = tenant_prefix(tenant_id);
        let rtxn = self.env.read_txn().map_err(|e| ModelResearchError::Storage(e.to_string()))?;
        let mut results = Vec::new();
        let iter = self
            .events
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| ModelResearchError::Storage(e.to_string()))?;
        for item in iter {
            let (_, raw) = item.map_err(|e| ModelResearchError::Storage(e.to_string()))?;
            let event: CloudEventRecord = serde_json::from_str(raw)
                .map_err(|e| ModelResearchError::Serialization(e.to_string()))?;
            results.push(event);
        }
        Ok(results)
    }

    fn is_degraded_in_txn(
        &self,
        rtxn: &heed::RoTxn<'_>,
        tenant_id: &str,
    ) -> Result<bool, ModelResearchError> {
        let val = self
            .degraded
            .get(rtxn, tenant_id)
            .map_err(|e| ModelResearchError::Storage(e.to_string()))?;
        Ok(matches!(val, Some("true")))
    }

    fn append_event(
        &self,
        wtxn: &mut heed::RwTxn<'_>,
        tenant_id: &str,
        event_type: &str,
        subject: &str,
        time_ms: u64,
        data: serde_json::Value,
    ) -> Result<(), ModelResearchError> {
        let event_id = Uuid::new_v4().to_string();
        let event = CloudEventRecord {
            specversion: "1.0".to_string(),
            id: event_id.clone(),
            source: CLOUD_EVENT_SOURCE.to_string(),
            event_type: event_type.to_string(),
            subject: subject.to_string(),
            tenant_id: tenant_id.to_string(),
            time_ms,
            data,
        };
        let key = composite_key(tenant_id, &format!("{time_ms:016}_{event_id}"));
        let payload = serde_json::to_string(&event)
            .map_err(|e| ModelResearchError::Serialization(e.to_string()))?;
        self.events
            .put(wtxn, &key, &payload)
            .map_err(|e| ModelResearchError::Storage(e.to_string()))?;
        Ok(())
    }
}

pub fn compute_composite_score(ndcg_at_10: f64, p99_latency_ms: f64, memory_mb: f64) -> f64 {
    (ndcg_at_10 * 100.0) - (p99_latency_ms * 0.2) - (memory_mb * 0.005)
}

fn composite_key(tenant_id: &str, id: &str) -> String {
    format!("{tenant_id}::{id}")
}

fn tenant_prefix(tenant_id: &str) -> String {
    format!("{tenant_id}::")
}

fn validate_non_empty(field: &str, value: &str) -> Result<(), ModelResearchError> {
    if value.trim().is_empty() {
        return Err(ModelResearchError::Validation(format!("{field} must not be empty")));
    }
    Ok(())
}

fn validate_sha256_digest(digest: &str) -> Result<String, ModelResearchError> {
    let trimmed = digest.trim();
    if trimmed.len() != 64 {
        return Err(ModelResearchError::Validation(
            "sha256_digest must be exactly 64 hex characters".to_string(),
        ));
    }
    let decoded = hex::decode(trimmed).map_err(|_| {
        ModelResearchError::Validation(
            "sha256_digest must contain only valid hex characters".to_string(),
        )
    })?;
    if decoded.len() != 32 {
        return Err(ModelResearchError::Validation(
            "sha256_digest must decode to 32 bytes".to_string(),
        ));
    }
    Ok(trimmed.to_ascii_lowercase())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn sample_digest(byte: u8) -> String {
        hex::encode([byte; 32])
    }

    fn open_store() -> (TempDir, OpenWeightModelStore) {
        let dir = TempDir::new().expect("tempdir");
        let store = OpenWeightModelStore::open(dir.path()).expect("open store");
        (dir, store)
    }

    fn sample_create_req(name: &str, task: ModelTask) -> CreateModelEntryRequest {
        CreateModelEntryRequest {
            name: name.to_string(),
            task,
            license: "Apache-2.0".to_string(),
            quantization: "int8".to_string(),
            dimensions: 1024,
            sha256_digest: sample_digest(0xab),
        }
    }

    #[test]
    fn test_crud_lifecycle_and_schema_version() {
        let (_dir, store) = open_store();
        assert_eq!(store.schema_version().expect("schema"), "v1");

        let (created, replayed) = store
            .create_model(
                "tenant-a",
                "alice",
                None,
                sample_create_req("bge-m3-hybrid", ModelTask::HybridEmbedding),
            )
            .expect("create");
        assert!(!replayed);
        assert_eq!(created.version, 1);
        assert!(!created.promoted);

        let fetched = store.get_model("tenant-a", &created.id).expect("get");
        assert_eq!(fetched, created);

        let list = store.list_models("tenant-a").expect("list");
        assert_eq!(list.len(), 1);

        let updated = store
            .update_model(
                "tenant-a",
                "bob",
                &created.id,
                UpdateModelEntryRequest {
                    expected_version: 1,
                    name: Some("bge-m3-hybrid-v2".to_string()),
                    task: None,
                    license: None,
                    quantization: Some("fp16".to_string()),
                    dimensions: Some(1024),
                    sha256_digest: None,
                    promoted: Some(true),
                },
            )
            .expect("update");
        assert_eq!(updated.version, 2);
        assert_eq!(updated.name, "bge-m3-hybrid-v2");
        assert_eq!(updated.quantization, "fp16");
        assert!(updated.promoted);

        let deleted = store.delete_model("tenant-a", "alice", &created.id).expect("delete");
        assert!(deleted);
        assert!(matches!(
            store.get_model("tenant-a", &created.id),
            Err(ModelResearchError::NotFound(_))
        ));

        let events = store.list_events("tenant-a").expect("events");
        let event_types: Vec<&str> = events.iter().map(|e| e.event_type.as_str()).collect();
        assert!(event_types.contains(&"granola.open_weight_models.model.created"));
        assert!(event_types.contains(&"granola.open_weight_models.model.updated"));
        assert!(event_types.contains(&"granola.open_weight_models.model.deleted"));
    }

    #[test]
    fn test_idempotency_create_replay() {
        let (_dir, store) = open_store();
        let (first, replayed_first) = store
            .create_model(
                "tenant-a",
                "alice",
                Some("idem-key-1"),
                sample_create_req("reranker-v1", ModelTask::CrossEncoderRerank),
            )
            .expect("first create");
        assert!(!replayed_first);

        let (second, replayed_second) = store
            .create_model(
                "tenant-a",
                "alice",
                Some("idem-key-1"),
                sample_create_req("reranker-v1-different", ModelTask::QueryExpansion),
            )
            .expect("second create");
        assert!(replayed_second);
        assert_eq!(first.id, second.id);
        assert_eq!(store.list_models("tenant-a").expect("list").len(), 1);
    }

    #[test]
    fn test_update_version_conflict() {
        let (_dir, store) = open_store();
        let (created, _) = store
            .create_model(
                "tenant-a",
                "alice",
                None,
                sample_create_req("expander-v1", ModelTask::QueryExpansion),
            )
            .expect("create");

        let err = store
            .update_model(
                "tenant-a",
                "alice",
                &created.id,
                UpdateModelEntryRequest {
                    expected_version: 99,
                    name: None,
                    task: None,
                    license: None,
                    quantization: None,
                    dimensions: None,
                    sha256_digest: None,
                    promoted: Some(true),
                },
            )
            .expect_err("expected conflict");
        assert!(matches!(err, ModelResearchError::VersionConflict { expected: 99, actual: 1 }));
    }

    #[test]
    fn test_tenant_isolation() {
        let (_dir, store) = open_store();
        let (a_model, _) = store
            .create_model(
                "tenant-a",
                "alice",
                Some("shared-key"),
                sample_create_req("model-a", ModelTask::HybridEmbedding),
            )
            .expect("create a");
        let (b_model, replayed_b) = store
            .create_model(
                "tenant-b",
                "bob",
                Some("shared-key"),
                sample_create_req("model-b", ModelTask::CrossEncoderRerank),
            )
            .expect("create b");
        assert!(!replayed_b);
        assert_ne!(a_model.id, b_model.id);
        assert_eq!(store.list_models("tenant-a").expect("list a").len(), 1);
        assert_eq!(store.list_models("tenant-b").expect("list b").len(), 1);
        assert!(matches!(
            store.get_model("tenant-b", &a_model.id),
            Err(ModelResearchError::NotFound(_))
        ));
        assert!(!store.delete_model("tenant-b", "bob", &a_model.id).expect("delete cross-tenant"));
        assert!(store.get_model("tenant-a", &a_model.id).is_ok());
    }

    #[test]
    fn test_degraded_mode_blocks_benchmarks() {
        let (_dir, store) = open_store();
        let (model, _) = store
            .create_model(
                "tenant-a",
                "alice",
                None,
                sample_create_req("model-a", ModelTask::HybridEmbedding),
            )
            .expect("create");
        assert!(!store.is_degraded("tenant-a").expect("not degraded"));

        store.set_degraded_mode("tenant-a", "ops", true).expect("enable degraded");
        assert!(store.is_degraded("tenant-a").expect("degraded"));

        let err = store
            .record_benchmark(
                "tenant-a",
                "alice",
                RecordBenchmarkRequest {
                    model_id: model.id.clone(),
                    ndcg_at_10: 0.85,
                    p99_latency_ms: 25.0,
                    memory_mb: 1024.0,
                    cost_per_1m_tokens_usd: 0.05,
                },
            )
            .expect_err("should reject in degraded mode");
        assert!(matches!(err, ModelResearchError::DegradedMode(_)));

        store.set_degraded_mode("tenant-a", "ops", false).expect("disable degraded");
        let bench = store
            .record_benchmark(
                "tenant-a",
                "alice",
                RecordBenchmarkRequest {
                    model_id: model.id,
                    ndcg_at_10: 0.85,
                    p99_latency_ms: 25.0,
                    memory_mb: 1024.0,
                    cost_per_1m_tokens_usd: 0.05,
                },
            )
            .expect("record after recovery");
        assert!(bench.composite_score > 0.0);
    }

    #[test]
    fn test_cascading_delete_benchmarks_and_idempotency() {
        let (_dir, store) = open_store();
        let (model, _) = store
            .create_model(
                "tenant-a",
                "alice",
                Some("cascade-idem"),
                sample_create_req("model-cascade", ModelTask::CrossEncoderRerank),
            )
            .expect("create");

        store
            .record_benchmark(
                "tenant-a",
                "alice",
                RecordBenchmarkRequest {
                    model_id: model.id.clone(),
                    ndcg_at_10: 0.90,
                    p99_latency_ms: 15.0,
                    memory_mb: 512.0,
                    cost_per_1m_tokens_usd: 0.02,
                },
            )
            .expect("bench 1");
        store
            .record_benchmark(
                "tenant-a",
                "alice",
                RecordBenchmarkRequest {
                    model_id: model.id.clone(),
                    ndcg_at_10: 0.92,
                    p99_latency_ms: 20.0,
                    memory_mb: 1024.0,
                    cost_per_1m_tokens_usd: 0.03,
                },
            )
            .expect("bench 2");
        assert_eq!(store.list_benchmarks("tenant-a", &model.id).expect("list benches").len(), 2);

        assert!(store.delete_model("tenant-a", "alice", &model.id).expect("delete"));
        assert!(store
            .list_benchmarks("tenant-a", &model.id)
            .expect("benches after delete")
            .is_empty());

        // Same idempotency key should create a brand new model because the old key was deleted.
        let (recreated, replayed) = store
            .create_model(
                "tenant-a",
                "alice",
                Some("cascade-idem"),
                sample_create_req("model-cascade-new", ModelTask::CrossEncoderRerank),
            )
            .expect("recreate");
        assert!(!replayed);
        assert_ne!(recreated.id, model.id);
    }

    #[test]
    fn test_sha256_digest_validation() {
        let (_dir, store) = open_store();

        let mut short_req = sample_create_req("short-digest", ModelTask::HybridEmbedding);
        short_req.sha256_digest = "abcd".to_string();
        assert!(matches!(
            store.create_model("tenant-a", "alice", None, short_req),
            Err(ModelResearchError::Validation(_))
        ));

        let mut bad_hex_req = sample_create_req("bad-hex", ModelTask::HybridEmbedding);
        bad_hex_req.sha256_digest = "z".repeat(64);
        assert!(matches!(
            store.create_model("tenant-a", "alice", None, bad_hex_req),
            Err(ModelResearchError::Validation(_))
        ));

        let mut upper_req = sample_create_req("upper-hex", ModelTask::HybridEmbedding);
        upper_req.sha256_digest = sample_digest(0xef).to_ascii_uppercase();
        let (entry, _) = store
            .create_model("tenant-a", "alice", None, upper_req)
            .expect("valid uppercase digest");
        assert_eq!(entry.sha256_digest, sample_digest(0xef));
    }

    #[test]
    fn test_benchmark_composite_scoring_and_validation() {
        let (_dir, store) = open_store();
        let (model, _) = store
            .create_model(
                "tenant-a",
                "alice",
                None,
                sample_create_req("score-model", ModelTask::QueryExpansion),
            )
            .expect("create");

        let run = store
            .record_benchmark(
                "tenant-a",
                "alice",
                RecordBenchmarkRequest {
                    model_id: model.id.clone(),
                    ndcg_at_10: 0.80,
                    p99_latency_ms: 50.0,
                    memory_mb: 2000.0,
                    cost_per_1m_tokens_usd: 0.10,
                },
            )
            .expect("record valid");
        let expected = (0.80 * 100.0) - (50.0 * 0.2) - (2000.0 * 0.005);
        assert!((run.composite_score - expected).abs() < 1e-9);
        assert!((run.composite_score - 60.0).abs() < 1e-9);

        // Invalid ndcg_at_10
        assert!(matches!(
            store.record_benchmark(
                "tenant-a",
                "alice",
                RecordBenchmarkRequest {
                    model_id: model.id.clone(),
                    ndcg_at_10: 1.5,
                    p99_latency_ms: 10.0,
                    memory_mb: 100.0,
                    cost_per_1m_tokens_usd: 0.01,
                }
            ),
            Err(ModelResearchError::Validation(_))
        ));

        // Invalid p99_latency_ms
        assert!(matches!(
            store.record_benchmark(
                "tenant-a",
                "alice",
                RecordBenchmarkRequest {
                    model_id: model.id.clone(),
                    ndcg_at_10: 0.5,
                    p99_latency_ms: 0.0,
                    memory_mb: 100.0,
                    cost_per_1m_tokens_usd: 0.01,
                }
            ),
            Err(ModelResearchError::Validation(_))
        ));

        // Invalid memory_mb
        assert!(matches!(
            store.record_benchmark(
                "tenant-a",
                "alice",
                RecordBenchmarkRequest {
                    model_id: model.id,
                    ndcg_at_10: 0.5,
                    p99_latency_ms: 10.0,
                    memory_mb: -1.0,
                    cost_per_1m_tokens_usd: 0.01,
                }
            ),
            Err(ModelResearchError::Validation(_))
        ));
    }
}
