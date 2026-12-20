use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use heed::types::{SerdeJson, Str};
use heed::{CommitOrAbort, Database, Env, EnvOpenOptions, WithoutTls};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub const SCHEMA_VERSION: &str = "20261219_batch10_f47_v1";
pub const EVENT_TYPE: &str = "com.strataiq.r24.high_throughput_grpc_streaming_cdc_ingest.v1";

const ALLOWED_SOURCE_KINDS: [&str; 4] = ["POSTGRES_CDC", "KAFKA", "R03_BUS", "GRPC_STREAM"];
const MAX_MICRO_COMMIT_BATCH_SIZE: usize = 100_000;
const SLA_50K_DOCS_PER_SEC: u64 = 50_000;
const MAP_SIZE_BYTES: usize = 64 * 1024 * 1024;
const MAX_DBS: u32 = 12;
const META_DEGRADED_KEY: &str = "degraded_mode";

#[derive(Debug, Error)]
pub enum CdcStreamingError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("storage error: {0}")]
    Storage(String),
}

impl From<heed::Error> for CdcStreamingError {
    fn from(err: heed::Error) -> Self {
        Self::Storage(err.to_string())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CdcPipelineRecord {
    pub id: String,
    pub tenant_id: String,
    pub pipeline_name: String,
    pub source_kind: String,
    pub mtls_enabled: bool,
    pub micro_commit_batch_size: usize,
    pub target_docs_per_sec: u64,
    pub last_committed_lsn: u64,
    pub total_ingested_docs: u64,
    pub auto_chunking_enabled: bool,
    pub pipeline_digest_sha256: String,
    pub version: u64,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateCdcPipelineInput {
    pub id: Option<String>,
    pub pipeline_name: String,
    pub source_kind: String,
    pub mtls_enabled: bool,
    pub micro_commit_batch_size: usize,
    pub target_docs_per_sec: u64,
    pub auto_chunking_enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct UpdateCdcPipelineInput {
    pub expected_version: u64,
    pub pipeline_name: Option<String>,
    pub micro_commit_batch_size: Option<usize>,
    pub target_docs_per_sec: Option<u64>,
    pub auto_chunking_enabled: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CdcBatchEvent {
    pub lsn: u64,
    pub op: String,
    pub doc_id: String,
    pub payload_bytes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IngestMicroBatchInput {
    pub events: Vec<CdcBatchEvent>,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IngestMicroBatchResult {
    pub pipeline_id: String,
    pub committed_count: usize,
    pub micro_commits_flushed: usize,
    pub new_lsn: u64,
    pub achieved_docs_per_sec: u64,
    pub sla_50k_met: bool,
    pub batch_sha256: String,
    pub degraded_mode: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DegradedModeState {
    pub degraded: bool,
    pub reason: Option<String>,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CloudEventEnvelope {
    pub id: String,
    pub source: String,
    pub specversion: String,
    #[serde(rename = "type")]
    pub event_type: String,
    pub subject: String,
    pub tenant_id: String,
    pub time_ms: u64,
    pub action: String,
    pub schema_version: String,
    pub data: serde_json::Value,
}

pub struct CdcStreamingStore {
    env: Env<WithoutTls>,
    pipelines: Database<'static, Str, SerdeJson<CdcPipelineRecord>>,
    idempotency: Database<'static, Str, Str>,
    events: Database<'static, Str, SerdeJson<CloudEventEnvelope>>,
    meta: Database<'static, Str, SerdeJson<DegradedModeState>>,
}

impl CdcStreamingStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, CdcStreamingError> {
        let dir = path.as_ref();
        fs::create_dir_all(dir)
            .map_err(|err| CdcStreamingError::Storage(format!("create dir failed: {err}")))?;

        let mut opts = EnvOpenOptions::new().read_txn_without_tls();
        opts.map_size(MAP_SIZE_BYTES).max_dbs(MAX_DBS);

        let env = unsafe { opts.open(dir) }?;
        let wtxn = env.write_txn()?;
        let CommitOrAbort::Commit((pipelines, idempotency, events, meta)) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, heed::Error> {
                let pipelines = dbo.create_database(wtxn, Some("pipelines"))?;
                let idempotency = dbo.create_database(wtxn, Some("idempotency"))?;
                let events = dbo.create_database(wtxn, Some("events"))?;
                let meta = dbo.create_database(wtxn, Some("meta"))?;
                Ok(CommitOrAbort::<_, ()>::Commit((pipelines, idempotency, events, meta)))
            })?
        else {
            return Err(CdcStreamingError::Storage("database creation aborted".to_string()));
        };

        Ok(Self { env, pipelines, idempotency, events, meta })
    }

    pub fn create_pipeline(
        &self,
        tenant_id: &str,
        idempotency_key: Option<&str>,
        input: CreateCdcPipelineInput,
    ) -> Result<(CdcPipelineRecord, bool), CdcStreamingError> {
        let tenant_id = validate_non_empty(tenant_id, "tenant_id")?;
        let pipeline_name = validate_non_empty(&input.pipeline_name, "pipeline_name")?;
        let source_kind = validate_source_kind(&input.source_kind)?;
        if !input.mtls_enabled {
            return Err(CdcStreamingError::Validation(
                "mtls_enabled must be true for CDC streaming pipelines".to_string(),
            ));
        }
        validate_batch_size(input.micro_commit_batch_size)?;
        if input.target_docs_per_sec == 0 {
            return Err(CdcStreamingError::Validation(
                "target_docs_per_sec must be greater than zero".to_string(),
            ));
        }

        let mut wtxn = self.env.write_txn()?;

        if let Some(raw_key) = idempotency_key {
            let key = validate_non_empty(raw_key, "idempotency_key")?;
            let idem_key = scoped_key(tenant_id, key);
            if let Some(existing_id) = self.idempotency.get(&wtxn, &idem_key)? {
                let pkey = scoped_key(tenant_id, existing_id);
                if let Some(existing) = self.pipelines.get(&wtxn, &pkey)? {
                    wtxn.commit()?;
                    return Ok((existing, false));
                }
            }
        }

        let id = match input.id {
            Some(raw_id) => validate_non_empty(&raw_id, "id")?.to_string(),
            None => Uuid::new_v4().to_string(),
        };
        let pkey = scoped_key(tenant_id, &id);
        if self.pipelines.get(&wtxn, &pkey)?.is_some() {
            return Err(CdcStreamingError::Conflict(format!(
                "pipeline '{id}' already exists for tenant '{tenant_id}'"
            )));
        }

        let now = now_ms();
        let digest = compute_pipeline_digest(
            tenant_id,
            &id,
            pipeline_name,
            source_kind,
            input.mtls_enabled,
            input.micro_commit_batch_size,
            input.target_docs_per_sec,
            0,
            0,
            input.auto_chunking_enabled,
            1,
        );
        let record = CdcPipelineRecord {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            pipeline_name: pipeline_name.to_string(),
            source_kind: source_kind.to_string(),
            mtls_enabled: input.mtls_enabled,
            micro_commit_batch_size: input.micro_commit_batch_size,
            target_docs_per_sec: input.target_docs_per_sec,
            last_committed_lsn: 0,
            total_ingested_docs: 0,
            auto_chunking_enabled: input.auto_chunking_enabled,
            pipeline_digest_sha256: digest,
            version: 1,
            created_at_ms: now,
            updated_at_ms: now,
        };

        self.pipelines.put(&mut wtxn, &pkey, &record)?;
        if let Some(raw_key) = idempotency_key {
            let idem_key = scoped_key(tenant_id, raw_key.trim());
            self.idempotency.put(&mut wtxn, &idem_key, &id)?;
        }

        let envelope = build_event(
            tenant_id,
            &id,
            "pipeline.created",
            now,
            json!({
                "pipeline_id": record.id,
                "source_kind": record.source_kind,
                "mtls_enabled": record.mtls_enabled,
                "micro_commit_batch_size": record.micro_commit_batch_size,
                "target_docs_per_sec": record.target_docs_per_sec,
                "version": record.version,
                "pipeline_digest_sha256": record.pipeline_digest_sha256,
            }),
        );
        let ekey = event_key(tenant_id, now, &envelope.id);
        self.events.put(&mut wtxn, &ekey, &envelope)?;

        wtxn.commit()?;
        Ok((record, true))
    }

    pub fn get_pipeline(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<CdcPipelineRecord, CdcStreamingError> {
        let tenant_id = validate_non_empty(tenant_id, "tenant_id")?;
        let id = validate_non_empty(id, "id")?;
        let rtxn = self.env.read_txn()?;
        let pkey = scoped_key(tenant_id, id);
        self.pipelines
            .get(&rtxn, &pkey)?
            .ok_or_else(|| CdcStreamingError::NotFound(format!("pipeline '{id}' not found")))
    }

    pub fn list_pipelines(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<CdcPipelineRecord>, CdcStreamingError> {
        let tenant_id = validate_non_empty(tenant_id, "tenant_id")?;
        let prefix = tenant_prefix(tenant_id);
        let rtxn = self.env.read_txn()?;
        let mut results = Vec::new();
        for item in self.pipelines.iter(&rtxn)? {
            let (k, v) = item?;
            if k.starts_with(&prefix) {
                results.push(v);
            }
        }
        Ok(results)
    }

    pub fn update_pipeline(
        &self,
        tenant_id: &str,
        id: &str,
        input: UpdateCdcPipelineInput,
    ) -> Result<CdcPipelineRecord, CdcStreamingError> {
        let tenant_id = validate_non_empty(tenant_id, "tenant_id")?;
        let id = validate_non_empty(id, "id")?;
        let pkey = scoped_key(tenant_id, id);

        let mut wtxn = self.env.write_txn()?;
        let mut record = self
            .pipelines
            .get(&wtxn, &pkey)?
            .ok_or_else(|| CdcStreamingError::NotFound(format!("pipeline '{id}' not found")))?;

        if record.version != input.expected_version {
            return Err(CdcStreamingError::Conflict(format!(
                "version mismatch for pipeline '{id}': expected {}, actual {}",
                input.expected_version, record.version
            )));
        }

        if let Some(name) = input.pipeline_name {
            record.pipeline_name = validate_non_empty(&name, "pipeline_name")?.to_string();
        }
        if let Some(batch_size) = input.micro_commit_batch_size {
            validate_batch_size(batch_size)?;
            record.micro_commit_batch_size = batch_size;
        }
        if let Some(target_docs_per_sec) = input.target_docs_per_sec {
            if target_docs_per_sec == 0 {
                return Err(CdcStreamingError::Validation(
                    "target_docs_per_sec must be greater than zero".to_string(),
                ));
            }
            record.target_docs_per_sec = target_docs_per_sec;
        }
        if let Some(auto_chunking) = input.auto_chunking_enabled {
            record.auto_chunking_enabled = auto_chunking;
        }

        let now = now_ms();
        record.version += 1;
        record.updated_at_ms = now;
        record.pipeline_digest_sha256 = compute_pipeline_digest(
            &record.tenant_id,
            &record.id,
            &record.pipeline_name,
            &record.source_kind,
            record.mtls_enabled,
            record.micro_commit_batch_size,
            record.target_docs_per_sec,
            record.last_committed_lsn,
            record.total_ingested_docs,
            record.auto_chunking_enabled,
            record.version,
        );

        self.pipelines.put(&mut wtxn, &pkey, &record)?;
        let envelope = build_event(
            tenant_id,
            id,
            "pipeline.updated",
            now,
            json!({
                "pipeline_id": record.id,
                "version": record.version,
                "micro_commit_batch_size": record.micro_commit_batch_size,
                "target_docs_per_sec": record.target_docs_per_sec,
                "pipeline_digest_sha256": record.pipeline_digest_sha256,
            }),
        );
        let ekey = event_key(tenant_id, now, &envelope.id);
        self.events.put(&mut wtxn, &ekey, &envelope)?;

        wtxn.commit()?;
        Ok(record)
    }

    pub fn delete_pipeline(&self, tenant_id: &str, id: &str) -> Result<(), CdcStreamingError> {
        let tenant_id = validate_non_empty(tenant_id, "tenant_id")?;
        let id = validate_non_empty(id, "id")?;
        let pkey = scoped_key(tenant_id, id);
        let prefix = tenant_prefix(tenant_id);

        let mut wtxn = self.env.write_txn()?;
        let existing = self
            .pipelines
            .get(&wtxn, &pkey)?
            .ok_or_else(|| CdcStreamingError::NotFound(format!("pipeline '{id}' not found")))?;

        self.pipelines.delete(&mut wtxn, &pkey)?;

        let mut keys_to_remove = Vec::new();
        {
            let iter = self.idempotency.iter(&wtxn)?;
            for item in iter {
                let (k, v) = item?;
                if k.starts_with(&prefix) && v == id {
                    keys_to_remove.push(k.to_string());
                }
            }
        }
        for key in keys_to_remove {
            self.idempotency.delete(&mut wtxn, &key)?;
        }

        let now = now_ms();
        let envelope = build_event(
            tenant_id,
            id,
            "pipeline.deleted",
            now,
            json!({
                "pipeline_id": existing.id,
                "last_committed_lsn": existing.last_committed_lsn,
                "total_ingested_docs": existing.total_ingested_docs,
                "version": existing.version,
            }),
        );
        let ekey = event_key(tenant_id, now, &envelope.id);
        self.events.put(&mut wtxn, &ekey, &envelope)?;

        wtxn.commit()?;
        Ok(())
    }

    pub fn ingest_micro_batch(
        &self,
        tenant_id: &str,
        id: &str,
        input: IngestMicroBatchInput,
    ) -> Result<IngestMicroBatchResult, CdcStreamingError> {
        let tenant_id = validate_non_empty(tenant_id, "tenant_id")?;
        let id = validate_non_empty(id, "id")?;
        if input.events.is_empty() {
            return Err(CdcStreamingError::Validation(
                "events batch must not be empty".to_string(),
            ));
        }

        let pkey = scoped_key(tenant_id, id);
        let mut wtxn = self.env.write_txn()?;
        let mut record = self
            .pipelines
            .get(&wtxn, &pkey)?
            .ok_or_else(|| CdcStreamingError::NotFound(format!("pipeline '{id}' not found")))?;

        let mut prev_lsn = record.last_committed_lsn;
        for ev in &input.events {
            validate_non_empty(&ev.op, "event.op")?;
            validate_non_empty(&ev.doc_id, "event.doc_id")?;
            if ev.lsn <= prev_lsn {
                return Err(CdcStreamingError::Conflict(format!(
                    "non-monotonic LSN {} for pipeline '{id}': must be greater than {prev_lsn}",
                    ev.lsn
                )));
            }
            prev_lsn = ev.lsn;
        }

        let committed_count = input.events.len();
        let micro_commits_flushed = committed_count.div_ceil(record.micro_commit_batch_size);
        let achieved_docs_per_sec = compute_docs_per_sec(committed_count, input.duration_ms);
        let sla_50k_met = achieved_docs_per_sec >= SLA_50K_DOCS_PER_SEC;
        let batch_sha256 = compute_batch_sha256(tenant_id, id, &input.events);
        let degraded_mode = self.meta.get(&wtxn, META_DEGRADED_KEY)?.is_some_and(|s| s.degraded);

        let now = now_ms();
        record.last_committed_lsn = prev_lsn;
        record.total_ingested_docs =
            record.total_ingested_docs.saturating_add(committed_count as u64);
        record.version += 1;
        record.updated_at_ms = now;
        record.pipeline_digest_sha256 = compute_pipeline_digest(
            &record.tenant_id,
            &record.id,
            &record.pipeline_name,
            &record.source_kind,
            record.mtls_enabled,
            record.micro_commit_batch_size,
            record.target_docs_per_sec,
            record.last_committed_lsn,
            record.total_ingested_docs,
            record.auto_chunking_enabled,
            record.version,
        );

        self.pipelines.put(&mut wtxn, &pkey, &record)?;

        let result = IngestMicroBatchResult {
            pipeline_id: record.id.clone(),
            committed_count,
            micro_commits_flushed,
            new_lsn: prev_lsn,
            achieved_docs_per_sec,
            sla_50k_met,
            batch_sha256: batch_sha256.clone(),
            degraded_mode,
        };

        let envelope = build_event(
            tenant_id,
            id,
            "micro_batch.ingested",
            now,
            json!({
                "pipeline_id": record.id,
                "committed_count": committed_count,
                "micro_commits_flushed": micro_commits_flushed,
                "new_lsn": prev_lsn,
                "achieved_docs_per_sec": achieved_docs_per_sec,
                "sla_50k_met": sla_50k_met,
                "batch_sha256": batch_sha256,
                "degraded_mode": degraded_mode,
            }),
        );
        let ekey = event_key(tenant_id, now, &envelope.id);
        self.events.put(&mut wtxn, &ekey, &envelope)?;

        wtxn.commit()?;
        Ok(result)
    }

    pub fn set_degraded_mode(
        &self,
        degraded: bool,
        reason: Option<String>,
    ) -> Result<DegradedModeState, CdcStreamingError> {
        let state = DegradedModeState { degraded, reason, updated_at_ms: now_ms() };
        let mut wtxn = self.env.write_txn()?;
        self.meta.put(&mut wtxn, META_DEGRADED_KEY, &state)?;
        wtxn.commit()?;
        Ok(state)
    }

    pub fn is_degraded(&self) -> Result<bool, CdcStreamingError> {
        let rtxn = self.env.read_txn()?;
        Ok(self.meta.get(&rtxn, META_DEGRADED_KEY)?.is_some_and(|s| s.degraded))
    }

    pub fn list_events(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<CloudEventEnvelope>, CdcStreamingError> {
        let tenant_id = validate_non_empty(tenant_id, "tenant_id")?;
        let prefix = tenant_prefix(tenant_id);
        let rtxn = self.env.read_txn()?;
        let mut results = Vec::new();
        for item in self.events.iter(&rtxn)? {
            let (k, v) = item?;
            if k.starts_with(&prefix) {
                results.push(v);
            }
        }
        Ok(results)
    }
}

fn validate_non_empty<'a>(value: &'a str, field: &str) -> Result<&'a str, CdcStreamingError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(CdcStreamingError::Validation(format!("{field} must not be empty")));
    }
    Ok(trimmed)
}

fn validate_source_kind(source_kind: &str) -> Result<&str, CdcStreamingError> {
    let trimmed = validate_non_empty(source_kind, "source_kind")?;
    if !ALLOWED_SOURCE_KINDS.contains(&trimmed) {
        return Err(CdcStreamingError::Validation(format!(
            "unsupported source_kind '{trimmed}'; allowed values: {}",
            ALLOWED_SOURCE_KINDS.join(", ")
        )));
    }
    Ok(trimmed)
}

fn validate_batch_size(batch_size: usize) -> Result<(), CdcStreamingError> {
    if batch_size == 0 || batch_size > MAX_MICRO_COMMIT_BATCH_SIZE {
        return Err(CdcStreamingError::Validation(format!(
            "micro_commit_batch_size must be in 1..={MAX_MICRO_COMMIT_BATCH_SIZE}, got {batch_size}"
        )));
    }
    Ok(())
}

fn tenant_prefix(tenant_id: &str) -> String {
    format!("{tenant_id}\0")
}

fn scoped_key(tenant_id: &str, id: &str) -> String {
    format!("{tenant_id}\0{id}")
}

fn event_key(tenant_id: &str, time_ms: u64, event_id: &str) -> String {
    format!("{tenant_id}\0{time_ms:020}\0{event_id}")
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

fn compute_docs_per_sec(committed_count: usize, duration_ms: u64) -> u64 {
    if duration_ms == 0 {
        return (committed_count as u64).saturating_mul(1_000);
    }
    let numerator = (committed_count as u128).saturating_mul(1_000);
    let rate = numerator / (duration_ms as u128);
    rate.min(u64::MAX as u128) as u64
}

#[allow(clippy::too_many_arguments)]
fn compute_pipeline_digest(
    tenant_id: &str,
    id: &str,
    pipeline_name: &str,
    source_kind: &str,
    mtls_enabled: bool,
    micro_commit_batch_size: usize,
    target_docs_per_sec: u64,
    last_committed_lsn: u64,
    total_ingested_docs: u64,
    auto_chunking_enabled: bool,
    version: u64,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(SCHEMA_VERSION.as_bytes());
    hasher.update(b"|");
    hasher.update(tenant_id.as_bytes());
    hasher.update(b"|");
    hasher.update(id.as_bytes());
    hasher.update(b"|");
    hasher.update(pipeline_name.as_bytes());
    hasher.update(b"|");
    hasher.update(source_kind.as_bytes());
    hasher.update(b"|");
    hasher.update([u8::from(mtls_enabled)]);
    hasher.update(b"|");
    hasher.update(micro_commit_batch_size.to_le_bytes());
    hasher.update(b"|");
    hasher.update(target_docs_per_sec.to_le_bytes());
    hasher.update(b"|");
    hasher.update(last_committed_lsn.to_le_bytes());
    hasher.update(b"|");
    hasher.update(total_ingested_docs.to_le_bytes());
    hasher.update(b"|");
    hasher.update([u8::from(auto_chunking_enabled)]);
    hasher.update(b"|");
    hasher.update(version.to_le_bytes());
    hex::encode(hasher.finalize())
}

fn compute_batch_sha256(tenant_id: &str, pipeline_id: &str, events: &[CdcBatchEvent]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(SCHEMA_VERSION.as_bytes());
    hasher.update(b"|");
    hasher.update(tenant_id.as_bytes());
    hasher.update(b"|");
    hasher.update(pipeline_id.as_bytes());
    for ev in events {
        hasher.update(b"|");
        hasher.update(ev.lsn.to_le_bytes());
        hasher.update(b":");
        hasher.update(ev.op.as_bytes());
        hasher.update(b":");
        hasher.update(ev.doc_id.as_bytes());
        hasher.update(b":");
        hasher.update(ev.payload_bytes.to_le_bytes());
    }
    hex::encode(hasher.finalize())
}

fn build_event(
    tenant_id: &str,
    pipeline_id: &str,
    action: &str,
    time_ms: u64,
    data: serde_json::Value,
) -> CloudEventEnvelope {
    CloudEventEnvelope {
        id: Uuid::new_v4().to_string(),
        source: format!("/tenants/{tenant_id}/cdc-pipelines/{pipeline_id}"),
        specversion: "1.0".to_string(),
        event_type: EVENT_TYPE.to_string(),
        subject: pipeline_id.to_string(),
        tenant_id: tenant_id.to_string(),
        time_ms,
        action: action.to_string(),
        schema_version: SCHEMA_VERSION.to_string(),
        data,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn sample_input(name: &str, source_kind: &str) -> CreateCdcPipelineInput {
        CreateCdcPipelineInput {
            id: None,
            pipeline_name: name.to_string(),
            source_kind: source_kind.to_string(),
            mtls_enabled: true,
            micro_commit_batch_size: 2,
            target_docs_per_sec: 60_000,
            auto_chunking_enabled: true,
        }
    }

    fn make_events(lsns: &[u64]) -> Vec<CdcBatchEvent> {
        lsns.iter()
            .map(|&lsn| CdcBatchEvent {
                lsn,
                op: "UPSERT".to_string(),
                doc_id: format!("doc-{lsn}"),
                payload_bytes: 512,
            })
            .collect()
    }

    #[test]
    fn test_crud_and_reopen_persistence() {
        let dir = tempdir().unwrap();
        let created_id = {
            let store = CdcStreamingStore::open(dir.path()).unwrap();
            let (rec, is_new) = store
                .create_pipeline("tenant-a", None, sample_input("pg-main", "POSTGRES_CDC"))
                .unwrap();
            assert!(is_new);
            assert_eq!(rec.version, 1);
            assert_eq!(rec.last_committed_lsn, 0);
            assert_eq!(rec.pipeline_digest_sha256.len(), 64);

            let fetched = store.get_pipeline("tenant-a", &rec.id).unwrap();
            assert_eq!(fetched, rec);

            let updated = store
                .update_pipeline(
                    "tenant-a",
                    &rec.id,
                    UpdateCdcPipelineInput {
                        expected_version: 1,
                        pipeline_name: Some("pg-primary".to_string()),
                        micro_commit_batch_size: Some(500),
                        target_docs_per_sec: Some(75_000),
                        auto_chunking_enabled: Some(false),
                    },
                )
                .unwrap();
            assert_eq!(updated.version, 2);
            assert_eq!(updated.pipeline_name, "pg-primary");
            assert_eq!(updated.micro_commit_batch_size, 500);
            assert_eq!(updated.target_docs_per_sec, 75_000);
            assert!(!updated.auto_chunking_enabled);
            rec.id
        };

        let reopened = CdcStreamingStore::open(dir.path()).unwrap();
        let persisted = reopened.get_pipeline("tenant-a", &created_id).unwrap();
        assert_eq!(persisted.version, 2);
        assert_eq!(persisted.pipeline_name, "pg-primary");
        assert_eq!(reopened.list_pipelines("tenant-a").unwrap().len(), 1);
    }

    #[test]
    fn test_mtls_validation_rejects_disabled() {
        let dir = tempdir().unwrap();
        let store = CdcStreamingStore::open(dir.path()).unwrap();
        let mut input = sample_input("insecure-pipe", "KAFKA");
        input.mtls_enabled = false;
        let err = store.create_pipeline("tenant-a", None, input).unwrap_err();
        assert!(matches!(err, CdcStreamingError::Validation(_)));
    }

    #[test]
    fn test_source_kind_and_batch_size_validation() {
        let dir = tempdir().unwrap();
        let store = CdcStreamingStore::open(dir.path()).unwrap();

        let err_kind = store
            .create_pipeline("tenant-a", None, sample_input("bad", "MYSQL_LEGACY"))
            .unwrap_err();
        assert!(matches!(err_kind, CdcStreamingError::Validation(_)));

        let mut bad_zero = sample_input("zero-batch", "GRPC_STREAM");
        bad_zero.micro_commit_batch_size = 0;
        assert!(matches!(
            store.create_pipeline("tenant-a", None, bad_zero),
            Err(CdcStreamingError::Validation(_))
        ));

        let mut bad_huge = sample_input("huge-batch", "R03_BUS");
        bad_huge.micro_commit_batch_size = 100_001;
        assert!(matches!(
            store.create_pipeline("tenant-a", None, bad_huge),
            Err(CdcStreamingError::Validation(_))
        ));
    }

    #[test]
    fn test_monotonic_lsn_enforcement_rejects_replay_and_out_of_order() {
        let dir = tempdir().unwrap();
        let store = CdcStreamingStore::open(dir.path()).unwrap();
        let (rec, _) = store
            .create_pipeline("tenant-a", None, sample_input("lsn-pipe", "POSTGRES_CDC"))
            .unwrap();

        let res = store
            .ingest_micro_batch(
                "tenant-a",
                &rec.id,
                IngestMicroBatchInput { events: make_events(&[10, 20, 30]), duration_ms: 10 },
            )
            .unwrap();
        assert_eq!(res.new_lsn, 30);

        // Replay of already-committed LSN
        let replay_err = store
            .ingest_micro_batch(
                "tenant-a",
                &rec.id,
                IngestMicroBatchInput { events: make_events(&[30, 31]), duration_ms: 5 },
            )
            .unwrap_err();
        assert!(matches!(replay_err, CdcStreamingError::Conflict(_)));

        // Out-of-order within the same batch
        let ooo_err = store
            .ingest_micro_batch(
                "tenant-a",
                &rec.id,
                IngestMicroBatchInput { events: make_events(&[40, 35]), duration_ms: 5 },
            )
            .unwrap_err();
        assert!(matches!(ooo_err, CdcStreamingError::Conflict(_)));

        // State must remain unchanged after conflicts
        let after = store.get_pipeline("tenant-a", &rec.id).unwrap();
        assert_eq!(after.last_committed_lsn, 30);
        assert_eq!(after.total_ingested_docs, 3);
    }

    #[test]
    fn test_micro_commit_coalescing_math_and_50k_sla() {
        let dir = tempdir().unwrap();
        let store = CdcStreamingStore::open(dir.path()).unwrap();
        let mut input = sample_input("sla-pipe", "GRPC_STREAM");
        input.micro_commit_batch_size = 2;
        let (rec, _) = store.create_pipeline("tenant-a", None, input).unwrap();

        // 5 events with batch size 2 => ceil(5 / 2) = 3 micro-commits
        let res = store
            .ingest_micro_batch(
                "tenant-a",
                &rec.id,
                IngestMicroBatchInput { events: make_events(&[1, 2, 3, 4, 5]), duration_ms: 100 },
            )
            .unwrap();
        assert_eq!(res.committed_count, 5);
        assert_eq!(res.micro_commits_flushed, 3);
        assert_eq!(res.achieved_docs_per_sec, 50);
        assert!(!res.sla_50k_met);
        assert_eq!(res.batch_sha256.len(), 64);

        // 100 events in 1 ms => 100_000 docs/sec => SLA met
        let fast_lsns: Vec<u64> = (6..=105).collect();
        let fast_res = store
            .ingest_micro_batch(
                "tenant-a",
                &rec.id,
                IngestMicroBatchInput { events: make_events(&fast_lsns), duration_ms: 1 },
            )
            .unwrap();
        assert_eq!(fast_res.committed_count, 100);
        assert_eq!(fast_res.micro_commits_flushed, 50);
        assert_eq!(fast_res.achieved_docs_per_sec, 100_000);
        assert!(fast_res.sla_50k_met);
        assert_ne!(fast_res.batch_sha256, res.batch_sha256);
    }

    #[test]
    fn test_idempotency_replay_returns_existing_record() {
        let dir = tempdir().unwrap();
        let store = CdcStreamingStore::open(dir.path()).unwrap();

        let (first, created_first) = store
            .create_pipeline("tenant-a", Some("idem-key-1"), sample_input("kafka-pipe", "KAFKA"))
            .unwrap();
        assert!(created_first);

        let (second, created_second) = store
            .create_pipeline(
                "tenant-a",
                Some("idem-key-1"),
                sample_input("kafka-pipe-other", "KAFKA"),
            )
            .unwrap();
        assert!(!created_second);
        assert_eq!(first, second);
        assert_eq!(store.list_pipelines("tenant-a").unwrap().len(), 1);
    }

    #[test]
    fn test_optimistic_lock_conflict() {
        let dir = tempdir().unwrap();
        let store = CdcStreamingStore::open(dir.path()).unwrap();
        let (rec, _) =
            store.create_pipeline("tenant-a", None, sample_input("opt-pipe", "R03_BUS")).unwrap();

        let updated = store
            .update_pipeline(
                "tenant-a",
                &rec.id,
                UpdateCdcPipelineInput {
                    expected_version: 1,
                    pipeline_name: Some("opt-pipe-v2".to_string()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(updated.version, 2);

        let stale_err = store
            .update_pipeline(
                "tenant-a",
                &rec.id,
                UpdateCdcPipelineInput {
                    expected_version: 1,
                    pipeline_name: Some("stale".to_string()),
                    ..Default::default()
                },
            )
            .unwrap_err();
        assert!(matches!(stale_err, CdcStreamingError::Conflict(_)));
    }

    #[test]
    fn test_cross_tenant_isolation() {
        let dir = tempdir().unwrap();
        let store = CdcStreamingStore::open(dir.path()).unwrap();

        let (rec_a, _) = store
            .create_pipeline("tenant-a", Some("shared-key"), sample_input("pipe-a", "POSTGRES_CDC"))
            .unwrap();
        let (rec_b, created_b) = store
            .create_pipeline("tenant-b", Some("shared-key"), sample_input("pipe-b", "KAFKA"))
            .unwrap();
        assert!(created_b);
        assert_ne!(rec_a.id, rec_b.id);

        assert!(matches!(
            store.get_pipeline("tenant-b", &rec_a.id),
            Err(CdcStreamingError::NotFound(_))
        ));
        assert_eq!(store.list_pipelines("tenant-a").unwrap().len(), 1);
        assert_eq!(store.list_pipelines("tenant-b").unwrap().len(), 1);
        assert_eq!(store.list_events("tenant-a").unwrap().len(), 1);
        assert_eq!(store.list_events("tenant-b").unwrap().len(), 1);
    }

    #[test]
    fn test_delete_cascades_idempotency_and_preserves_cloudevents() {
        let dir = tempdir().unwrap();
        let store = CdcStreamingStore::open(dir.path()).unwrap();

        let (rec, created) = store
            .create_pipeline("tenant-a", Some("del-key"), sample_input("temp-pipe", "KAFKA"))
            .unwrap();
        assert!(created);

        store.delete_pipeline("tenant-a", &rec.id).unwrap();
        assert!(matches!(
            store.get_pipeline("tenant-a", &rec.id),
            Err(CdcStreamingError::NotFound(_))
        ));

        // CloudEvents survive deletion (created + deleted)
        let events = store.list_events("tenant-a").unwrap();
        assert_eq!(events.len(), 2);
        assert!(events.iter().any(|e| e.action == "pipeline.created"));
        assert!(events.iter().any(|e| e.action == "pipeline.deleted"));
        assert!(events.iter().all(|e| e.event_type == EVENT_TYPE));
        assert!(events.iter().all(|e| e.schema_version == SCHEMA_VERSION));

        // Idempotency key was cascaded, so reusing it creates a brand new record
        let (recreated, is_new) = store
            .create_pipeline("tenant-a", Some("del-key"), sample_input("temp-pipe-2", "KAFKA"))
            .unwrap();
        assert!(is_new);
        assert_ne!(recreated.id, rec.id);
    }

    #[test]
    fn test_degraded_mode_flag_and_ingest_reporting() {
        let dir = tempdir().unwrap();
        let store = CdcStreamingStore::open(dir.path()).unwrap();
        assert!(!store.is_degraded().unwrap());

        let (rec, _) = store
            .create_pipeline("tenant-a", None, sample_input("deg-pipe", "GRPC_STREAM"))
            .unwrap();

        let state = store.set_degraded_mode(true, Some("downstream lag".to_string())).unwrap();
        assert!(state.degraded);
        assert_eq!(state.reason.as_deref(), Some("downstream lag"));
        assert!(store.is_degraded().unwrap());

        let res = store
            .ingest_micro_batch(
                "tenant-a",
                &rec.id,
                IngestMicroBatchInput { events: make_events(&[1, 2]), duration_ms: 10 },
            )
            .unwrap();
        assert!(res.degraded_mode);

        store.set_degraded_mode(false, None).unwrap();
        assert!(!store.is_degraded().unwrap());
    }

    #[test]
    fn test_empty_batch_rejected() {
        let dir = tempdir().unwrap();
        let store = CdcStreamingStore::open(dir.path()).unwrap();
        let (rec, _) =
            store.create_pipeline("tenant-a", None, sample_input("empty-pipe", "R03_BUS")).unwrap();

        let err = store
            .ingest_micro_batch(
                "tenant-a",
                &rec.id,
                IngestMicroBatchInput { events: Vec::new(), duration_ms: 1 },
            )
            .unwrap_err();
        assert!(matches!(err, CdcStreamingError::Validation(_)));
    }
}
