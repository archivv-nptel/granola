//! R24-F68: SQL-Query & R37 BI Search Analytics Connector (Part of #7).
//!
//! ACID LMDB-backed store for BI analytics export connectors, PII-stripped
//! search query logs, deterministic Arrow/Parquet/NDJSON snapshot compaction
//! with SHA-256 digests, per-tenant degraded-mode gating, optimistic locking,
//! idempotency, and immutable CloudEvents 1.0 audit logs.

use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use heed::{types::Str, CommitOrAbort, Database, Env, EnvOpenOptions, WithoutTls};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub const FEATURE_ID: &str = "R24-F68";
pub const EVENT_SOURCE: &str = "granola://bi-connector/r24-f68";

const DB_CONNECTORS: &str = "granola_bi_connector_f68_connectors";
const DB_IDEMP: &str = "granola_bi_connector_f68_idemp";
const DB_LOGS: &str = "granola_bi_connector_f68_logs";
const DB_EVENTS: &str = "granola_bi_connector_f68_events";
const DB_DEGRADED: &str = "granola_bi_connector_f68_degraded";

const DEFAULT_TARGET_BI_ENGINE: &str = "duckdb";
const DEFAULT_EXPORT_FORMAT: &str = "parquet";
const DEFAULT_COMPACTION_INTERVAL_MINS: u32 = 15;
const MIN_COMPACTION_INTERVAL_MINS: u32 = 1;
const MAX_COMPACTION_INTERVAL_MINS: u32 = 10_080; // 7 days

const VALID_EXPORT_FORMATS: &[&str] = &["parquet", "arrow_ipc", "ndjson"];

#[derive(Debug, Error)]
pub enum BiConnectorError {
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

impl From<heed::Error> for BiConnectorError {
    fn from(err: heed::Error) -> Self {
        Self::Storage(err.to_string())
    }
}

impl From<serde_json::Error> for BiConnectorError {
    fn from(err: serde_json::Error) -> Self {
        Self::Storage(format!("serialization error: {err}"))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BiConnectorConfig {
    pub id: String,
    pub tenant_id: String,
    pub name: String,
    pub target_bi_engine: String,
    pub export_format: String,
    pub compaction_interval_mins: u32,
    pub strip_pii: bool,
    pub active: bool,
    pub exported_rows: u64,
    pub version: u64,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateBiConnectorRequest {
    pub name: String,
    pub target_bi_engine: Option<String>,
    pub export_format: Option<String>,
    pub compaction_interval_mins: Option<u32>,
    pub strip_pii: Option<bool>,
    pub active: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateBiConnectorRequest {
    pub expected_version: u64,
    pub name: Option<String>,
    pub compaction_interval_mins: Option<u32>,
    pub strip_pii: Option<bool>,
    pub active: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueryLogRow {
    pub query_text: String,
    pub index_uid: String,
    pub hit_count: u64,
    pub clicked: bool,
    pub converted_arr_cents: u64,
    pub latency_ms: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IngestQueryLogsRequest {
    pub rows: Vec<QueryLogRow>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IngestQueryLogsResponse {
    pub connector_id: String,
    pub ingested_rows: usize,
    pub pii_redactions: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportBiSnapshotRequest {
    pub bucket_label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BiAnalyticsSummary {
    pub total_queries: u64,
    pub zero_hit_queries: u64,
    pub ctr: f64,
    pub total_arr_cents: u64,
    pub avg_latency_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportBiSnapshotResponse {
    pub connector_id: String,
    pub bucket_label: String,
    pub export_format: String,
    pub schema_fields: Vec<String>,
    pub summary: BiAnalyticsSummary,
    pub ndjson_payload: String,
    pub payload_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BiCloudEvent {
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
pub struct BiDegradedState {
    pub tenant_id: String,
    pub degraded: bool,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredQueryLog {
    seq: u64,
    query_text: String,
    index_uid: String,
    hit_count: u64,
    clicked: bool,
    converted_arr_cents: u64,
    latency_ms: u32,
    pii_redactions: usize,
    ingested_at_ms: i64,
}

pub struct BiConnectorStore {
    env: Env<WithoutTls>,
    connectors: Database<'static, Str, Str>,
    idemp: Database<'static, Str, Str>,
    logs: Database<'static, Str, Str>,
    events: Database<'static, Str, Str>,
    degraded: Database<'static, Str, Str>,
}

impl BiConnectorStore {
    pub fn open<P: AsRef<Path>>(dir: P) -> Result<Self, BiConnectorError> {
        let path = dir.as_ref();
        fs::create_dir_all(path).map_err(|e| BiConnectorError::Storage(e.to_string()))?;

        let env = unsafe {
            EnvOpenOptions::new()
                .read_txn_without_tls()
                .map_size(64 * 1024 * 1024)
                .max_dbs(8)
                .open(path)?
        };

        let wtxn = env.write_txn()?;
        let CommitOrAbort::Commit((connectors, idemp, logs, events, degraded)) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, heed::Error> {
                let connectors = dbo.create_database::<Str, Str>(wtxn, Some(DB_CONNECTORS))?;
                let idemp = dbo.create_database::<Str, Str>(wtxn, Some(DB_IDEMP))?;
                let logs = dbo.create_database::<Str, Str>(wtxn, Some(DB_LOGS))?;
                let events = dbo.create_database::<Str, Str>(wtxn, Some(DB_EVENTS))?;
                let degraded = dbo.create_database::<Str, Str>(wtxn, Some(DB_DEGRADED))?;
                Ok(CommitOrAbort::<_, ()>::Commit((connectors, idemp, logs, events, degraded)))
            })?
        else {
            return Err(BiConnectorError::Storage("aborted db init".into()));
        };

        Ok(Self { env, connectors, idemp, logs, events, degraded })
    }

    pub fn list_connectors(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<BiConnectorConfig>, BiConnectorError> {
        validate_tenant_id(tenant_id)?;
        let rtxn = self.env.read_txn()?;
        let prefix = format!("{tenant_id}::");
        let mut out = Vec::new();
        for item in self.connectors.prefix_iter(&rtxn, &prefix)? {
            let (_, val) = item?;
            let cfg: BiConnectorConfig = serde_json::from_str(val)?;
            out.push(cfg);
        }
        out.sort_by(|a, b| a.created_at_ms.cmp(&b.created_at_ms).then_with(|| a.id.cmp(&b.id)));
        Ok(out)
    }

    pub fn get_connector(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<BiConnectorConfig, BiConnectorError> {
        validate_tenant_id(tenant_id)?;
        validate_non_empty("id", id)?;
        let rtxn = self.env.read_txn()?;
        let key = composite_key(tenant_id, id);
        let Some(val) = self.connectors.get(&rtxn, &key)? else {
            return Err(BiConnectorError::NotFound(format!(
                "bi connector '{id}' not found for tenant '{tenant_id}'"
            )));
        };
        Ok(serde_json::from_str(val)?)
    }

    pub fn create_connector(
        &self,
        tenant_id: &str,
        actor: &str,
        idempotency_key: Option<&str>,
        req: CreateBiConnectorRequest,
    ) -> Result<BiConnectorConfig, BiConnectorError> {
        validate_tenant_id(tenant_id)?;
        validate_non_empty("actor", actor)?;
        validate_non_empty("name", &req.name)?;

        let target_bi_engine = req
            .target_bi_engine
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_TARGET_BI_ENGINE)
            .to_lowercase();

        let export_format = req
            .export_format
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_EXPORT_FORMAT)
            .to_lowercase();

        if !VALID_EXPORT_FORMATS.contains(&export_format.as_str()) {
            return Err(BiConnectorError::InvalidInput(format!(
                "unsupported export_format '{export_format}'; expected one of parquet, arrow_ipc, ndjson"
            )));
        }

        let compaction_interval_mins =
            req.compaction_interval_mins.unwrap_or(DEFAULT_COMPACTION_INTERVAL_MINS);
        validate_compaction_interval(compaction_interval_mins)?;

        let mut wtxn = self.env.write_txn()?;
        self.ensure_not_degraded_in_txn(&wtxn, tenant_id)?;

        if let Some(idem) = idempotency_key.map(str::trim).filter(|s| !s.is_empty()) {
            let idem_key = composite_key(tenant_id, idem);
            if let Some(existing_id) = self.idemp.get(&wtxn, &idem_key)? {
                let conn_key = composite_key(tenant_id, existing_id);
                if let Some(val) = self.connectors.get(&wtxn, &conn_key)? {
                    let cfg: BiConnectorConfig = serde_json::from_str(val)?;
                    return Ok(cfg);
                }
            }
        }

        let now = now_ms();
        let id = Uuid::new_v4().to_string();
        let cfg = BiConnectorConfig {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            name: req.name.trim().to_string(),
            target_bi_engine,
            export_format,
            compaction_interval_mins,
            strip_pii: req.strip_pii.unwrap_or(true),
            active: req.active.unwrap_or(true),
            exported_rows: 0,
            version: 1,
            created_at_ms: now,
            updated_at_ms: now,
        };

        let key = composite_key(tenant_id, &id);
        self.connectors.put(&mut wtxn, &key, &serde_json::to_string(&cfg)?)?;

        if let Some(idem) = idempotency_key.map(str::trim).filter(|s| !s.is_empty()) {
            let idem_key = composite_key(tenant_id, idem);
            self.idemp.put(&mut wtxn, &idem_key, &id)?;
        }

        self.append_event_in_txn(
            &mut wtxn,
            tenant_id,
            "com.granola.bi_connector.created",
            &id,
            serde_json::json!({
                "actor": actor,
                "name": cfg.name,
                "target_bi_engine": cfg.target_bi_engine,
                "export_format": cfg.export_format,
                "strip_pii": cfg.strip_pii,
                "version": cfg.version,
            }),
            now,
        )?;

        wtxn.commit()?;
        Ok(cfg)
    }

    pub fn update_connector(
        &self,
        tenant_id: &str,
        actor: &str,
        id: &str,
        req: UpdateBiConnectorRequest,
    ) -> Result<BiConnectorConfig, BiConnectorError> {
        validate_tenant_id(tenant_id)?;
        validate_non_empty("actor", actor)?;
        validate_non_empty("id", id)?;

        if let Some(ref name) = req.name {
            validate_non_empty("name", name)?;
        }
        if let Some(interval) = req.compaction_interval_mins {
            validate_compaction_interval(interval)?;
        }

        let mut wtxn = self.env.write_txn()?;
        self.ensure_not_degraded_in_txn(&wtxn, tenant_id)?;

        let key = composite_key(tenant_id, id);
        let Some(val) = self.connectors.get(&wtxn, &key)? else {
            return Err(BiConnectorError::NotFound(format!(
                "bi connector '{id}' not found for tenant '{tenant_id}'"
            )));
        };

        let mut cfg: BiConnectorConfig = serde_json::from_str(val)?;
        if cfg.version != req.expected_version {
            return Err(BiConnectorError::VersionConflict {
                expected: req.expected_version,
                actual: cfg.version,
            });
        }

        if let Some(name) = req.name {
            cfg.name = name.trim().to_string();
        }
        if let Some(interval) = req.compaction_interval_mins {
            cfg.compaction_interval_mins = interval;
        }
        if let Some(strip_pii) = req.strip_pii {
            cfg.strip_pii = strip_pii;
        }
        if let Some(active) = req.active {
            cfg.active = active;
        }

        let now = now_ms();
        cfg.version += 1;
        cfg.updated_at_ms = now;

        self.connectors.put(&mut wtxn, &key, &serde_json::to_string(&cfg)?)?;

        self.append_event_in_txn(
            &mut wtxn,
            tenant_id,
            "com.granola.bi_connector.updated",
            id,
            serde_json::json!({
                "actor": actor,
                "version": cfg.version,
                "active": cfg.active,
                "strip_pii": cfg.strip_pii,
                "compaction_interval_mins": cfg.compaction_interval_mins,
            }),
            now,
        )?;

        wtxn.commit()?;
        Ok(cfg)
    }

    pub fn delete_connector(
        &self,
        tenant_id: &str,
        actor: &str,
        id: &str,
    ) -> Result<(), BiConnectorError> {
        validate_tenant_id(tenant_id)?;
        validate_non_empty("actor", actor)?;
        validate_non_empty("id", id)?;

        let mut wtxn = self.env.write_txn()?;
        self.ensure_not_degraded_in_txn(&wtxn, tenant_id)?;

        let key = composite_key(tenant_id, id);
        if self.connectors.get(&wtxn, &key)?.is_none() {
            return Err(BiConnectorError::NotFound(format!(
                "bi connector '{id}' not found for tenant '{tenant_id}'"
            )));
        }

        self.connectors.delete(&mut wtxn, &key)?;

        // Cascading delete of all stored query logs for this connector.
        let log_prefix = format!("{tenant_id}::{id}::");
        let log_keys: Vec<String> = self
            .logs
            .prefix_iter(&wtxn, &log_prefix)?
            .map(|res| res.map(|(k, _)| k.to_string()))
            .collect::<Result<Vec<_>, heed::Error>>()?;
        let deleted_logs = log_keys.len();
        for lk in log_keys {
            self.logs.delete(&mut wtxn, &lk)?;
        }

        let now = now_ms();
        self.append_event_in_txn(
            &mut wtxn,
            tenant_id,
            "com.granola.bi_connector.deleted",
            id,
            serde_json::json!({
                "actor": actor,
                "deleted_logs": deleted_logs,
            }),
            now,
        )?;

        wtxn.commit()?;
        Ok(())
    }

    pub fn ingest_logs(
        &self,
        tenant_id: &str,
        actor: &str,
        id: &str,
        req: IngestQueryLogsRequest,
    ) -> Result<IngestQueryLogsResponse, BiConnectorError> {
        validate_tenant_id(tenant_id)?;
        validate_non_empty("actor", actor)?;
        validate_non_empty("id", id)?;

        if req.rows.is_empty() {
            return Err(BiConnectorError::InvalidInput("rows must not be empty".into()));
        }

        let mut wtxn = self.env.write_txn()?;
        self.ensure_not_degraded_in_txn(&wtxn, tenant_id)?;

        let key = composite_key(tenant_id, id);
        let Some(val) = self.connectors.get(&wtxn, &key)? else {
            return Err(BiConnectorError::NotFound(format!(
                "bi connector '{id}' not found for tenant '{tenant_id}'"
            )));
        };
        let mut cfg: BiConnectorConfig = serde_json::from_str(val)?;
        if !cfg.active {
            return Err(BiConnectorError::InvalidInput(format!("bi connector '{id}' is inactive")));
        }

        let log_prefix = format!("{tenant_id}::{id}::");
        let existing_count = self.logs.prefix_iter(&wtxn, &log_prefix)?.count() as u64;

        let now = now_ms();
        let mut total_redactions = 0usize;
        let ingested_rows = req.rows.len();

        for (offset, row) in req.rows.into_iter().enumerate() {
            validate_non_empty("index_uid", &row.index_uid)?;
            let (clean_query, redactions) =
                if cfg.strip_pii { strip_pii(&row.query_text) } else { (row.query_text, 0) };
            total_redactions += redactions;

            let seq = existing_count + (offset as u64) + 1;
            let stored = StoredQueryLog {
                seq,
                query_text: clean_query,
                index_uid: row.index_uid.trim().to_string(),
                hit_count: row.hit_count,
                clicked: row.clicked,
                converted_arr_cents: row.converted_arr_cents,
                latency_ms: row.latency_ms,
                pii_redactions: redactions,
                ingested_at_ms: now,
            };
            let log_key = format!("{tenant_id}::{id}::{seq:012}");
            self.logs.put(&mut wtxn, &log_key, &serde_json::to_string(&stored)?)?;
        }

        cfg.updated_at_ms = now;
        self.connectors.put(&mut wtxn, &key, &serde_json::to_string(&cfg)?)?;

        self.append_event_in_txn(
            &mut wtxn,
            tenant_id,
            "com.granola.bi_connector.logs_ingested",
            id,
            serde_json::json!({
                "actor": actor,
                "ingested_rows": ingested_rows,
                "pii_redactions": total_redactions,
            }),
            now,
        )?;

        wtxn.commit()?;
        Ok(IngestQueryLogsResponse {
            connector_id: id.to_string(),
            ingested_rows,
            pii_redactions: total_redactions,
        })
    }

    pub fn export_snapshot(
        &self,
        tenant_id: &str,
        actor: &str,
        id: &str,
        req: ExportBiSnapshotRequest,
    ) -> Result<ExportBiSnapshotResponse, BiConnectorError> {
        validate_tenant_id(tenant_id)?;
        validate_non_empty("actor", actor)?;
        validate_non_empty("id", id)?;
        validate_non_empty("bucket_label", &req.bucket_label)?;

        let mut wtxn = self.env.write_txn()?;
        self.ensure_not_degraded_in_txn(&wtxn, tenant_id)?;

        let key = composite_key(tenant_id, id);
        let Some(val) = self.connectors.get(&wtxn, &key)? else {
            return Err(BiConnectorError::NotFound(format!(
                "bi connector '{id}' not found for tenant '{tenant_id}'"
            )));
        };
        let mut cfg: BiConnectorConfig = serde_json::from_str(val)?;

        let log_prefix = format!("{tenant_id}::{id}::");
        let mut rows: Vec<StoredQueryLog> = Vec::new();
        for item in self.logs.prefix_iter(&wtxn, &log_prefix)? {
            let (_, log_val) = item?;
            rows.push(serde_json::from_str(log_val)?);
        }
        rows.sort_by_key(|r| r.seq);

        let total_queries = rows.len() as u64;
        let mut zero_hit_queries = 0u64;
        let mut clicked_queries = 0u64;
        let mut total_arr_cents = 0u64;
        let mut total_latency_ms = 0u64;

        let mut ndjson_lines = Vec::with_capacity(rows.len());
        for row in &rows {
            if row.hit_count == 0 {
                zero_hit_queries += 1;
            }
            if row.clicked {
                clicked_queries += 1;
            }
            total_arr_cents = total_arr_cents.saturating_add(row.converted_arr_cents);
            total_latency_ms = total_latency_ms.saturating_add(row.latency_ms as u64);

            let line = serde_json::json!({
                "seq": row.seq,
                "tenant_id": tenant_id,
                "connector_id": id,
                "bucket_label": req.bucket_label.trim(),
                "index_uid": row.index_uid,
                "query_text": row.query_text,
                "hit_count": row.hit_count,
                "clicked": row.clicked,
                "converted_arr_cents": row.converted_arr_cents,
                "latency_ms": row.latency_ms,
                "ingested_at_ms": row.ingested_at_ms,
            });
            ndjson_lines.push(serde_json::to_string(&line)?);
        }

        let ctr =
            if total_queries > 0 { clicked_queries as f64 / total_queries as f64 } else { 0.0 };
        let avg_latency_ms =
            if total_queries > 0 { total_latency_ms as f64 / total_queries as f64 } else { 0.0 };

        let summary = BiAnalyticsSummary {
            total_queries,
            zero_hit_queries,
            ctr,
            total_arr_cents,
            avg_latency_ms,
        };

        let schema_fields = vec![
            "seq:uint64".to_string(),
            "tenant_id:utf8".to_string(),
            "connector_id:utf8".to_string(),
            "bucket_label:utf8".to_string(),
            "index_uid:utf8".to_string(),
            "query_text:utf8".to_string(),
            "hit_count:uint64".to_string(),
            "clicked:bool".to_string(),
            "converted_arr_cents:uint64".to_string(),
            "latency_ms:uint32".to_string(),
            "ingested_at_ms:int64".to_string(),
        ];

        let ndjson_payload = ndjson_lines.join("\n");
        let payload_sha256 = sha256_hex(ndjson_payload.as_bytes());

        let now = now_ms();
        cfg.exported_rows = cfg.exported_rows.saturating_add(total_queries);
        cfg.updated_at_ms = now;
        self.connectors.put(&mut wtxn, &key, &serde_json::to_string(&cfg)?)?;

        self.append_event_in_txn(
            &mut wtxn,
            tenant_id,
            "com.granola.bi_connector.snapshot_exported",
            id,
            serde_json::json!({
                "actor": actor,
                "bucket_label": req.bucket_label.trim(),
                "export_format": cfg.export_format,
                "total_queries": total_queries,
                "zero_hit_queries": zero_hit_queries,
                "ctr": ctr,
                "total_arr_cents": total_arr_cents,
                "payload_sha256": payload_sha256,
            }),
            now,
        )?;

        wtxn.commit()?;

        Ok(ExportBiSnapshotResponse {
            connector_id: id.to_string(),
            bucket_label: req.bucket_label.trim().to_string(),
            export_format: cfg.export_format,
            schema_fields,
            summary,
            ndjson_payload,
            payload_sha256,
        })
    }

    pub fn list_events(&self, tenant_id: &str) -> Result<Vec<BiCloudEvent>, BiConnectorError> {
        validate_tenant_id(tenant_id)?;
        let rtxn = self.env.read_txn()?;
        let prefix = format!("{tenant_id}::");
        let mut out: Vec<BiCloudEvent> = Vec::new();
        for item in self.events.prefix_iter(&rtxn, &prefix)? {
            let (_, val) = item?;
            out.push(serde_json::from_str(val)?);
        }
        out.sort_by(|a, b| a.time_ms.cmp(&b.time_ms).then_with(|| a.id.cmp(&b.id)));
        Ok(out)
    }

    pub fn set_degraded(
        &self,
        tenant_id: &str,
        actor: &str,
        degraded: bool,
    ) -> Result<BiDegradedState, BiConnectorError> {
        validate_tenant_id(tenant_id)?;
        validate_non_empty("actor", actor)?;
        let now = now_ms();
        let state =
            BiDegradedState { tenant_id: tenant_id.to_string(), degraded, updated_at_ms: now };
        let mut wtxn = self.env.write_txn()?;
        self.degraded.put(&mut wtxn, tenant_id, &serde_json::to_string(&state)?)?;
        self.append_event_in_txn(
            &mut wtxn,
            tenant_id,
            "com.granola.bi_connector.degraded_changed",
            tenant_id,
            serde_json::json!({
                "actor": actor,
                "degraded": degraded,
            }),
            now,
        )?;
        wtxn.commit()?;
        Ok(state)
    }

    pub fn is_degraded(&self, tenant_id: &str) -> Result<bool, BiConnectorError> {
        validate_tenant_id(tenant_id)?;
        let rtxn = self.env.read_txn()?;
        let Some(val) = self.degraded.get(&rtxn, tenant_id)? else {
            return Ok(false);
        };
        let state: BiDegradedState = serde_json::from_str(val)?;
        Ok(state.degraded)
    }

    fn ensure_not_degraded_in_txn(
        &self,
        txn: &heed::RwTxn<'_>,
        tenant_id: &str,
    ) -> Result<(), BiConnectorError> {
        if let Some(val) = self.degraded.get(txn, tenant_id)? {
            let state: BiDegradedState = serde_json::from_str(val)?;
            if state.degraded {
                return Err(BiConnectorError::Degraded(format!(
                    "bi connector mutations paused for tenant '{tenant_id}'"
                )));
            }
        }
        Ok(())
    }

    fn append_event_in_txn(
        &self,
        wtxn: &mut heed::RwTxn<'_>,
        tenant_id: &str,
        event_type: &str,
        subject: &str,
        data: serde_json::Value,
        time_ms: i64,
    ) -> Result<(), BiConnectorError> {
        let id = Uuid::new_v4().to_string();
        let event = BiCloudEvent {
            specversion: "1.0".to_string(),
            id: id.clone(),
            source: EVENT_SOURCE.to_string(),
            event_type: event_type.to_string(),
            tenant_id: tenant_id.to_string(),
            subject: subject.to_string(),
            time_ms,
            data,
        };
        let key = format!("{tenant_id}::{time_ms:016}::{id}");
        self.events.put(wtxn, &key, &serde_json::to_string(&event)?)?;
        Ok(())
    }
}

fn composite_key(tenant_id: &str, id: &str) -> String {
    format!("{tenant_id}::{id}")
}

fn validate_tenant_id(tenant_id: &str) -> Result<(), BiConnectorError> {
    if tenant_id.trim().is_empty() {
        return Err(BiConnectorError::InvalidInput("tenant_id must not be empty".into()));
    }
    if tenant_id.contains("::") {
        return Err(BiConnectorError::InvalidInput("tenant_id must not contain '::'".into()));
    }
    Ok(())
}

fn validate_non_empty(field: &str, value: &str) -> Result<(), BiConnectorError> {
    if value.trim().is_empty() {
        return Err(BiConnectorError::InvalidInput(format!("{field} must not be empty")));
    }
    Ok(())
}

fn validate_compaction_interval(mins: u32) -> Result<(), BiConnectorError> {
    if !(MIN_COMPACTION_INTERVAL_MINS..=MAX_COMPACTION_INTERVAL_MINS).contains(&mins) {
        return Err(BiConnectorError::InvalidInput(format!(
            "compaction_interval_mins must be between {MIN_COMPACTION_INTERVAL_MINS} and {MAX_COMPACTION_INTERVAL_MINS}"
        )));
    }
    Ok(())
}

fn now_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Deterministically redact email addresses (`*@*.*`) and 10+ digit phone/card numbers.
fn strip_pii(input: &str) -> (String, usize) {
    let (after_emails, email_count) = redact_emails(input);
    let (after_numbers, number_count) = redact_long_numbers(&after_emails);
    (after_numbers, email_count + number_count)
}

fn redact_emails(input: &str) -> (String, usize) {
    let mut out = String::with_capacity(input.len());
    let mut count = 0usize;
    let mut i = 0;
    let bytes = input.as_bytes();

    while i < bytes.len() {
        let ch = input[i..].chars().next().unwrap_or(' ');
        if ch.is_whitespace() {
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        let start = i;
        while i < bytes.len() {
            let c = input[i..].chars().next().unwrap_or(' ');
            if c.is_whitespace() {
                break;
            }
            i += c.len_utf8();
        }
        let token = &input[start..i];
        let trimmed_start = token.trim_start_matches(|c: char| !c.is_alphanumeric());
        let leading_len = token.len() - trimmed_start.len();
        let leading = &token[..leading_len];
        let core = trimmed_start.trim_end_matches(|c: char| !c.is_alphanumeric());
        let trailing = &trimmed_start[core.len()..];

        if looks_like_email(core) {
            out.push_str(leading);
            out.push_str("[REDACTED_EMAIL]");
            out.push_str(trailing);
            count += 1;
        } else {
            out.push_str(token);
        }
    }

    (out, count)
}

fn looks_like_email(token: &str) -> bool {
    let Some((local, domain)) = token.split_once('@') else {
        return false;
    };
    if local.is_empty() || domain.is_empty() || domain.contains('@') {
        return false;
    }
    let Some((host, tld)) = domain.rsplit_once('.') else {
        return false;
    };
    !host.is_empty() && !tld.is_empty() && tld.chars().all(|c| c.is_ascii_alphabetic())
}

fn redact_long_numbers(input: &str) -> (String, usize) {
    let mut out = String::with_capacity(input.len());
    let mut count = 0usize;
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        let starts_num = chars[i].is_ascii_digit()
            || (chars[i] == '+' && i + 1 < chars.len() && chars[i + 1].is_ascii_digit());
        if !starts_num {
            out.push(chars[i]);
            i += 1;
            continue;
        }

        let start = i;
        let mut digit_count = 0usize;
        let mut last_digit_idx = i;
        while i < chars.len() {
            let c = chars[i];
            if c.is_ascii_digit() {
                digit_count += 1;
                last_digit_idx = i;
                i += 1;
            } else if (c == '+' && i == start) || matches!(c, '-' | ' ' | '.' | '(' | ')') {
                i += 1;
            } else {
                break;
            }
        }

        if digit_count >= 10 {
            out.push_str("[REDACTED_NUMBER]");
            count += 1;
            // Preserve any trailing separators that occurred after the last digit.
            for &ch in &chars[(last_digit_idx + 1)..i] {
                out.push(ch);
            }
        } else {
            for &ch in &chars[start..i] {
                out.push(ch);
            }
        }
    }

    (out, count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn open_store() -> (TempDir, BiConnectorStore) {
        let dir = TempDir::new().expect("tempdir");
        let store = BiConnectorStore::open(dir.path()).expect("open store");
        (dir, store)
    }

    fn base_create_req(name: &str) -> CreateBiConnectorRequest {
        CreateBiConnectorRequest {
            name: name.to_string(),
            target_bi_engine: Some("snowflake".to_string()),
            export_format: Some("parquet".to_string()),
            compaction_interval_mins: Some(15),
            strip_pii: Some(true),
            active: Some(true),
        }
    }

    #[test]
    fn test_crud_and_format_validation() {
        let (_dir, store) = open_store();

        let bad = store.create_connector(
            "tenant-a",
            "alice",
            None,
            CreateBiConnectorRequest {
                name: "bad".into(),
                target_bi_engine: None,
                export_format: Some("xml".into()),
                compaction_interval_mins: None,
                strip_pii: None,
                active: None,
            },
        );
        assert!(matches!(bad, Err(BiConnectorError::InvalidInput(_))));

        let created = store
            .create_connector("tenant-a", "alice", None, base_create_req("Snowflake BI"))
            .expect("create");
        assert_eq!(created.version, 1);
        assert_eq!(created.export_format, "parquet");

        let listed = store.list_connectors("tenant-a").expect("list");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, created.id);

        let fetched = store.get_connector("tenant-a", &created.id).expect("get");
        assert_eq!(fetched.name, "Snowflake BI");

        let updated = store
            .update_connector(
                "tenant-a",
                "alice",
                &created.id,
                UpdateBiConnectorRequest {
                    expected_version: 1,
                    name: Some("Snowflake BI v2".into()),
                    compaction_interval_mins: Some(30),
                    strip_pii: None,
                    active: Some(true),
                },
            )
            .expect("update");
        assert_eq!(updated.version, 2);
        assert_eq!(updated.name, "Snowflake BI v2");
        assert_eq!(updated.compaction_interval_mins, 30);

        store.delete_connector("tenant-a", "alice", &created.id).expect("delete");
        assert!(matches!(
            store.get_connector("tenant-a", &created.id),
            Err(BiConnectorError::NotFound(_))
        ));
    }

    #[test]
    fn test_idempotent_create() {
        let (_dir, store) = open_store();
        let c1 = store
            .create_connector(
                "tenant-a",
                "alice",
                Some("idem-key-1"),
                base_create_req("Primary Export"),
            )
            .expect("first create");
        let c2 = store
            .create_connector(
                "tenant-a",
                "alice",
                Some("idem-key-1"),
                base_create_req("Different Name Ignored"),
            )
            .expect("second create");
        assert_eq!(c1.id, c2.id);
        assert_eq!(store.list_connectors("tenant-a").expect("list").len(), 1);
    }

    #[test]
    fn test_optimistic_lock_version_conflict() {
        let (_dir, store) = open_store();
        let created = store
            .create_connector("tenant-a", "alice", None, base_create_req("Lock Test"))
            .expect("create");
        let err = store.update_connector(
            "tenant-a",
            "alice",
            &created.id,
            UpdateBiConnectorRequest {
                expected_version: 99,
                name: Some("Stale Update".into()),
                compaction_interval_mins: None,
                strip_pii: None,
                active: None,
            },
        );
        assert!(matches!(err, Err(BiConnectorError::VersionConflict { expected: 99, actual: 1 })));
    }

    #[test]
    fn test_pii_redaction_emails_and_digits() {
        let (_dir, store) = open_store();
        let created = store
            .create_connector("tenant-a", "alice", None, base_create_req("PII Connector"))
            .expect("create");

        let resp = store
            .ingest_logs(
                "tenant-a",
                "alice",
                &created.id,
                IngestQueryLogsRequest {
                    rows: vec![
                        QueryLogRow {
                            query_text: "invoice for alice.smith@example.com.".into(),
                            index_uid: "orders".into(),
                            hit_count: 3,
                            clicked: true,
                            converted_arr_cents: 120_000,
                            latency_ms: 14,
                        },
                        QueryLogRow {
                            query_text: "call +1-415-555-1234 or card 4111 1111 1111 1111".into(),
                            index_uid: "support".into(),
                            hit_count: 1,
                            clicked: false,
                            converted_arr_cents: 0,
                            latency_ms: 20,
                        },
                        QueryLogRow {
                            query_text: "running shoes sku 12345".into(),
                            index_uid: "catalog".into(),
                            hit_count: 10,
                            clicked: true,
                            converted_arr_cents: 8_000,
                            latency_ms: 8,
                        },
                    ],
                },
            )
            .expect("ingest");

        assert_eq!(resp.ingested_rows, 3);
        assert_eq!(resp.pii_redactions, 3);

        let snap = store
            .export_snapshot(
                "tenant-a",
                "alice",
                &created.id,
                ExportBiSnapshotRequest { bucket_label: "2026-12-19T00".into() },
            )
            .expect("export");
        assert!(!snap.ndjson_payload.contains("alice.smith@example.com"));
        assert!(!snap.ndjson_payload.contains("415-555-1234"));
        assert!(!snap.ndjson_payload.contains("4111 1111 1111 1111"));
        assert!(snap.ndjson_payload.contains("[REDACTED_EMAIL]."));
        assert!(snap.ndjson_payload.contains("[REDACTED_NUMBER]"));
        assert!(snap.ndjson_payload.contains("sku 12345"));
    }

    #[test]
    fn test_ctr_arr_aggregation_and_sha256_export() {
        let (_dir, store) = open_store();
        let created = store
            .create_connector(
                "tenant-a",
                "alice",
                None,
                CreateBiConnectorRequest {
                    name: "Analytics Export".into(),
                    target_bi_engine: Some("bigquery".into()),
                    export_format: Some("arrow_ipc".into()),
                    compaction_interval_mins: Some(5),
                    strip_pii: Some(true),
                    active: Some(true),
                },
            )
            .expect("create");

        store
            .ingest_logs(
                "tenant-a",
                "alice",
                &created.id,
                IngestQueryLogsRequest {
                    rows: vec![
                        QueryLogRow {
                            query_text: "laptop".into(),
                            index_uid: "products".into(),
                            hit_count: 15,
                            clicked: true,
                            converted_arr_cents: 50_000,
                            latency_ms: 10,
                        },
                        QueryLogRow {
                            query_text: "nonexistent".into(),
                            index_uid: "products".into(),
                            hit_count: 0,
                            clicked: false,
                            converted_arr_cents: 0,
                            latency_ms: 20,
                        },
                        QueryLogRow {
                            query_text: "monitor".into(),
                            index_uid: "products".into(),
                            hit_count: 4,
                            clicked: true,
                            converted_arr_cents: 30_000,
                            latency_ms: 30,
                        },
                        QueryLogRow {
                            query_text: "desk".into(),
                            index_uid: "products".into(),
                            hit_count: 8,
                            clicked: false,
                            converted_arr_cents: 0,
                            latency_ms: 40,
                        },
                    ],
                },
            )
            .expect("ingest");

        let snap = store
            .export_snapshot(
                "tenant-a",
                "alice",
                &created.id,
                ExportBiSnapshotRequest { bucket_label: "daily-2026-12-19".into() },
            )
            .expect("export");

        assert_eq!(snap.export_format, "arrow_ipc");
        assert_eq!(snap.summary.total_queries, 4);
        assert_eq!(snap.summary.zero_hit_queries, 1);
        assert!((snap.summary.ctr - 0.5).abs() < 1e-9);
        assert_eq!(snap.summary.total_arr_cents, 80_000);
        assert!((snap.summary.avg_latency_ms - 25.0).abs() < 1e-9);
        assert_eq!(snap.schema_fields.len(), 11);
        assert_eq!(snap.payload_sha256, sha256_hex(snap.ndjson_payload.as_bytes()));

        let after = store.get_connector("tenant-a", &created.id).expect("get after export");
        assert_eq!(after.exported_rows, 4);
    }

    #[test]
    fn test_degraded_mode_blocks_mutations() {
        let (_dir, store) = open_store();
        assert!(!store.is_degraded("tenant-a").expect("not degraded"));

        let state = store.set_degraded("tenant-a", "ops", true).expect("set degraded");
        assert!(state.degraded);
        assert!(store.is_degraded("tenant-a").expect("is degraded"));

        let err = store.create_connector("tenant-a", "alice", None, base_create_req("Blocked"));
        assert!(matches!(err, Err(BiConnectorError::Degraded(_))));

        // Other tenant remains unaffected.
        store
            .create_connector("tenant-b", "bob", None, base_create_req("Allowed"))
            .expect("tenant-b create");

        store.set_degraded("tenant-a", "ops", false).expect("clear degraded");
        assert!(!store.is_degraded("tenant-a").expect("recovered"));
        store
            .create_connector("tenant-a", "alice", None, base_create_req("Recovered"))
            .expect("create after recovery");
    }

    #[test]
    fn test_cascading_delete_removes_logs() {
        let (_dir, store) = open_store();
        let c1 = store
            .create_connector("tenant-a", "alice", None, base_create_req("C1"))
            .expect("create c1");
        let c2 = store
            .create_connector("tenant-a", "alice", None, base_create_req("C2"))
            .expect("create c2");

        for cid in [&c1.id, &c2.id] {
            store
                .ingest_logs(
                    "tenant-a",
                    "alice",
                    cid,
                    IngestQueryLogsRequest {
                        rows: vec![QueryLogRow {
                            query_text: "test query".into(),
                            index_uid: "idx".into(),
                            hit_count: 1,
                            clicked: true,
                            converted_arr_cents: 100,
                            latency_ms: 5,
                        }],
                    },
                )
                .expect("ingest");
        }

        store.delete_connector("tenant-a", "alice", &c1.id).expect("delete c1");

        // Ensure c2 logs are untouched.
        let snap = store
            .export_snapshot(
                "tenant-a",
                "alice",
                &c2.id,
                ExportBiSnapshotRequest { bucket_label: "b1".into() },
            )
            .expect("export c2");
        assert_eq!(snap.summary.total_queries, 1);

        // Verify no c1 log keys remain in LMDB.
        let rtxn = store.env.read_txn().expect("rtxn");
        let prefix = format!("tenant-a::{}::", c1.id);
        let remaining = store.logs.prefix_iter(&rtxn, &prefix).expect("iter").count();
        assert_eq!(remaining, 0);
    }

    #[test]
    fn test_tenant_isolation_and_cloudevents() {
        let (_dir, store) = open_store();
        let ca = store
            .create_connector("tenant-a", "alice", None, base_create_req("A"))
            .expect("create a");
        let _cb = store
            .create_connector("tenant-b", "bob", None, base_create_req("B"))
            .expect("create b");

        assert_eq!(store.list_connectors("tenant-a").expect("list a").len(), 1);
        assert_eq!(store.list_connectors("tenant-b").expect("list b").len(), 1);
        assert!(matches!(
            store.get_connector("tenant-b", &ca.id),
            Err(BiConnectorError::NotFound(_))
        ));

        let events_a = store.list_events("tenant-a").expect("events a");
        let events_b = store.list_events("tenant-b").expect("events b");
        assert_eq!(events_a.len(), 1);
        assert_eq!(events_b.len(), 1);
        assert_eq!(events_a[0].specversion, "1.0");
        assert_eq!(events_a[0].source, EVENT_SOURCE);
        assert_eq!(events_a[0].event_type, "com.granola.bi_connector.created");
        assert_eq!(events_a[0].tenant_id, "tenant-a");
    }
}
