//! R24-F63: Semantic Chunking & R34/R43 Document Ingest Pipe (`Part of #7`).
//!
//! ACID LMDB-backed store for tenant-scoped semantic chunking pipelines with:
//! - Heading hierarchy tracking (`#`, `##`, `###`) and contextual header injection
//! - Atomic markdown table preservation (never splits mid-table)
//! - Zero-retention raw document policy (only SHA-256 digest + chunk metadata stored)
//! - Optimistic concurrency control (`expected_version`)
//! - Idempotent pipeline creation
//! - Per-tenant degraded-mode gating
//! - Immutable CloudEvents 1.0 audit logging

use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use heed::types::Str;
use heed::{CommitOrAbort, Database, Env, EnvOpenOptions, WithoutTls};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub const FEATURE_ID: &str = "R24-F63";
pub const SCHEMA_VERSION: &str = "1";
pub const EVENT_SOURCE: &str = "granola://semantic-chunker/r24-f63";

const DB_PIPELINES: &str = "granola_semantic_chunker_f63_pipelines";
const DB_CHUNKS: &str = "granola_semantic_chunker_f63_chunks";
const DB_IDEMP: &str = "granola_semantic_chunker_f63_idemp";
const DB_EVENTS: &str = "granola_semantic_chunker_f63_events";
const DB_DEGRADED: &str = "granola_semantic_chunker_f63_degraded";
const DB_META: &str = "granola_semantic_chunker_f63_meta";

const META_SCHEMA_VERSION_KEY: &str = "schema_version";

const DEFAULT_MAX_CHUNK_CHARS: usize = 1200;
const DEFAULT_OVERLAP_CHARS: usize = 120;
const MAX_ALLOWED_CHUNK_CHARS: usize = 64_000;

#[derive(Debug, Error)]
pub enum SemanticChunkerError {
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("version conflict: expected {expected}, actual {actual}")]
    VersionConflict { expected: u64, actual: u64 },
    #[error("service degraded: {0}")]
    Degraded(String),
    #[error("storage error: {0}")]
    Storage(String),
}

impl From<heed::Error> for SemanticChunkerError {
    fn from(err: heed::Error) -> Self {
        Self::Storage(err.to_string())
    }
}

impl From<serde_json::Error> for SemanticChunkerError {
    fn from(err: serde_json::Error) -> Self {
        Self::Storage(format!("serialization error: {err}"))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChunkPipelineConfig {
    pub id: String,
    pub tenant_id: String,
    pub name: String,
    pub max_chunk_chars: usize,
    pub overlap_chars: usize,
    pub preserve_tables: bool,
    pub inject_contextual_headers: bool,
    pub zero_retention_raw: bool,
    pub version: u64,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateChunkPipelineRequest {
    pub name: String,
    pub max_chunk_chars: Option<usize>,
    pub overlap_chars: Option<usize>,
    pub preserve_tables: Option<bool>,
    pub inject_contextual_headers: Option<bool>,
    pub zero_retention_raw: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateChunkPipelineRequest {
    pub expected_version: u64,
    pub name: Option<String>,
    pub max_chunk_chars: Option<usize>,
    pub overlap_chars: Option<usize>,
    pub preserve_tables: Option<bool>,
    pub inject_contextual_headers: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IngestDocumentRequest {
    pub document_title: String,
    pub source_format: String,
    pub raw_markdown: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SemanticChunk {
    pub chunk_id: String,
    pub ordinal: usize,
    pub heading_path: Vec<String>,
    pub contextual_header: String,
    pub body: String,
    pub is_table: bool,
    pub char_count: usize,
    pub est_tokens: usize,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IngestDocumentResponse {
    pub pipeline_id: String,
    pub document_sha256: String,
    pub raw_retained: bool,
    pub chunk_count: usize,
    pub tables_preserved: usize,
    pub chunks: Vec<SemanticChunk>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChunkerCloudEvent {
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
pub struct ChunkerDegradedState {
    pub tenant_id: String,
    pub degraded: bool,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedChunkRecord {
    pipeline_id: String,
    tenant_id: String,
    document_sha256: String,
    document_title: String,
    source_format: String,
    chunk: SemanticChunk,
    ingested_at_ms: i64,
}

pub struct SemanticChunkerStore {
    env: Env<WithoutTls>,
    pipelines: Database<'static, Str, Str>,
    chunks: Database<'static, Str, Str>,
    idemp: Database<'static, Str, Str>,
    events: Database<'static, Str, Str>,
    degraded: Database<'static, Str, Str>,
}

impl SemanticChunkerStore {
    pub fn open<P: AsRef<Path>>(dir: P) -> Result<Self, SemanticChunkerError> {
        let dir = dir.as_ref();
        fs::create_dir_all(dir).map_err(|e| SemanticChunkerError::Storage(e.to_string()))?;

        let env = unsafe {
            EnvOpenOptions::new()
                .read_txn_without_tls()
                .map_size(64 * 1024 * 1024)
                .max_dbs(8)
                .open(dir)?
        };

        let wtxn = env.write_txn()?;
        let CommitOrAbort::Commit((pipelines, chunks, idemp, events, degraded, meta)) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, heed::Error> {
                let pipelines = dbo.create_database::<Str, Str>(wtxn, Some(DB_PIPELINES))?;
                let chunks = dbo.create_database::<Str, Str>(wtxn, Some(DB_CHUNKS))?;
                let idemp = dbo.create_database::<Str, Str>(wtxn, Some(DB_IDEMP))?;
                let events = dbo.create_database::<Str, Str>(wtxn, Some(DB_EVENTS))?;
                let degraded = dbo.create_database::<Str, Str>(wtxn, Some(DB_DEGRADED))?;
                let meta = dbo.create_database::<Str, Str>(wtxn, Some(DB_META))?;
                Ok(CommitOrAbort::<_, ()>::Commit((
                    pipelines, chunks, idemp, events, degraded, meta,
                )))
            })
            .map_err(|e| SemanticChunkerError::Storage(format!("lmdb init failed: {e:?}")))?
        else {
            return Err(SemanticChunkerError::Storage("lmdb init aborted".to_string()));
        };

        let mut schema_txn = env.write_txn()?;
        match meta.get(&schema_txn, META_SCHEMA_VERSION_KEY)? {
            Some(existing) if existing != SCHEMA_VERSION => {
                return Err(SemanticChunkerError::Storage(format!(
                    "unsupported schema version: expected {SCHEMA_VERSION}, found {existing}"
                )));
            }
            Some(_) => {}
            None => {
                meta.put(&mut schema_txn, META_SCHEMA_VERSION_KEY, SCHEMA_VERSION)?;
            }
        }
        schema_txn.commit()?;

        Ok(Self { env, pipelines, chunks, idemp, events, degraded })
    }

    pub fn list_pipelines(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<ChunkPipelineConfig>, SemanticChunkerError> {
        validate_identifier(tenant_id, "tenant_id")?;
        let rtxn = self.env.read_txn()?;
        let prefix = tenant_prefix(tenant_id);
        let mut results = Vec::new();
        for entry in self.pipelines.prefix_iter(&rtxn, &prefix)? {
            let (_, raw) = entry?;
            let cfg: ChunkPipelineConfig = serde_json::from_str(raw)?;
            results.push(cfg);
        }
        Ok(results)
    }

    pub fn get_pipeline(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<ChunkPipelineConfig, SemanticChunkerError> {
        validate_identifier(tenant_id, "tenant_id")?;
        validate_identifier(id, "id")?;
        let rtxn = self.env.read_txn()?;
        let key = composite_key(tenant_id, id);
        let raw = self
            .pipelines
            .get(&rtxn, &key)?
            .ok_or_else(|| SemanticChunkerError::NotFound(format!("pipeline {id} not found")))?;
        Ok(serde_json::from_str(raw)?)
    }

    pub fn create_pipeline(
        &self,
        tenant_id: &str,
        actor: &str,
        idempotency_key: Option<&str>,
        req: CreateChunkPipelineRequest,
    ) -> Result<ChunkPipelineConfig, SemanticChunkerError> {
        validate_identifier(tenant_id, "tenant_id")?;
        validate_identifier(actor, "actor")?;

        let name = req.name.trim();
        if name.is_empty() {
            return Err(SemanticChunkerError::InvalidInput("name must not be empty".to_string()));
        }

        let max_chunk_chars = req.max_chunk_chars.unwrap_or(DEFAULT_MAX_CHUNK_CHARS);
        let overlap_chars = req.overlap_chars.unwrap_or(DEFAULT_OVERLAP_CHARS);
        validate_chunk_bounds(max_chunk_chars, overlap_chars)?;

        let mut wtxn = self.env.write_txn()?;
        if let Some(key) = idempotency_key.map(str::trim).filter(|k| !k.is_empty()) {
            let ikey = composite_key(tenant_id, key);
            if let Some(existing_id) = self.idemp.get(&wtxn, &ikey)? {
                let pkey = composite_key(tenant_id, existing_id);
                if let Some(raw) = self.pipelines.get(&wtxn, &pkey)? {
                    return Ok(serde_json::from_str(raw)?);
                }
            }
        }

        let now = now_epoch_ms();
        let id = Uuid::new_v4().to_string();
        let cfg = ChunkPipelineConfig {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            name: name.to_string(),
            max_chunk_chars,
            overlap_chars,
            preserve_tables: req.preserve_tables.unwrap_or(true),
            inject_contextual_headers: req.inject_contextual_headers.unwrap_or(true),
            zero_retention_raw: req.zero_retention_raw.unwrap_or(true),
            version: 1,
            created_at_ms: now,
            updated_at_ms: now,
        };

        let pkey = composite_key(tenant_id, &id);
        let serialized = serde_json::to_string(&cfg)?;
        self.pipelines.put(&mut wtxn, &pkey, &serialized)?;

        if let Some(key) = idempotency_key.map(str::trim).filter(|k| !k.is_empty()) {
            let ikey = composite_key(tenant_id, key);
            self.idemp.put(&mut wtxn, &ikey, &id)?;
        }

        self.append_event(
            &mut wtxn,
            tenant_id,
            actor,
            "com.granola.r24.semantic_chunker.pipeline.created.v1",
            &id,
            now,
            serde_json::json!({
                "name": cfg.name,
                "max_chunk_chars": cfg.max_chunk_chars,
                "overlap_chars": cfg.overlap_chars,
                "preserve_tables": cfg.preserve_tables,
                "inject_contextual_headers": cfg.inject_contextual_headers,
                "zero_retention_raw": cfg.zero_retention_raw,
                "version": cfg.version,
            }),
        )?;

        wtxn.commit()?;
        Ok(cfg)
    }

    pub fn update_pipeline(
        &self,
        tenant_id: &str,
        actor: &str,
        id: &str,
        req: UpdateChunkPipelineRequest,
    ) -> Result<ChunkPipelineConfig, SemanticChunkerError> {
        validate_identifier(tenant_id, "tenant_id")?;
        validate_identifier(actor, "actor")?;
        validate_identifier(id, "id")?;

        let mut wtxn = self.env.write_txn()?;
        let pkey = composite_key(tenant_id, id);
        let raw = self
            .pipelines
            .get(&wtxn, &pkey)?
            .ok_or_else(|| SemanticChunkerError::NotFound(format!("pipeline {id} not found")))?;
        let mut cfg: ChunkPipelineConfig = serde_json::from_str(raw)?;

        if cfg.version != req.expected_version {
            return Err(SemanticChunkerError::VersionConflict {
                expected: req.expected_version,
                actual: cfg.version,
            });
        }

        if let Some(name) = req.name {
            let trimmed = name.trim();
            if trimmed.is_empty() {
                return Err(SemanticChunkerError::InvalidInput(
                    "name must not be empty".to_string(),
                ));
            }
            cfg.name = trimmed.to_string();
        }

        let new_max = req.max_chunk_chars.unwrap_or(cfg.max_chunk_chars);
        let new_overlap = req.overlap_chars.unwrap_or(cfg.overlap_chars);
        validate_chunk_bounds(new_max, new_overlap)?;
        cfg.max_chunk_chars = new_max;
        cfg.overlap_chars = new_overlap;

        if let Some(preserve_tables) = req.preserve_tables {
            cfg.preserve_tables = preserve_tables;
        }
        if let Some(inject_headers) = req.inject_contextual_headers {
            cfg.inject_contextual_headers = inject_headers;
        }

        let now = now_epoch_ms();
        cfg.version += 1;
        cfg.updated_at_ms = now;

        let serialized = serde_json::to_string(&cfg)?;
        self.pipelines.put(&mut wtxn, &pkey, &serialized)?;

        self.append_event(
            &mut wtxn,
            tenant_id,
            actor,
            "com.granola.r24.semantic_chunker.pipeline.updated.v1",
            id,
            now,
            serde_json::json!({
                "name": cfg.name,
                "max_chunk_chars": cfg.max_chunk_chars,
                "overlap_chars": cfg.overlap_chars,
                "preserve_tables": cfg.preserve_tables,
                "inject_contextual_headers": cfg.inject_contextual_headers,
                "version": cfg.version,
            }),
        )?;

        wtxn.commit()?;
        Ok(cfg)
    }

    pub fn delete_pipeline(
        &self,
        tenant_id: &str,
        actor: &str,
        id: &str,
    ) -> Result<(), SemanticChunkerError> {
        validate_identifier(tenant_id, "tenant_id")?;
        validate_identifier(actor, "actor")?;
        validate_identifier(id, "id")?;

        let mut wtxn = self.env.write_txn()?;
        let pkey = composite_key(tenant_id, id);
        if self.pipelines.get(&wtxn, &pkey)?.is_none() {
            return Err(SemanticChunkerError::NotFound(format!("pipeline {id} not found")));
        }

        self.pipelines.delete(&mut wtxn, &pkey)?;

        // Cascade delete persisted chunk metadata for this pipeline within the tenant.
        let chunk_prefix = format!("{tenant_id}::{id}::");
        let chunk_keys: Vec<String> = self
            .chunks
            .prefix_iter(&wtxn, &chunk_prefix)?
            .map(|entry| entry.map(|(k, _)| k.to_string()))
            .collect::<Result<Vec<_>, heed::Error>>()?;
        let deleted_chunks = chunk_keys.len();
        for key in chunk_keys {
            self.chunks.delete(&mut wtxn, &key)?;
        }

        let now = now_epoch_ms();
        self.append_event(
            &mut wtxn,
            tenant_id,
            actor,
            "com.granola.r24.semantic_chunker.pipeline.deleted.v1",
            id,
            now,
            serde_json::json!({
                "deleted_chunk_records": deleted_chunks,
            }),
        )?;

        wtxn.commit()?;
        Ok(())
    }

    pub fn ingest_document(
        &self,
        tenant_id: &str,
        actor: &str,
        id: &str,
        req: IngestDocumentRequest,
    ) -> Result<IngestDocumentResponse, SemanticChunkerError> {
        validate_identifier(tenant_id, "tenant_id")?;
        validate_identifier(actor, "actor")?;
        validate_identifier(id, "id")?;

        if req.raw_markdown.trim().is_empty() {
            return Err(SemanticChunkerError::InvalidInput(
                "raw_markdown must not be empty".to_string(),
            ));
        }

        let mut wtxn = self.env.write_txn()?;
        if self.is_degraded_in_txn(&wtxn, tenant_id)? {
            return Err(SemanticChunkerError::Degraded(format!(
                "tenant {tenant_id} is currently in degraded mode"
            )));
        }

        let pkey = composite_key(tenant_id, id);
        let raw_cfg = self
            .pipelines
            .get(&wtxn, &pkey)?
            .ok_or_else(|| SemanticChunkerError::NotFound(format!("pipeline {id} not found")))?;
        let cfg: ChunkPipelineConfig = serde_json::from_str(raw_cfg)?;

        let document_sha256 = sha256_hex(&req.raw_markdown);
        let document_title = req.document_title.trim().to_string();
        let source_format = req.source_format.trim().to_string();

        let chunks = chunk_markdown(
            &req.raw_markdown,
            &document_title,
            cfg.max_chunk_chars,
            cfg.overlap_chars,
            cfg.preserve_tables,
            cfg.inject_contextual_headers,
        );
        let tables_preserved = chunks.iter().filter(|c| c.is_table).count();
        let chunk_count = chunks.len();
        let now = now_epoch_ms();

        // Zero-retention raw file policy: never persist raw_markdown bytes.
        for chunk in &chunks {
            let record = PersistedChunkRecord {
                pipeline_id: cfg.id.clone(),
                tenant_id: tenant_id.to_string(),
                document_sha256: document_sha256.clone(),
                document_title: document_title.clone(),
                source_format: source_format.clone(),
                chunk: chunk.clone(),
                ingested_at_ms: now,
            };
            let ckey = format!("{tenant_id}::{}::{}", cfg.id, chunk.chunk_id);
            let serialized = serde_json::to_string(&record)?;
            self.chunks.put(&mut wtxn, &ckey, &serialized)?;
        }

        self.append_event(
            &mut wtxn,
            tenant_id,
            actor,
            "com.granola.r24.semantic_chunker.document.ingested.v1",
            id,
            now,
            serde_json::json!({
                "document_sha256": document_sha256,
                "source_format": source_format,
                "chunk_count": chunk_count,
                "tables_preserved": tables_preserved,
                "raw_retained": false,
            }),
        )?;

        wtxn.commit()?;

        Ok(IngestDocumentResponse {
            pipeline_id: cfg.id,
            document_sha256,
            raw_retained: false,
            chunk_count,
            tables_preserved,
            chunks,
        })
    }

    pub fn list_events(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<ChunkerCloudEvent>, SemanticChunkerError> {
        validate_identifier(tenant_id, "tenant_id")?;
        let rtxn = self.env.read_txn()?;
        let prefix = tenant_prefix(tenant_id);
        let mut results = Vec::new();
        for entry in self.events.prefix_iter(&rtxn, &prefix)? {
            let (_, raw) = entry?;
            let event: ChunkerCloudEvent = serde_json::from_str(raw)?;
            results.push(event);
        }
        Ok(results)
    }

    pub fn set_degraded(
        &self,
        tenant_id: &str,
        actor: &str,
        degraded: bool,
    ) -> Result<ChunkerDegradedState, SemanticChunkerError> {
        validate_identifier(tenant_id, "tenant_id")?;
        validate_identifier(actor, "actor")?;

        let now = now_epoch_ms();
        let state =
            ChunkerDegradedState { tenant_id: tenant_id.to_string(), degraded, updated_at_ms: now };

        let mut wtxn = self.env.write_txn()?;
        let dkey = composite_key(tenant_id, "state");
        let serialized = serde_json::to_string(&state)?;
        self.degraded.put(&mut wtxn, &dkey, &serialized)?;

        self.append_event(
            &mut wtxn,
            tenant_id,
            actor,
            "com.granola.r24.semantic_chunker.degraded.updated.v1",
            tenant_id,
            now,
            serde_json::json!({ "degraded": degraded }),
        )?;

        wtxn.commit()?;
        Ok(state)
    }

    pub fn is_degraded(&self, tenant_id: &str) -> Result<bool, SemanticChunkerError> {
        validate_identifier(tenant_id, "tenant_id")?;
        let rtxn = self.env.read_txn()?;
        self.is_degraded_in_txn(&rtxn, tenant_id)
    }

    fn is_degraded_in_txn(
        &self,
        txn: &heed::RoTxn<'_>,
        tenant_id: &str,
    ) -> Result<bool, SemanticChunkerError> {
        let dkey = composite_key(tenant_id, "state");
        match self.degraded.get(txn, &dkey)? {
            Some(raw) => {
                let state: ChunkerDegradedState = serde_json::from_str(raw)?;
                Ok(state.degraded)
            }
            None => Ok(false),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn append_event(
        &self,
        wtxn: &mut heed::RwTxn<'_>,
        tenant_id: &str,
        actor: &str,
        event_type: &str,
        subject: &str,
        time_ms: i64,
        mut data: serde_json::Value,
    ) -> Result<(), SemanticChunkerError> {
        if let Some(obj) = data.as_object_mut() {
            obj.insert("actor".to_string(), serde_json::Value::String(actor.to_string()));
        }
        let event_id = Uuid::new_v4().to_string();
        let event = ChunkerCloudEvent {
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
        let serialized = serde_json::to_string(&event)?;
        self.events.put(wtxn, &key, &serialized)?;
        Ok(())
    }
}

fn composite_key(tenant_id: &str, id: &str) -> String {
    format!("{tenant_id}::{id}")
}

fn tenant_prefix(tenant_id: &str) -> String {
    format!("{tenant_id}::")
}

fn validate_identifier(value: &str, field: &str) -> Result<(), SemanticChunkerError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(SemanticChunkerError::InvalidInput(format!("{field} must not be empty")));
    }
    if trimmed.contains("::") {
        return Err(SemanticChunkerError::InvalidInput(format!("{field} must not contain '::'")));
    }
    Ok(())
}

fn validate_chunk_bounds(
    max_chunk_chars: usize,
    overlap_chars: usize,
) -> Result<(), SemanticChunkerError> {
    if max_chunk_chars == 0 || max_chunk_chars > MAX_ALLOWED_CHUNK_CHARS {
        return Err(SemanticChunkerError::InvalidInput(format!(
            "max_chunk_chars must be in 1..={MAX_ALLOWED_CHUNK_CHARS}"
        )));
    }
    if overlap_chars >= max_chunk_chars {
        return Err(SemanticChunkerError::InvalidInput(
            "overlap_chars must be strictly less than max_chunk_chars".to_string(),
        ));
    }
    Ok(())
}

fn now_epoch_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

fn parse_markdown_heading(line: &str) -> Option<(usize, &str)> {
    let trimmed = line.trim_start();
    if let Some(rest) = trimmed.strip_prefix("### ") {
        let title = rest.trim();
        if !title.is_empty() {
            return Some((3, title));
        }
    } else if let Some(rest) = trimmed.strip_prefix("## ") {
        let title = rest.trim();
        if !title.is_empty() {
            return Some((2, title));
        }
    } else if let Some(rest) = trimmed.strip_prefix("# ") {
        let title = rest.trim();
        if !title.is_empty() {
            return Some((1, title));
        }
    }
    None
}

fn build_contextual_header(
    document_title: &str,
    heading_path: &[String],
    inject_contextual_headers: bool,
) -> String {
    if !inject_contextual_headers {
        return String::new();
    }
    let mut parts = Vec::with_capacity(heading_path.len() + 1);
    if !document_title.is_empty() {
        parts.push(document_title);
    }
    for heading in heading_path {
        parts.push(heading.as_str());
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!("[{}]", parts.join(" > "))
    }
}

fn split_prose_with_overlap(text: &str, max_chars: usize, overlap_chars: usize) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    if chars.is_empty() {
        return Vec::new();
    }
    if chars.len() <= max_chars {
        return vec![text.to_string()];
    }

    let step = max_chars.saturating_sub(overlap_chars).max(1);
    let mut chunks = Vec::new();
    let mut start = 0;

    while start < chars.len() {
        let end = (start + max_chars).min(chars.len());
        let slice: String = chars[start..end].iter().collect();
        let trimmed = slice.trim().to_string();
        if !trimmed.is_empty() {
            chunks.push(trimmed);
        }
        if end == chars.len() {
            break;
        }
        start += step;
    }

    chunks
}

fn push_chunk(
    out: &mut Vec<SemanticChunk>,
    document_title: &str,
    heading_path: &[String],
    body: String,
    is_table: bool,
    inject_contextual_headers: bool,
) {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return;
    }
    let body_owned = trimmed.to_string();
    let char_count = body_owned.chars().count();
    let est_tokens = char_count.div_ceil(4);
    let sha256 = sha256_hex(&body_owned);
    let contextual_header =
        build_contextual_header(document_title, heading_path, inject_contextual_headers);
    let ordinal = out.len();

    out.push(SemanticChunk {
        chunk_id: Uuid::new_v4().to_string(),
        ordinal,
        heading_path: heading_path.to_vec(),
        contextual_header,
        body: body_owned,
        is_table,
        char_count,
        est_tokens,
        sha256,
    });
}

fn flush_prose_buffer(
    buffer: &mut Vec<String>,
    out: &mut Vec<SemanticChunk>,
    document_title: &str,
    heading_path: &[String],
    max_chunk_chars: usize,
    overlap_chars: usize,
    inject_contextual_headers: bool,
) {
    if buffer.is_empty() {
        return;
    }
    let combined = buffer.join("\n");
    buffer.clear();
    let trimmed = combined.trim();
    if trimmed.is_empty() {
        return;
    }
    for segment in split_prose_with_overlap(trimmed, max_chunk_chars, overlap_chars) {
        push_chunk(out, document_title, heading_path, segment, false, inject_contextual_headers);
    }
}

fn chunk_markdown(
    raw_markdown: &str,
    document_title: &str,
    max_chunk_chars: usize,
    overlap_chars: usize,
    preserve_tables: bool,
    inject_contextual_headers: bool,
) -> Vec<SemanticChunk> {
    let lines: Vec<&str> = raw_markdown.lines().collect();
    let mut heading_stack: Vec<String> = Vec::new();
    let mut prose_buf: Vec<String> = Vec::new();
    let mut chunks: Vec<SemanticChunk> = Vec::new();
    let mut i = 0;

    while i < lines.len() {
        let line = lines[i];

        if let Some((level, heading_text)) = parse_markdown_heading(line) {
            flush_prose_buffer(
                &mut prose_buf,
                &mut chunks,
                document_title,
                &heading_stack,
                max_chunk_chars,
                overlap_chars,
                inject_contextual_headers,
            );
            heading_stack.truncate(level - 1);
            heading_stack.push(heading_text.to_string());
            i += 1;
            continue;
        }

        if preserve_tables && line.trim_start().starts_with('|') {
            flush_prose_buffer(
                &mut prose_buf,
                &mut chunks,
                document_title,
                &heading_stack,
                max_chunk_chars,
                overlap_chars,
                inject_contextual_headers,
            );
            let mut table_lines = Vec::new();
            while i < lines.len() && lines[i].trim_start().starts_with('|') {
                table_lines.push(lines[i]);
                i += 1;
            }
            let table_body = table_lines.join("\n");
            push_chunk(
                &mut chunks,
                document_title,
                &heading_stack,
                table_body,
                true,
                inject_contextual_headers,
            );
            continue;
        }

        prose_buf.push(line.to_string());
        i += 1;
    }

    flush_prose_buffer(
        &mut prose_buf,
        &mut chunks,
        document_title,
        &heading_stack,
        max_chunk_chars,
        overlap_chars,
        inject_contextual_headers,
    );

    chunks
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn test_store() -> (tempfile::TempDir, SemanticChunkerStore) {
        let dir = tempdir().expect("tempdir");
        let store = SemanticChunkerStore::open(dir.path()).expect("open store");
        (dir, store)
    }

    fn default_create(name: &str) -> CreateChunkPipelineRequest {
        CreateChunkPipelineRequest {
            name: name.to_string(),
            max_chunk_chars: Some(200),
            overlap_chars: Some(40),
            preserve_tables: Some(true),
            inject_contextual_headers: Some(true),
            zero_retention_raw: Some(true),
        }
    }

    #[test]
    fn crud_lifecycle_works() {
        let (_dir, store) = test_store();
        let created = store
            .create_pipeline("tenant-a", "alice", None, default_create("Docs Pipe"))
            .expect("create");
        assert_eq!(created.version, 1);
        assert_eq!(created.name, "Docs Pipe");
        assert!(created.preserve_tables);
        assert!(created.inject_contextual_headers);

        let fetched = store.get_pipeline("tenant-a", &created.id).expect("get");
        assert_eq!(fetched.id, created.id);

        let listed = store.list_pipelines("tenant-a").expect("list");
        assert_eq!(listed.len(), 1);

        let updated = store
            .update_pipeline(
                "tenant-a",
                "alice",
                &created.id,
                UpdateChunkPipelineRequest {
                    expected_version: 1,
                    name: Some("Docs Pipe v2".to_string()),
                    max_chunk_chars: Some(500),
                    overlap_chars: Some(50),
                    preserve_tables: Some(false),
                    inject_contextual_headers: None,
                },
            )
            .expect("update");
        assert_eq!(updated.version, 2);
        assert_eq!(updated.name, "Docs Pipe v2");
        assert_eq!(updated.max_chunk_chars, 500);
        assert!(!updated.preserve_tables);
        assert!(updated.inject_contextual_headers);

        store.delete_pipeline("tenant-a", "alice", &created.id).expect("delete");
        assert!(matches!(
            store.get_pipeline("tenant-a", &created.id),
            Err(SemanticChunkerError::NotFound(_))
        ));
    }

    #[test]
    fn idempotent_create_returns_existing_pipeline() {
        let (_dir, store) = test_store();
        let first = store
            .create_pipeline("tenant-a", "alice", Some("idem-key-1"), default_create("Primary"))
            .expect("first create");
        let second = store
            .create_pipeline("tenant-a", "alice", Some("idem-key-1"), default_create("Duplicate"))
            .expect("second create");

        assert_eq!(first.id, second.id);
        assert_eq!(second.name, "Primary");
        assert_eq!(store.list_pipelines("tenant-a").expect("list").len(), 1);
    }

    #[test]
    fn optimistic_locking_rejects_stale_version() {
        let (_dir, store) = test_store();
        let created = store
            .create_pipeline("tenant-a", "alice", None, default_create("Locked"))
            .expect("create");

        let _ = store
            .update_pipeline(
                "tenant-a",
                "alice",
                &created.id,
                UpdateChunkPipelineRequest {
                    expected_version: 1,
                    name: Some("Locked v2".to_string()),
                    max_chunk_chars: None,
                    overlap_chars: None,
                    preserve_tables: None,
                    inject_contextual_headers: None,
                },
            )
            .expect("update v2");

        let err = store
            .update_pipeline(
                "tenant-a",
                "alice",
                &created.id,
                UpdateChunkPipelineRequest {
                    expected_version: 1,
                    name: Some("Stale".to_string()),
                    max_chunk_chars: None,
                    overlap_chars: None,
                    preserve_tables: None,
                    inject_contextual_headers: None,
                },
            )
            .expect_err("expected conflict");
        assert!(matches!(err, SemanticChunkerError::VersionConflict { expected: 1, actual: 2 }));
    }

    #[test]
    fn heading_hierarchy_and_contextual_headers_are_tracked() {
        let (_dir, store) = test_store();
        let pipe = store
            .create_pipeline("tenant-a", "alice", None, default_create("Manual"))
            .expect("create");

        let md = "\
# Getting Started
Welcome intro paragraph.
## Installation
Run cargo build to compile.
### Linux Notes
Install libclang first.
## Usage
Execute the binary.
";
        let resp = store
            .ingest_document(
                "tenant-a",
                "alice",
                &pipe.id,
                IngestDocumentRequest {
                    document_title: "Admin Guide".to_string(),
                    source_format: "markdown".to_string(),
                    raw_markdown: md.to_string(),
                },
            )
            .expect("ingest");

        assert_eq!(resp.chunk_count, 4);
        assert_eq!(resp.chunks[0].heading_path, vec!["Getting Started"]);
        assert_eq!(resp.chunks[0].contextual_header, "[Admin Guide > Getting Started]");
        assert_eq!(resp.chunks[1].heading_path, vec!["Getting Started", "Installation"]);
        assert_eq!(
            resp.chunks[1].contextual_header,
            "[Admin Guide > Getting Started > Installation]"
        );
        assert_eq!(
            resp.chunks[2].heading_path,
            vec!["Getting Started", "Installation", "Linux Notes"]
        );
        assert_eq!(
            resp.chunks[2].contextual_header,
            "[Admin Guide > Getting Started > Installation > Linux Notes]"
        );
        assert_eq!(resp.chunks[3].heading_path, vec!["Getting Started", "Usage"]);
        assert_eq!(resp.chunks[3].contextual_header, "[Admin Guide > Getting Started > Usage]");
    }

    #[test]
    fn markdown_table_is_preserved_atomically() {
        let (_dir, store) = test_store();
        let pipe = store
            .create_pipeline(
                "tenant-a",
                "alice",
                None,
                CreateChunkPipelineRequest {
                    name: "Small Chunks".to_string(),
                    max_chunk_chars: Some(40),
                    overlap_chars: Some(5),
                    preserve_tables: Some(true),
                    inject_contextual_headers: Some(true),
                    zero_retention_raw: Some(true),
                },
            )
            .expect("create");

        let table = "| Service | Latency P99 | Throughput |\n| --- | --- | --- |\n| gateway | 12ms | 9000 rps |\n| indexer | 48ms | 1500 rps |";
        let md = format!("# Metrics\nOverview line.\n{table}\nClosing line.");

        let resp = store
            .ingest_document(
                "tenant-a",
                "alice",
                &pipe.id,
                IngestDocumentRequest {
                    document_title: "SLA".to_string(),
                    source_format: "markdown".to_string(),
                    raw_markdown: md,
                },
            )
            .expect("ingest");

        assert_eq!(resp.tables_preserved, 1);
        let table_chunk = resp.chunks.iter().find(|c| c.is_table).expect("table chunk present");
        assert_eq!(table_chunk.body, table);
        assert!(table_chunk.char_count > 40);
        assert_eq!(table_chunk.sha256, sha256_hex(table));
    }

    #[test]
    fn zero_retention_policy_stores_digest_without_raw_document() {
        let (_dir, store) = test_store();
        let pipe = store
            .create_pipeline("tenant-a", "alice", None, default_create("Zero Retention"))
            .expect("create");

        let raw = "# Secret\nTop-level confidential policy text.";
        let expected_sha = sha256_hex(raw);

        let resp = store
            .ingest_document(
                "tenant-a",
                "alice",
                &pipe.id,
                IngestDocumentRequest {
                    document_title: "Policy".to_string(),
                    source_format: "markdown".to_string(),
                    raw_markdown: raw.to_string(),
                },
            )
            .expect("ingest");

        assert!(!resp.raw_retained);
        assert_eq!(resp.document_sha256, expected_sha);

        // Verify raw_markdown string does not appear in any event or chunk record key/value
        // except where individual chunk bodies live; raw document text as a whole is never stored.
        let rtxn = store.env.read_txn().expect("read txn");
        for entry in store.chunks.prefix_iter(&rtxn, "tenant-a::").expect("prefix iter") {
            let (_, val) = entry.expect("entry");
            assert!(!val.contains("raw_markdown"));
            assert!(!val.contains(raw));
        }
    }

    #[test]
    fn degraded_mode_blocks_ingest_until_cleared() {
        let (_dir, store) = test_store();
        let pipe = store
            .create_pipeline("tenant-a", "alice", None, default_create("Gated"))
            .expect("create");

        assert!(!store.is_degraded("tenant-a").expect("is_degraded"));
        let state = store.set_degraded("tenant-a", "ops", true).expect("set degraded");
        assert!(state.degraded);
        assert!(store.is_degraded("tenant-a").expect("is_degraded true"));

        let err = store
            .ingest_document(
                "tenant-a",
                "alice",
                &pipe.id,
                IngestDocumentRequest {
                    document_title: "Blocked".to_string(),
                    source_format: "markdown".to_string(),
                    raw_markdown: "# Blocked\nShould fail.".to_string(),
                },
            )
            .expect_err("expected degraded error");
        assert!(matches!(err, SemanticChunkerError::Degraded(_)));

        store.set_degraded("tenant-a", "ops", false).expect("clear degraded");
        let resp = store
            .ingest_document(
                "tenant-a",
                "alice",
                &pipe.id,
                IngestDocumentRequest {
                    document_title: "Allowed".to_string(),
                    source_format: "markdown".to_string(),
                    raw_markdown: "# Allowed\nShould succeed.".to_string(),
                },
            )
            .expect("ingest after recovery");
        assert_eq!(resp.chunk_count, 1);
    }

    #[test]
    fn delete_cascades_persisted_chunks_and_emits_event() {
        let (_dir, store) = test_store();
        let pipe = store
            .create_pipeline("tenant-a", "alice", None, default_create("Cascade"))
            .expect("create");

        let resp = store
            .ingest_document(
                "tenant-a",
                "alice",
                &pipe.id,
                IngestDocumentRequest {
                    document_title: "Doc".to_string(),
                    source_format: "markdown".to_string(),
                    raw_markdown: "# One\nFirst section.\n# Two\nSecond section.".to_string(),
                },
            )
            .expect("ingest");
        assert_eq!(resp.chunk_count, 2);

        let chunk_prefix = format!("tenant-a::{}::", pipe.id);
        {
            let rtxn = store.env.read_txn().expect("rtxn");
            let count = store.chunks.prefix_iter(&rtxn, &chunk_prefix).expect("iter").count();
            assert_eq!(count, 2);
        }

        store.delete_pipeline("tenant-a", "alice", &pipe.id).expect("delete");

        {
            let rtxn = store.env.read_txn().expect("rtxn");
            let count = store.chunks.prefix_iter(&rtxn, &chunk_prefix).expect("iter").count();
            assert_eq!(count, 0);
        }

        let events = store.list_events("tenant-a").expect("events");
        assert_eq!(events.len(), 3);
        let event_types: Vec<&str> = events.iter().map(|e| e.event_type.as_str()).collect();
        assert!(event_types.contains(&"com.granola.r24.semantic_chunker.pipeline.created.v1"));
        assert!(event_types.contains(&"com.granola.r24.semantic_chunker.document.ingested.v1"));
        assert!(event_types.contains(&"com.granola.r24.semantic_chunker.pipeline.deleted.v1"));
    }

    #[test]
    fn tenant_isolation_enforced_across_pipelines_events_and_degraded() {
        let (_dir, store) = test_store();
        let pipe_a = store
            .create_pipeline("tenant-a", "alice", None, default_create("A"))
            .expect("create a");
        let pipe_b =
            store.create_pipeline("tenant-b", "bob", None, default_create("B")).expect("create b");

        assert!(matches!(
            store.get_pipeline("tenant-b", &pipe_a.id),
            Err(SemanticChunkerError::NotFound(_))
        ));
        assert_eq!(store.list_pipelines("tenant-a").expect("list a").len(), 1);
        assert_eq!(store.list_pipelines("tenant-b").expect("list b").len(), 1);

        store.set_degraded("tenant-a", "ops", true).expect("degrade a");
        assert!(store.is_degraded("tenant-a").expect("a degraded"));
        assert!(!store.is_degraded("tenant-b").expect("b healthy"));

        let resp_b = store
            .ingest_document(
                "tenant-b",
                "bob",
                &pipe_b.id,
                IngestDocumentRequest {
                    document_title: "B Doc".to_string(),
                    source_format: "markdown".to_string(),
                    raw_markdown: "# B\nTenant B remains healthy.".to_string(),
                },
            )
            .expect("tenant b ingest");
        assert_eq!(resp_b.chunk_count, 1);

        assert_eq!(store.list_events("tenant-a").expect("events a").len(), 2);
        assert_eq!(store.list_events("tenant-b").expect("events b").len(), 2);
    }
}
