//! Granola `R24-F30` — R34 Neural OCR & R43 Attachment Ingestion (`contracts.pdf.ops.http.v1`).
//!
//! Provides ACID LMDB (`heed`) persistence for tenant-scoped OCR extraction jobs with
//! confidence-routed 4-tier engine selection, deterministic Markdown table rendering,
//! normalized bounding-box validation, `<180ms/page` SLA tracking, SHA-256 content hashing,
//! per-tenant degraded-mode state, `Idempotency-Key` deduplication, optimistic locking,
//! cascading deletes without resurrection, and an immutable CloudEvents 1.0 audit ledger.

use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use heed::types::{SerdeJson, Str};
use heed::{Database, Env, EnvOpenOptions, WithoutTls};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub const FEATURE_ID: &str = "R24-F30";
pub const CONTRACT_ID: &str = "contracts.pdf.ops.http.v1";
pub const CLOUDEVENT_TYPE: &str = "com.strataiq.r24.r34_neural_ocr_r43_attachment_ingestion.v1";
pub const TABLE_NAME: &str = "granola_ocr_extraction_jobs_f30";

const MAX_LMDB_DBS: u32 = 8;
const LMDB_MAP_SIZE: usize = 64 * 1024 * 1024;
const SLA_MS_PER_PAGE_LIMIT: u64 = 180;

#[derive(Debug, Error)]
pub enum NeuralOcrError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("ocr job not found: {0}")]
    NotFound(String),
    #[error("version conflict: expected {expected}, actual {actual}")]
    VersionConflict { expected: u64, actual: u64 },
    #[error("storage error: {0}")]
    Storage(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WordBox {
    pub text: String,
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
    pub confidence: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CreateOcrJobInput {
    pub filename: String,
    pub mime_type: String,
    pub page_count: u32,
    pub avg_confidence: f32,
    pub ms_per_page: u64,
    pub words: Vec<WordBox>,
    pub table_rows: Vec<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct UpdateOcrJobInput {
    pub expected_version: u64,
    pub status: Option<String>,
    pub ms_per_page: Option<u64>,
    pub avg_confidence: Option<f32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct OcrJobRecord {
    pub id: String,
    pub tenant_id: String,
    pub filename: String,
    pub mime_type: String,
    pub page_count: u32,
    pub avg_confidence: f32,
    pub ms_per_page: u64,
    pub sla_met: bool,
    pub engine: String,
    pub words: Vec<WordBox>,
    pub table_rows: Vec<Vec<String>>,
    pub markdown_table: String,
    pub content_sha256: String,
    pub status: String,
    pub version: u64,
    pub created_by: String,
    pub updated_by: String,
    pub created_at: u64,
    pub updated_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CloudEventEnvelope {
    pub specversion: String,
    pub id: String,
    pub source: String,
    #[serde(rename = "type")]
    pub event_type: String,
    pub subject: String,
    pub time: String,
    pub datacontenttype: String,
    pub tenant_id: String,
    pub actor_id: String,
    pub contract_id: String,
    pub action: String,
    pub data: serde_json::Value,
}

pub struct NeuralOcrStore {
    env: Env<WithoutTls>,
    jobs: Database<'static, Str, SerdeJson<OcrJobRecord>>,
    idempotency: Database<'static, Str, SerdeJson<String>>,
    events: Database<'static, Str, SerdeJson<CloudEventEnvelope>>,
    degraded: Database<'static, Str, SerdeJson<bool>>,
}

impl NeuralOcrStore {
    pub fn open(path: &Path) -> Result<Self, NeuralOcrError> {
        fs::create_dir_all(path).map_err(|e| NeuralOcrError::Storage(e.to_string()))?;
        let mut options = EnvOpenOptions::new().read_txn_without_tls();
        options.map_size(LMDB_MAP_SIZE).max_dbs(MAX_LMDB_DBS);
        // SAFETY: Environment is owned exclusively by this store instance with WithoutTls enabled.
        let env =
            unsafe { options.open(path) }.map_err(|e| NeuralOcrError::Storage(e.to_string()))?;
        let wtxn = env.write_txn().map_err(|e| NeuralOcrError::Storage(e.to_string()))?;
        let heed::CommitOrAbort::Commit((jobs, idempotency, events, degraded)) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, heed::Error> {
                let jobs = dbo.create_database(wtxn, Some("granola_f30_jobs"))?;
                let idempotency = dbo.create_database(wtxn, Some("granola_f30_idempotency"))?;
                let events = dbo.create_database(wtxn, Some("granola_f30_events"))?;
                let degraded = dbo.create_database(wtxn, Some("granola_f30_degraded"))?;
                Ok(heed::CommitOrAbort::<_, ()>::Commit((jobs, idempotency, events, degraded)))
            })
            .map_err(|e| NeuralOcrError::Storage(format!("lmdb init failed: {e:?}")))?
        else {
            return Err(NeuralOcrError::Storage("lmdb init aborted".to_string()));
        };
        Ok(Self { env, jobs, idempotency, events, degraded })
    }

    pub fn select_engine(avg_confidence: f32) -> &'static str {
        if avg_confidence >= 0.90 {
            "tesseract_fast"
        } else if avg_confidence >= 0.75 {
            "surya_layout"
        } else if avg_confidence >= 0.55 {
            "paddle_ocr"
        } else {
            "minicpm_v_vlm"
        }
    }

    pub fn render_markdown_table(table_rows: &[Vec<String>]) -> String {
        if table_rows.is_empty() {
            return String::new();
        }
        let col_count = table_rows.iter().map(Vec::len).max().unwrap_or(0);
        if col_count == 0 {
            return String::new();
        }

        let format_row = |row: &[String]| -> String {
            let mut line = String::from("|");
            for idx in 0..col_count {
                let cell = row.get(idx).map(String::as_str).unwrap_or("");
                let escaped = cell.replace('|', "\\|").replace('\n', " ");
                line.push(' ');
                line.push_str(&escaped);
                line.push_str(" |");
            }
            line
        };

        let mut out = String::new();
        out.push_str(&format_row(&table_rows[0]));
        out.push('\n');

        let mut sep = String::from("|");
        for _ in 0..col_count {
            sep.push_str(" --- |");
        }
        out.push_str(&sep);

        for row in &table_rows[1..] {
            out.push('\n');
            out.push_str(&format_row(row));
        }
        out
    }

    fn now_secs() -> u64 {
        SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
    }

    fn tenant_key(tenant_id: &str, id: &str) -> String {
        format!("{tenant_id}\0{id}")
    }

    fn tenant_prefix(tenant_id: &str) -> String {
        format!("{tenant_id}\0")
    }

    fn validate_identifier(field: &str, value: &str) -> Result<(), NeuralOcrError> {
        if value.trim().is_empty() {
            return Err(NeuralOcrError::Validation(format!("{field} must not be empty")));
        }
        if value.contains('\0') {
            return Err(NeuralOcrError::Validation(format!("{field} must not contain null bytes")));
        }
        Ok(())
    }

    fn validate_unit_f32(field: &str, value: f32) -> Result<(), NeuralOcrError> {
        if !value.is_finite() || !(0.0..=1.0).contains(&value) {
            return Err(NeuralOcrError::Validation(format!(
                "{field} must be within 0.0..=1.0, got {value}"
            )));
        }
        Ok(())
    }

    fn validate_word_box(word: &WordBox, index: usize) -> Result<(), NeuralOcrError> {
        if word.text.trim().is_empty() {
            return Err(NeuralOcrError::Validation(format!(
                "words[{index}].text must not be empty"
            )));
        }
        Self::validate_unit_f32(&format!("words[{index}].x"), word.x)?;
        Self::validate_unit_f32(&format!("words[{index}].y"), word.y)?;
        Self::validate_unit_f32(&format!("words[{index}].width"), word.width)?;
        Self::validate_unit_f32(&format!("words[{index}].height"), word.height)?;
        Self::validate_unit_f32(&format!("words[{index}].confidence"), word.confidence)?;
        Ok(())
    }

    fn compute_content_sha256(
        filename: &str,
        mime_type: &str,
        page_count: u32,
        engine: &str,
        markdown_table: &str,
        words: &[WordBox],
    ) -> String {
        let mut hasher = Sha256::new();
        hasher.update(filename.as_bytes());
        hasher.update(b"|");
        hasher.update(mime_type.as_bytes());
        hasher.update(b"|");
        hasher.update(page_count.to_be_bytes());
        hasher.update(b"|");
        hasher.update(engine.as_bytes());
        hasher.update(b"|");
        hasher.update(markdown_table.as_bytes());
        for word in words {
            hasher.update(b"|");
            hasher.update(word.text.as_bytes());
            hasher.update(b":");
            hasher.update(word.x.to_bits().to_be_bytes());
            hasher.update(word.y.to_bits().to_be_bytes());
            hasher.update(word.width.to_bits().to_be_bytes());
            hasher.update(word.height.to_bits().to_be_bytes());
            hasher.update(word.confidence.to_bits().to_be_bytes());
        }
        hex::encode(hasher.finalize())
    }

    fn build_event(
        tenant_id: &str,
        actor_id: &str,
        subject: &str,
        action: &str,
        now: u64,
        data: serde_json::Value,
    ) -> CloudEventEnvelope {
        CloudEventEnvelope {
            specversion: "1.0".to_string(),
            id: Uuid::new_v4().to_string(),
            source: format!("granola/{FEATURE_ID}/{TABLE_NAME}"),
            event_type: CLOUDEVENT_TYPE.to_string(),
            subject: subject.to_string(),
            time: now.to_string(),
            datacontenttype: "application/json".to_string(),
            tenant_id: tenant_id.to_string(),
            actor_id: actor_id.to_string(),
            contract_id: CONTRACT_ID.to_string(),
            action: action.to_string(),
            data,
        }
    }

    pub fn create_job(
        &self,
        tenant_id: &str,
        actor_id: &str,
        input: CreateOcrJobInput,
        idempotency_key: Option<&str>,
    ) -> Result<OcrJobRecord, NeuralOcrError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("actor_id", actor_id)?;
        Self::validate_identifier("filename", &input.filename)?;
        Self::validate_identifier("mime_type", &input.mime_type)?;
        if input.page_count == 0 {
            return Err(NeuralOcrError::Validation("page_count must be >= 1".to_string()));
        }
        Self::validate_unit_f32("avg_confidence", input.avg_confidence)?;
        for (idx, word) in input.words.iter().enumerate() {
            Self::validate_word_box(word, idx)?;
        }
        if let Some(key) = idempotency_key {
            Self::validate_identifier("idempotency_key", key)?;
        }

        let mut wtxn = self.env.write_txn().map_err(|e| NeuralOcrError::Storage(e.to_string()))?;

        if let Some(idem_key) = idempotency_key {
            let scoped_idem = Self::tenant_key(tenant_id, idem_key);
            if let Some(existing_id) = self
                .idempotency
                .get(&wtxn, &scoped_idem)
                .map_err(|e| NeuralOcrError::Storage(e.to_string()))?
            {
                let job_key = Self::tenant_key(tenant_id, &existing_id);
                if let Some(existing) = self
                    .jobs
                    .get(&wtxn, &job_key)
                    .map_err(|e| NeuralOcrError::Storage(e.to_string()))?
                {
                    return Ok(existing);
                }
            }
        }

        let id = Uuid::new_v4().to_string();
        let now = Self::now_secs();
        let engine = Self::select_engine(input.avg_confidence).to_string();
        let markdown_table = Self::render_markdown_table(&input.table_rows);
        let content_sha256 = Self::compute_content_sha256(
            &input.filename,
            &input.mime_type,
            input.page_count,
            &engine,
            &markdown_table,
            &input.words,
        );
        let sla_met = input.ms_per_page < SLA_MS_PER_PAGE_LIMIT;

        let record = OcrJobRecord {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            filename: input.filename,
            mime_type: input.mime_type,
            page_count: input.page_count,
            avg_confidence: input.avg_confidence,
            ms_per_page: input.ms_per_page,
            sla_met,
            engine,
            words: input.words,
            table_rows: input.table_rows,
            markdown_table,
            content_sha256,
            status: "completed".to_string(),
            version: 1,
            created_by: actor_id.to_string(),
            updated_by: actor_id.to_string(),
            created_at: now,
            updated_at: now,
        };

        let storage_key = Self::tenant_key(tenant_id, &id);
        self.jobs
            .put(&mut wtxn, &storage_key, &record)
            .map_err(|e| NeuralOcrError::Storage(e.to_string()))?;

        if let Some(idem_key) = idempotency_key {
            let scoped_idem = Self::tenant_key(tenant_id, idem_key);
            self.idempotency
                .put(&mut wtxn, &scoped_idem, &id)
                .map_err(|e| NeuralOcrError::Storage(e.to_string()))?;
        }

        let event = Self::build_event(
            tenant_id,
            actor_id,
            &id,
            "job.created",
            now,
            serde_json::json!({
                "job_id": record.id,
                "filename": record.filename,
                "mime_type": record.mime_type,
                "page_count": record.page_count,
                "avg_confidence": record.avg_confidence,
                "ms_per_page": record.ms_per_page,
                "sla_met": record.sla_met,
                "engine": record.engine,
                "content_sha256": record.content_sha256,
                "status": record.status,
                "version": record.version,
                "table": TABLE_NAME,
            }),
        );
        let event_key = Self::tenant_key(tenant_id, &event.id);
        self.events
            .put(&mut wtxn, &event_key, &event)
            .map_err(|e| NeuralOcrError::Storage(e.to_string()))?;

        wtxn.commit().map_err(|e| NeuralOcrError::Storage(e.to_string()))?;
        Ok(record)
    }

    pub fn get_job(&self, tenant_id: &str, id: &str) -> Result<OcrJobRecord, NeuralOcrError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("id", id)?;

        let rtxn = self.env.read_txn().map_err(|e| NeuralOcrError::Storage(e.to_string()))?;
        let key = Self::tenant_key(tenant_id, id);
        self.jobs
            .get(&rtxn, &key)
            .map_err(|e| NeuralOcrError::Storage(e.to_string()))?
            .ok_or_else(|| NeuralOcrError::NotFound(id.to_string()))
    }

    pub fn list_jobs(&self, tenant_id: &str) -> Result<Vec<OcrJobRecord>, NeuralOcrError> {
        Self::validate_identifier("tenant_id", tenant_id)?;

        let rtxn = self.env.read_txn().map_err(|e| NeuralOcrError::Storage(e.to_string()))?;
        let prefix = Self::tenant_prefix(tenant_id);
        let mut results = Vec::new();
        for item in self
            .jobs
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| NeuralOcrError::Storage(e.to_string()))?
        {
            let (_, record) = item.map_err(|e| NeuralOcrError::Storage(e.to_string()))?;
            results.push(record);
        }
        Ok(results)
    }

    pub fn update_job(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        input: UpdateOcrJobInput,
    ) -> Result<OcrJobRecord, NeuralOcrError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("actor_id", actor_id)?;
        Self::validate_identifier("id", id)?;
        if let Some(ref status) = input.status {
            Self::validate_identifier("status", status)?;
        }
        if let Some(conf) = input.avg_confidence {
            Self::validate_unit_f32("avg_confidence", conf)?;
        }

        let mut wtxn = self.env.write_txn().map_err(|e| NeuralOcrError::Storage(e.to_string()))?;
        let key = Self::tenant_key(tenant_id, id);
        let mut record = self
            .jobs
            .get(&wtxn, &key)
            .map_err(|e| NeuralOcrError::Storage(e.to_string()))?
            .ok_or_else(|| NeuralOcrError::NotFound(id.to_string()))?;

        if record.version != input.expected_version {
            return Err(NeuralOcrError::VersionConflict {
                expected: input.expected_version,
                actual: record.version,
            });
        }

        if let Some(status) = input.status {
            record.status = status;
        }
        if let Some(ms_per_page) = input.ms_per_page {
            record.ms_per_page = ms_per_page;
            record.sla_met = ms_per_page < SLA_MS_PER_PAGE_LIMIT;
        }
        if let Some(avg_confidence) = input.avg_confidence {
            record.avg_confidence = avg_confidence;
            record.engine = Self::select_engine(avg_confidence).to_string();
            record.content_sha256 = Self::compute_content_sha256(
                &record.filename,
                &record.mime_type,
                record.page_count,
                &record.engine,
                &record.markdown_table,
                &record.words,
            );
        }

        let now = Self::now_secs();
        record.version += 1;
        record.updated_at = now;
        record.updated_by = actor_id.to_string();

        self.jobs
            .put(&mut wtxn, &key, &record)
            .map_err(|e| NeuralOcrError::Storage(e.to_string()))?;

        let event = Self::build_event(
            tenant_id,
            actor_id,
            id,
            "job.updated",
            now,
            serde_json::json!({
                "job_id": record.id,
                "status": record.status,
                "avg_confidence": record.avg_confidence,
                "ms_per_page": record.ms_per_page,
                "sla_met": record.sla_met,
                "engine": record.engine,
                "content_sha256": record.content_sha256,
                "version": record.version,
                "table": TABLE_NAME,
            }),
        );
        let event_key = Self::tenant_key(tenant_id, &event.id);
        self.events
            .put(&mut wtxn, &event_key, &event)
            .map_err(|e| NeuralOcrError::Storage(e.to_string()))?;

        wtxn.commit().map_err(|e| NeuralOcrError::Storage(e.to_string()))?;
        Ok(record)
    }

    pub fn delete_job(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
    ) -> Result<(), NeuralOcrError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("actor_id", actor_id)?;
        Self::validate_identifier("id", id)?;

        let mut wtxn = self.env.write_txn().map_err(|e| NeuralOcrError::Storage(e.to_string()))?;
        let key = Self::tenant_key(tenant_id, id);
        let existing = self
            .jobs
            .get(&wtxn, &key)
            .map_err(|e| NeuralOcrError::Storage(e.to_string()))?
            .ok_or_else(|| NeuralOcrError::NotFound(id.to_string()))?;

        self.jobs.delete(&mut wtxn, &key).map_err(|e| NeuralOcrError::Storage(e.to_string()))?;

        let prefix = Self::tenant_prefix(tenant_id);
        let mut stale_idem_keys = Vec::new();
        for item in self
            .idempotency
            .prefix_iter(&wtxn, &prefix)
            .map_err(|e| NeuralOcrError::Storage(e.to_string()))?
        {
            let (idem_key, target_id) = item.map_err(|e| NeuralOcrError::Storage(e.to_string()))?;
            if target_id == id {
                stale_idem_keys.push(idem_key.to_string());
            }
        }
        for stale_key in stale_idem_keys {
            self.idempotency
                .delete(&mut wtxn, &stale_key)
                .map_err(|e| NeuralOcrError::Storage(e.to_string()))?;
        }

        let now = Self::now_secs();
        let event = Self::build_event(
            tenant_id,
            actor_id,
            id,
            "job.deleted",
            now,
            serde_json::json!({
                "job_id": existing.id,
                "filename": existing.filename,
                "version": existing.version,
                "table": TABLE_NAME,
            }),
        );
        let event_key = Self::tenant_key(tenant_id, &event.id);
        self.events
            .put(&mut wtxn, &event_key, &event)
            .map_err(|e| NeuralOcrError::Storage(e.to_string()))?;

        wtxn.commit().map_err(|e| NeuralOcrError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn set_degraded(
        &self,
        tenant_id: &str,
        actor_id: &str,
        degraded: bool,
    ) -> Result<(), NeuralOcrError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("actor_id", actor_id)?;

        let mut wtxn = self.env.write_txn().map_err(|e| NeuralOcrError::Storage(e.to_string()))?;
        let key = Self::tenant_key(tenant_id, "mode");
        self.degraded
            .put(&mut wtxn, &key, &degraded)
            .map_err(|e| NeuralOcrError::Storage(e.to_string()))?;

        let now = Self::now_secs();
        let event = Self::build_event(
            tenant_id,
            actor_id,
            tenant_id,
            "tenant.degraded_mode_changed",
            now,
            serde_json::json!({
                "degraded": degraded,
                "table": TABLE_NAME,
            }),
        );
        let event_key = Self::tenant_key(tenant_id, &event.id);
        self.events
            .put(&mut wtxn, &event_key, &event)
            .map_err(|e| NeuralOcrError::Storage(e.to_string()))?;

        wtxn.commit().map_err(|e| NeuralOcrError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn is_degraded(&self, tenant_id: &str) -> Result<bool, NeuralOcrError> {
        Self::validate_identifier("tenant_id", tenant_id)?;

        let rtxn = self.env.read_txn().map_err(|e| NeuralOcrError::Storage(e.to_string()))?;
        let key = Self::tenant_key(tenant_id, "mode");
        Ok(self
            .degraded
            .get(&rtxn, &key)
            .map_err(|e| NeuralOcrError::Storage(e.to_string()))?
            .unwrap_or(false))
    }

    pub fn list_events(&self, tenant_id: &str) -> Result<Vec<CloudEventEnvelope>, NeuralOcrError> {
        Self::validate_identifier("tenant_id", tenant_id)?;

        let rtxn = self.env.read_txn().map_err(|e| NeuralOcrError::Storage(e.to_string()))?;
        let prefix = Self::tenant_prefix(tenant_id);
        let mut results = Vec::new();
        for item in self
            .events
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| NeuralOcrError::Storage(e.to_string()))?
        {
            let (_, event) = item.map_err(|e| NeuralOcrError::Storage(e.to_string()))?;
            results.push(event);
        }
        Ok(results)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn sample_word(text: &str, confidence: f32) -> WordBox {
        WordBox { text: text.to_string(), x: 0.1, y: 0.2, width: 0.3, height: 0.05, confidence }
    }

    fn sample_input(avg_confidence: f32, ms_per_page: u64) -> CreateOcrJobInput {
        CreateOcrJobInput {
            filename: "invoice_2026.pdf".to_string(),
            mime_type: "application/pdf".to_string(),
            page_count: 3,
            avg_confidence,
            ms_per_page,
            words: vec![sample_word("Total", avg_confidence), sample_word("$420.00", 0.95)],
            table_rows: vec![
                vec!["Item".to_string(), "Amount".to_string()],
                vec!["Hosting".to_string(), "$300.00".to_string()],
                vec!["Support".to_string(), "$120.00".to_string()],
            ],
        }
    }

    #[test]
    fn crud_lifecycle_works() {
        let dir = tempdir().expect("tempdir");
        let store = NeuralOcrStore::open(dir.path()).expect("open");

        let created =
            store.create_job("tenant-a", "actor-1", sample_input(0.93, 120), None).expect("create");
        assert_eq!(created.version, 1);
        assert_eq!(created.engine, "tesseract_fast");
        assert!(created.sla_met);
        assert_eq!(created.created_by, "actor-1");
        assert_eq!(created.content_sha256.len(), 64);

        let fetched = store.get_job("tenant-a", &created.id).expect("get");
        assert_eq!(fetched, created);

        let listed = store.list_jobs("tenant-a").expect("list");
        assert_eq!(listed.len(), 1);

        let updated = store
            .update_job(
                "tenant-a",
                "actor-2",
                &created.id,
                UpdateOcrJobInput {
                    expected_version: 1,
                    status: Some("verified".to_string()),
                    ms_per_page: Some(210),
                    avg_confidence: Some(0.62),
                },
            )
            .expect("update");
        assert_eq!(updated.version, 2);
        assert_eq!(updated.status, "verified");
        assert_eq!(updated.engine, "paddle_ocr");
        assert!(!updated.sla_met);
        assert_eq!(updated.updated_by, "actor-2");
        assert_ne!(updated.content_sha256, created.content_sha256);

        store.delete_job("tenant-a", "actor-2", &created.id).expect("delete");
        assert!(matches!(store.get_job("tenant-a", &created.id), Err(NeuralOcrError::NotFound(_))));
    }

    #[test]
    fn restart_persistence_preserves_jobs_and_events() {
        let dir = tempdir().expect("tempdir");
        let job_id;
        let sha;
        {
            let store = NeuralOcrStore::open(dir.path()).expect("open 1");
            let job = store
                .create_job("tenant-persist", "actor-1", sample_input(0.88, 150), None)
                .expect("create");
            job_id = job.id.clone();
            sha = job.content_sha256.clone();
            store.set_degraded("tenant-persist", "actor-1", true).expect("set degraded");
        }

        let reopened = NeuralOcrStore::open(dir.path()).expect("open 2");
        let fetched = reopened.get_job("tenant-persist", &job_id).expect("get after reopen");
        assert_eq!(fetched.content_sha256, sha);
        assert_eq!(fetched.engine, "surya_layout");
        assert!(reopened.is_degraded("tenant-persist").expect("is degraded"));
        assert_eq!(reopened.list_events("tenant-persist").expect("events").len(), 2);
    }

    #[test]
    fn confidence_routed_four_tier_engine_selection() {
        assert_eq!(NeuralOcrStore::select_engine(0.95), "tesseract_fast");
        assert_eq!(NeuralOcrStore::select_engine(0.90), "tesseract_fast");
        assert_eq!(NeuralOcrStore::select_engine(0.89), "surya_layout");
        assert_eq!(NeuralOcrStore::select_engine(0.75), "surya_layout");
        assert_eq!(NeuralOcrStore::select_engine(0.74), "paddle_ocr");
        assert_eq!(NeuralOcrStore::select_engine(0.55), "paddle_ocr");
        assert_eq!(NeuralOcrStore::select_engine(0.54), "minicpm_v_vlm");
        assert_eq!(NeuralOcrStore::select_engine(0.0), "minicpm_v_vlm");
    }

    #[test]
    fn markdown_table_rendering_is_deterministic() {
        let rows = vec![
            vec!["Col A".to_string(), "Col B".to_string()],
            vec!["val|1".to_string(), "val\n2".to_string()],
            vec!["only_one".to_string()],
        ];
        let rendered = NeuralOcrStore::render_markdown_table(&rows);
        assert_eq!(
            rendered,
            "| Col A | Col B |\n| --- | --- |\n| val\\|1 | val 2 |\n| only_one |  |"
        );
        assert_eq!(NeuralOcrStore::render_markdown_table(&[]), "");
    }

    #[test]
    fn word_box_validation_rejects_invalid_bounds_and_empty_text() {
        let dir = tempdir().expect("tempdir");
        let store = NeuralOcrStore::open(dir.path()).expect("open");

        let mut bad_empty = sample_input(0.9, 100);
        bad_empty.words[0].text = "   ".to_string();
        assert!(matches!(
            store.create_job("t1", "a1", bad_empty, None),
            Err(NeuralOcrError::Validation(_))
        ));

        let mut bad_coord = sample_input(0.9, 100);
        bad_coord.words[0].x = 1.01;
        assert!(matches!(
            store.create_job("t1", "a1", bad_coord, None),
            Err(NeuralOcrError::Validation(_))
        ));

        let mut bad_neg = sample_input(0.9, 100);
        bad_neg.words[0].height = -0.1;
        assert!(matches!(
            store.create_job("t1", "a1", bad_neg, None),
            Err(NeuralOcrError::Validation(_))
        ));

        let mut bad_conf = sample_input(0.9, 100);
        bad_conf.words[0].confidence = f32::NAN;
        assert!(matches!(
            store.create_job("t1", "a1", bad_conf, None),
            Err(NeuralOcrError::Validation(_))
        ));
    }

    #[test]
    fn sla_threshold_is_strictly_under_180_ms_per_page() {
        let dir = tempdir().expect("tempdir");
        let store = NeuralOcrStore::open(dir.path()).expect("open");

        let fast = store.create_job("t1", "a1", sample_input(0.92, 179), None).expect("fast");
        let boundary =
            store.create_job("t1", "a1", sample_input(0.92, 180), None).expect("boundary");
        let slow = store.create_job("t1", "a1", sample_input(0.92, 240), None).expect("slow");

        assert!(fast.sla_met);
        assert!(!boundary.sla_met);
        assert!(!slow.sla_met);
    }

    #[test]
    fn idor_tenant_isolation_blocks_cross_tenant_access() {
        let dir = tempdir().expect("tempdir");
        let store = NeuralOcrStore::open(dir.path()).expect("open");

        let job =
            store.create_job("tenant-a", "actor-a", sample_input(0.91, 90), None).expect("ok");

        assert!(matches!(store.get_job("tenant-b", &job.id), Err(NeuralOcrError::NotFound(_))));
        assert!(store.list_jobs("tenant-b").expect("list b").is_empty());
        assert!(matches!(
            store.update_job(
                "tenant-b",
                "actor-b",
                &job.id,
                UpdateOcrJobInput {
                    expected_version: 1,
                    status: Some("hijacked".to_string()),
                    ms_per_page: None,
                    avg_confidence: None,
                },
            ),
            Err(NeuralOcrError::NotFound(_))
        ));
        assert!(matches!(
            store.delete_job("tenant-b", "actor-b", &job.id),
            Err(NeuralOcrError::NotFound(_))
        ));
        assert!(store.list_events("tenant-b").expect("events b").is_empty());
    }

    #[test]
    fn optimistic_locking_returns_version_conflict() {
        let dir = tempdir().expect("tempdir");
        let store = NeuralOcrStore::open(dir.path()).expect("open");

        let job = store.create_job("t1", "a1", sample_input(0.90, 100), None).expect("create");
        let err = store
            .update_job(
                "t1",
                "a1",
                &job.id,
                UpdateOcrJobInput {
                    expected_version: 99,
                    status: Some("failed".to_string()),
                    ms_per_page: None,
                    avg_confidence: None,
                },
            )
            .expect_err("conflict expected");
        assert!(matches!(err, NeuralOcrError::VersionConflict { expected: 99, actual: 1 }));
    }

    #[test]
    fn idempotency_key_replays_existing_job_without_duplicates() {
        let dir = tempdir().expect("tempdir");
        let store = NeuralOcrStore::open(dir.path()).expect("open");

        let first =
            store.create_job("t1", "a1", sample_input(0.92, 100), Some("idem-xyz")).expect("first");
        let second = store
            .create_job("t1", "a1", sample_input(0.40, 300), Some("idem-xyz"))
            .expect("second");

        assert_eq!(first.id, second.id);
        assert_eq!(first.engine, second.engine);
        assert_eq!(store.list_jobs("t1").expect("list").len(), 1);
        assert_eq!(store.list_events("t1").expect("events").len(), 1);
    }

    #[test]
    fn degraded_mode_is_tenant_scoped_and_audited() {
        let dir = tempdir().expect("tempdir");
        let store = NeuralOcrStore::open(dir.path()).expect("open");

        assert!(!store.is_degraded("tenant-a").expect("default false"));
        store.set_degraded("tenant-a", "ops", true).expect("enable");
        assert!(store.is_degraded("tenant-a").expect("enabled"));
        assert!(!store.is_degraded("tenant-b").expect("b unaffected"));

        store.set_degraded("tenant-a", "ops", false).expect("disable");
        assert!(!store.is_degraded("tenant-a").expect("disabled"));

        let events = store.list_events("tenant-a").expect("events");
        assert_eq!(events.len(), 2);
        assert!(events.iter().all(|e| e.action == "tenant.degraded_mode_changed"));
    }

    #[test]
    fn cascading_delete_prevents_resurrection_and_preserves_events() {
        let dir = tempdir().expect("tempdir");
        let store = NeuralOcrStore::open(dir.path()).expect("open");

        let job = store
            .create_job("t1", "a1", sample_input(0.80, 110), Some("idem-del"))
            .expect("create");
        store.delete_job("t1", "a2", &job.id).expect("delete");

        assert!(matches!(store.get_job("t1", &job.id), Err(NeuralOcrError::NotFound(_))));
        assert!(store.list_jobs("t1").expect("list").is_empty());

        let events = store.list_events("t1").expect("events");
        assert_eq!(events.len(), 2);
        let actions: Vec<&str> = events.iter().map(|e| e.action.as_str()).collect();
        assert!(actions.contains(&"job.created"));
        assert!(actions.contains(&"job.deleted"));
        assert!(events.iter().all(|e| {
            e.specversion == "1.0"
                && e.event_type == CLOUDEVENT_TYPE
                && e.contract_id == CONTRACT_ID
                && e.subject == job.id
        }));

        let recreated = store
            .create_job("t1", "a1", sample_input(0.80, 110), Some("idem-del"))
            .expect("recreate after delete");
        assert_ne!(recreated.id, job.id);
    }

    #[test]
    fn constants_match_r24_f30_contract() {
        assert_eq!(FEATURE_ID, "R24-F30");
        assert_eq!(CONTRACT_ID, "contracts.pdf.ops.http.v1");
        assert_eq!(CLOUDEVENT_TYPE, "com.strataiq.r24.r34_neural_ocr_r43_attachment_ingestion.v1");
        assert_eq!(TABLE_NAME, "granola_ocr_extraction_jobs_f30");
    }
}
