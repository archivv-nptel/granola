//! Granola `R24-F24` — R01 Deterministic PDF & Branded Report Export (`contracts.pdf.render.http.v1`).
//!
//! Provides ACID LMDB (`heed`) persistence for deterministic PDF export jobs
//! (`granola_document_export_jobs_f24`) with Kahn's algorithm section DAG validation,
//! canonical AST SHA-256 content hashing, caller-supplied HMAC-SHA256 attestation with
//! constant-time verification, strict job lifecycle state transitions, optimistic locking,
//! `Idempotency-Key` deduplication, per-tenant `[SES-2]` degraded-mode flags, cascading deletes
//! without resurrection, and an immutable CloudEvents 1.0 audit ledger.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use heed::types::{SerdeJson, Str};
use heed::{Database, Env, EnvOpenOptions, WithoutTls};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub const FEATURE_ID: &str = "R24-F24";
pub const CONTRACT_ID: &str = "contracts.pdf.render.http.v1";
pub const CLOUDEVENT_TYPE: &str = "com.strataiq.r24.r01_deterministic_pdf_branded_report_export.v1";
pub const TABLE_NAME: &str = "granola_document_export_jobs_f24";

const MAX_LMDB_DBS: u32 = 8;
const LMDB_MAP_SIZE: usize = 64 * 1024 * 1024;
const VALID_PDF_PROFILES: &[&str] = &["PDF/A-1b", "PDF/A-2b", "PDF/A-3b"];

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Error)]
pub enum PdfExportError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("cycle detected in report section DAG: {0}")]
    CycleDetected(String),
    #[error("invalid status transition: {0}")]
    InvalidTransition(String),
    #[error("export job not found: {0}")]
    NotFound(String),
    #[error("version conflict: expected {expected}, actual {actual}")]
    VersionConflict { expected: u64, actual: u64 },
    #[error("storage error: {0}")]
    Storage(String),
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum ExportJobStatus {
    Queued,
    Rendering,
    Completed,
    Failed,
}

impl ExportJobStatus {
    pub fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Queued, Self::Rendering)
                | (Self::Rendering, Self::Completed | Self::Failed)
                | (Self::Failed, Self::Queued)
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReportSection {
    pub section_id: String,
    pub title: String,
    #[serde(default)]
    pub depends_on: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateExportJobInput {
    pub template_id: String,
    pub brand_theme: String,
    pub pdf_profile: String,
    #[serde(default)]
    pub sections: Vec<ReportSection>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateExportJobInput {
    pub expected_version: u64,
    #[serde(default)]
    pub status: Option<ExportJobStatus>,
    #[serde(default)]
    pub render_duration_ms: Option<u64>,
    #[serde(default)]
    pub artifact_uri: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PdfExportJobRecord {
    pub job_id: String,
    pub tenant_id: String,
    pub template_id: String,
    pub brand_theme: String,
    pub pdf_profile: String,
    pub status: ExportJobStatus,
    pub sections: Vec<ReportSection>,
    pub section_order: Vec<String>,
    pub content_sha256: String,
    pub attestation_hmac: String,
    pub render_duration_ms: Option<u64>,
    pub artifact_uri: Option<String>,
    pub version: u64,
    pub created_by: String,
    pub created_at: u64,
    pub updated_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudEventEnvelope {
    pub specversion: String,
    pub id: String,
    #[serde(rename = "type")]
    pub event_type: String,
    pub source: String,
    pub subject: String,
    pub time: u64,
    pub datacontenttype: String,
    pub tenant_id: String,
    pub data: serde_json::Value,
}

#[derive(Serialize)]
struct CanonicalSection<'a> {
    section_id: &'a str,
    title: &'a str,
    depends_on: Vec<&'a str>,
}

#[derive(Serialize)]
struct CanonicalAst<'a> {
    tenant_id: &'a str,
    template_id: &'a str,
    brand_theme: &'a str,
    pdf_profile: &'a str,
    section_order: &'a [String],
    sections: Vec<CanonicalSection<'a>>,
}

pub struct PdfExportStore {
    env: Env<WithoutTls>,
    jobs: Database<'static, Str, SerdeJson<PdfExportJobRecord>>,
    idempotency: Database<'static, Str, SerdeJson<String>>,
    events: Database<'static, Str, SerdeJson<CloudEventEnvelope>>,
    degraded: Database<'static, Str, SerdeJson<bool>>,
}

impl PdfExportStore {
    pub fn open(path: &Path) -> Result<Self, PdfExportError> {
        fs::create_dir_all(path).map_err(|e| PdfExportError::Storage(e.to_string()))?;
        let mut options = EnvOpenOptions::new().read_txn_without_tls();
        options.map_size(LMDB_MAP_SIZE).max_dbs(MAX_LMDB_DBS);
        // SAFETY: Environment is owned exclusively by this store instance with WithoutTls enabled.
        let env =
            unsafe { options.open(path) }.map_err(|e| PdfExportError::Storage(e.to_string()))?;
        let wtxn = env.write_txn().map_err(|e| PdfExportError::Storage(e.to_string()))?;
        let heed::CommitOrAbort::Commit((jobs, idempotency, events, degraded)) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, heed::Error> {
                let jobs = dbo.create_database(wtxn, Some("granola_f24_jobs"))?;
                let idempotency = dbo.create_database(wtxn, Some("granola_f24_idempotency"))?;
                let events = dbo.create_database(wtxn, Some("granola_f24_events"))?;
                let degraded = dbo.create_database(wtxn, Some("granola_f24_degraded"))?;
                Ok(heed::CommitOrAbort::<_, ()>::Commit((jobs, idempotency, events, degraded)))
            })
            .map_err(|e| PdfExportError::Storage(format!("lmdb init failed: {e:?}")))?
        else {
            return Err(PdfExportError::Storage("lmdb init aborted".to_string()));
        };
        Ok(Self { env, jobs, idempotency, events, degraded })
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

    fn validate_non_empty(field: &str, value: &str) -> Result<(), PdfExportError> {
        if value.trim().is_empty() {
            return Err(PdfExportError::Validation(format!("{field} must not be empty")));
        }
        Ok(())
    }

    fn validate_signing_secret(signing_secret: &[u8]) -> Result<(), PdfExportError> {
        if signing_secret.is_empty() {
            return Err(PdfExportError::Validation("signing_secret must not be empty".to_string()));
        }
        Ok(())
    }

    fn validate_pdf_profile(pdf_profile: &str) -> Result<(), PdfExportError> {
        if !VALID_PDF_PROFILES.contains(&pdf_profile) {
            return Err(PdfExportError::Validation(format!(
                "unsupported pdf_profile '{pdf_profile}'; expected one of {VALID_PDF_PROFILES:?}"
            )));
        }
        Ok(())
    }

    /// Validates the report section DAG using Kahn's algorithm and returns a deterministic
    /// topological ordering of `section_id`s (lexicographical tie-breaking).
    fn topological_sort_sections(
        sections: &[ReportSection],
    ) -> Result<Vec<String>, PdfExportError> {
        if sections.is_empty() {
            return Err(PdfExportError::Validation(
                "sections must contain at least one entry".to_string(),
            ));
        }

        let mut section_ids: BTreeSet<&str> = BTreeSet::new();
        for section in sections {
            Self::validate_non_empty("section_id", &section.section_id)?;
            Self::validate_non_empty("section.title", &section.title)?;
            if !section_ids.insert(section.section_id.as_str()) {
                return Err(PdfExportError::Validation(format!(
                    "duplicate section_id '{}'",
                    section.section_id
                )));
            }
        }

        let mut in_degree: BTreeMap<String, usize> = BTreeMap::new();
        let mut adjacency: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for section in sections {
            in_degree.entry(section.section_id.clone()).or_insert(0);
            adjacency.entry(section.section_id.clone()).or_default();
        }

        for section in sections {
            let mut seen_deps: BTreeSet<&str> = BTreeSet::new();
            for dep in &section.depends_on {
                if dep == &section.section_id {
                    return Err(PdfExportError::CycleDetected(format!(
                        "section '{}' depends on itself",
                        section.section_id
                    )));
                }
                if !section_ids.contains(dep.as_str()) {
                    return Err(PdfExportError::Validation(format!(
                        "section '{}' depends on unknown section '{dep}'",
                        section.section_id
                    )));
                }
                if seen_deps.insert(dep.as_str()) {
                    adjacency.entry(dep.clone()).or_default().insert(section.section_id.clone());
                    if let Some(deg) = in_degree.get_mut(&section.section_id) {
                        *deg += 1;
                    }
                }
            }
        }

        let mut queue: BTreeSet<String> = in_degree
            .iter()
            .filter_map(|(id, &deg)| if deg == 0 { Some(id.clone()) } else { None })
            .collect();
        let mut ordered = Vec::with_capacity(sections.len());

        while let Some(current) = queue.pop_first() {
            ordered.push(current.clone());
            if let Some(dependents) = adjacency.get(&current) {
                for next in dependents {
                    if let Some(deg) = in_degree.get_mut(next) {
                        *deg -= 1;
                        if *deg == 0 {
                            queue.insert(next.clone());
                        }
                    }
                }
            }
        }

        if ordered.len() != sections.len() {
            return Err(PdfExportError::CycleDetected(
                "report section graph contains a cycle".to_string(),
            ));
        }

        Ok(ordered)
    }

    fn compute_content_sha256(
        tenant_id: &str,
        template_id: &str,
        brand_theme: &str,
        pdf_profile: &str,
        section_order: &[String],
        sections: &[ReportSection],
    ) -> Result<String, PdfExportError> {
        let section_map: BTreeMap<&str, &ReportSection> =
            sections.iter().map(|s| (s.section_id.as_str(), s)).collect();

        let mut canonical_sections = Vec::with_capacity(section_order.len());
        for section_id in section_order {
            let section = section_map.get(section_id.as_str()).ok_or_else(|| {
                PdfExportError::Validation(format!(
                    "section '{section_id}' missing from canonical AST"
                ))
            })?;
            let deps_set: BTreeSet<&str> = section.depends_on.iter().map(String::as_str).collect();
            canonical_sections.push(CanonicalSection {
                section_id: &section.section_id,
                title: &section.title,
                depends_on: deps_set.into_iter().collect(),
            });
        }

        let ast = CanonicalAst {
            tenant_id,
            template_id,
            brand_theme,
            pdf_profile,
            section_order,
            sections: canonical_sections,
        };
        let bytes = serde_json::to_vec(&ast)
            .map_err(|e| PdfExportError::Storage(format!("canonical AST serialization: {e}")))?;

        let mut hasher = Sha256::new();
        hasher.update(&bytes);
        Ok(hex::encode(hasher.finalize()))
    }

    fn attestation_message(tenant_id: &str, job_id: &str, content_sha256: &str) -> String {
        format!("granola:r24-f24:attestation:v1|{tenant_id}|{job_id}|{content_sha256}")
    }

    fn compute_attestation_hmac(
        signing_secret: &[u8],
        tenant_id: &str,
        job_id: &str,
        content_sha256: &str,
    ) -> Result<String, PdfExportError> {
        Self::validate_signing_secret(signing_secret)?;
        let mut mac = HmacSha256::new_from_slice(signing_secret)
            .map_err(|e| PdfExportError::Validation(format!("invalid signing secret: {e}")))?;
        let msg = Self::attestation_message(tenant_id, job_id, content_sha256);
        mac.update(msg.as_bytes());
        Ok(hex::encode(mac.finalize().into_bytes()))
    }

    fn build_event(
        tenant_id: &str,
        job_id: &str,
        action: &str,
        actor_id: &str,
        version: u64,
        timestamp: u64,
        extra: serde_json::Value,
    ) -> CloudEventEnvelope {
        CloudEventEnvelope {
            specversion: "1.0".to_string(),
            id: Uuid::new_v4().to_string(),
            event_type: CLOUDEVENT_TYPE.to_string(),
            source: format!("urn:granola:{FEATURE_ID}:{CONTRACT_ID}"),
            subject: format!("{TABLE_NAME}/{job_id}"),
            time: timestamp,
            datacontenttype: "application/json".to_string(),
            tenant_id: tenant_id.to_string(),
            data: serde_json::json!({
                "action": action,
                "actor_id": actor_id,
                "job_id": job_id,
                "version": version,
                "details": extra,
            }),
        }
    }

    pub fn create_job(
        &self,
        tenant_id: &str,
        actor_id: &str,
        input: CreateExportJobInput,
        signing_secret: &[u8],
        idempotency_key: Option<&str>,
    ) -> Result<PdfExportJobRecord, PdfExportError> {
        Self::validate_non_empty("tenant_id", tenant_id)?;
        Self::validate_non_empty("actor_id", actor_id)?;
        Self::validate_non_empty("template_id", &input.template_id)?;
        Self::validate_non_empty("brand_theme", &input.brand_theme)?;
        Self::validate_pdf_profile(&input.pdf_profile)?;
        Self::validate_signing_secret(signing_secret)?;

        let section_order = Self::topological_sort_sections(&input.sections)?;
        let content_sha256 = Self::compute_content_sha256(
            tenant_id,
            &input.template_id,
            &input.brand_theme,
            &input.pdf_profile,
            &section_order,
            &input.sections,
        )?;

        let mut wtxn = self.env.write_txn().map_err(|e| PdfExportError::Storage(e.to_string()))?;

        if let Some(idem_key) = idempotency_key {
            Self::validate_non_empty("idempotency_key", idem_key)?;
            let scoped_idem_key = Self::tenant_key(tenant_id, idem_key);
            if let Some(existing_job_id) = self
                .idempotency
                .get(&wtxn, &scoped_idem_key)
                .map_err(|e| PdfExportError::Storage(e.to_string()))?
            {
                let existing_key = Self::tenant_key(tenant_id, &existing_job_id);
                if let Some(existing_record) = self
                    .jobs
                    .get(&wtxn, &existing_key)
                    .map_err(|e| PdfExportError::Storage(e.to_string()))?
                {
                    return Ok(existing_record);
                }
            }
        }

        let job_id = Uuid::new_v4().to_string();
        let attestation_hmac =
            Self::compute_attestation_hmac(signing_secret, tenant_id, &job_id, &content_sha256)?;
        let now = Self::now_secs();

        let record = PdfExportJobRecord {
            job_id: job_id.clone(),
            tenant_id: tenant_id.to_string(),
            template_id: input.template_id,
            brand_theme: input.brand_theme,
            pdf_profile: input.pdf_profile,
            status: ExportJobStatus::Queued,
            sections: input.sections,
            section_order,
            content_sha256,
            attestation_hmac,
            render_duration_ms: None,
            artifact_uri: None,
            version: 1,
            created_by: actor_id.to_string(),
            created_at: now,
            updated_at: now,
        };

        let job_key = Self::tenant_key(tenant_id, &job_id);
        self.jobs
            .put(&mut wtxn, &job_key, &record)
            .map_err(|e| PdfExportError::Storage(e.to_string()))?;

        if let Some(idem_key) = idempotency_key {
            let scoped_idem_key = Self::tenant_key(tenant_id, idem_key);
            self.idempotency
                .put(&mut wtxn, &scoped_idem_key, &job_id)
                .map_err(|e| PdfExportError::Storage(e.to_string()))?;
        }

        let event = Self::build_event(
            tenant_id,
            &job_id,
            "export_job.created",
            actor_id,
            record.version,
            now,
            serde_json::json!({
                "pdf_profile": record.pdf_profile,
                "content_sha256": record.content_sha256,
                "section_count": record.section_order.len(),
            }),
        );
        let event_key = Self::tenant_key(tenant_id, &format!("{now:020}\0{}", event.id));
        self.events
            .put(&mut wtxn, &event_key, &event)
            .map_err(|e| PdfExportError::Storage(e.to_string()))?;

        wtxn.commit().map_err(|e| PdfExportError::Storage(e.to_string()))?;
        Ok(record)
    }

    pub fn get_job(&self, tenant_id: &str, id: &str) -> Result<PdfExportJobRecord, PdfExportError> {
        Self::validate_non_empty("tenant_id", tenant_id)?;
        Self::validate_non_empty("id", id)?;
        let rtxn = self.env.read_txn().map_err(|e| PdfExportError::Storage(e.to_string()))?;
        let key = Self::tenant_key(tenant_id, id);
        self.jobs
            .get(&rtxn, &key)
            .map_err(|e| PdfExportError::Storage(e.to_string()))?
            .ok_or_else(|| PdfExportError::NotFound(id.to_string()))
    }

    pub fn list_jobs(&self, tenant_id: &str) -> Result<Vec<PdfExportJobRecord>, PdfExportError> {
        Self::validate_non_empty("tenant_id", tenant_id)?;
        let rtxn = self.env.read_txn().map_err(|e| PdfExportError::Storage(e.to_string()))?;
        let prefix = Self::tenant_prefix(tenant_id);
        let iter = self
            .jobs
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| PdfExportError::Storage(e.to_string()))?;
        let mut results = Vec::new();
        for entry in iter {
            let (_, record) = entry.map_err(|e| PdfExportError::Storage(e.to_string()))?;
            results.push(record);
        }
        Ok(results)
    }

    pub fn update_job(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        input: UpdateExportJobInput,
    ) -> Result<PdfExportJobRecord, PdfExportError> {
        Self::validate_non_empty("tenant_id", tenant_id)?;
        Self::validate_non_empty("actor_id", actor_id)?;
        Self::validate_non_empty("id", id)?;

        let mut wtxn = self.env.write_txn().map_err(|e| PdfExportError::Storage(e.to_string()))?;
        let key = Self::tenant_key(tenant_id, id);
        let mut record = self
            .jobs
            .get(&wtxn, &key)
            .map_err(|e| PdfExportError::Storage(e.to_string()))?
            .ok_or_else(|| PdfExportError::NotFound(id.to_string()))?;

        if record.version != input.expected_version {
            return Err(PdfExportError::VersionConflict {
                expected: input.expected_version,
                actual: record.version,
            });
        }

        if let Some(next_status) = input.status {
            if !record.status.can_transition_to(next_status) {
                return Err(PdfExportError::InvalidTransition(format!(
                    "{:?} -> {:?}",
                    record.status, next_status
                )));
            }
            record.status = next_status;
        }

        if let Some(duration) = input.render_duration_ms {
            record.render_duration_ms = Some(duration);
        }
        if let Some(uri) = input.artifact_uri {
            Self::validate_non_empty("artifact_uri", &uri)?;
            record.artifact_uri = Some(uri);
        }

        let now = Self::now_secs();
        record.version += 1;
        record.updated_at = now;

        self.jobs
            .put(&mut wtxn, &key, &record)
            .map_err(|e| PdfExportError::Storage(e.to_string()))?;

        let event = Self::build_event(
            tenant_id,
            id,
            "export_job.updated",
            actor_id,
            record.version,
            now,
            serde_json::json!({
                "status": record.status,
                "render_duration_ms": record.render_duration_ms,
                "artifact_uri": record.artifact_uri,
            }),
        );
        let event_key = Self::tenant_key(tenant_id, &format!("{now:020}\0{}", event.id));
        self.events
            .put(&mut wtxn, &event_key, &event)
            .map_err(|e| PdfExportError::Storage(e.to_string()))?;

        wtxn.commit().map_err(|e| PdfExportError::Storage(e.to_string()))?;
        Ok(record)
    }

    /// Cascading delete that removes the job record and any idempotency keys pointing to it
    /// (preventing resurrection on replay) while preserving the immutable CloudEvents ledger.
    pub fn delete_job(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
    ) -> Result<(), PdfExportError> {
        Self::validate_non_empty("tenant_id", tenant_id)?;
        Self::validate_non_empty("actor_id", actor_id)?;
        Self::validate_non_empty("id", id)?;

        let mut wtxn = self.env.write_txn().map_err(|e| PdfExportError::Storage(e.to_string()))?;
        let key = Self::tenant_key(tenant_id, id);
        let record = self
            .jobs
            .get(&wtxn, &key)
            .map_err(|e| PdfExportError::Storage(e.to_string()))?
            .ok_or_else(|| PdfExportError::NotFound(id.to_string()))?;

        self.jobs.delete(&mut wtxn, &key).map_err(|e| PdfExportError::Storage(e.to_string()))?;

        let prefix = Self::tenant_prefix(tenant_id);
        let mut stale_idem_keys = Vec::new();
        {
            let iter = self
                .idempotency
                .prefix_iter(&wtxn, &prefix)
                .map_err(|e| PdfExportError::Storage(e.to_string()))?;
            for entry in iter {
                let (k, target_id) = entry.map_err(|e| PdfExportError::Storage(e.to_string()))?;
                if target_id == id {
                    stale_idem_keys.push(k.to_string());
                }
            }
        }
        for stale_key in stale_idem_keys {
            self.idempotency
                .delete(&mut wtxn, &stale_key)
                .map_err(|e| PdfExportError::Storage(e.to_string()))?;
        }

        let now = Self::now_secs();
        let event = Self::build_event(
            tenant_id,
            id,
            "export_job.deleted",
            actor_id,
            record.version,
            now,
            serde_json::json!({
                "final_status": record.status,
                "content_sha256": record.content_sha256,
            }),
        );
        let event_key = Self::tenant_key(tenant_id, &format!("{now:020}\0{}", event.id));
        self.events
            .put(&mut wtxn, &event_key, &event)
            .map_err(|e| PdfExportError::Storage(e.to_string()))?;

        wtxn.commit().map_err(|e| PdfExportError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Performs constant-time HMAC-SHA256 verification of the job's attestation signature and
    /// confirms the canonical AST SHA-256 content hash matches the stored record.
    pub fn verify_export_attestation(
        &self,
        tenant_id: &str,
        id: &str,
        signing_secret: &[u8],
    ) -> Result<bool, PdfExportError> {
        Self::validate_signing_secret(signing_secret)?;
        let record = self.get_job(tenant_id, id)?;

        let recomputed_hash = Self::compute_content_sha256(
            &record.tenant_id,
            &record.template_id,
            &record.brand_theme,
            &record.pdf_profile,
            &record.section_order,
            &record.sections,
        )?;
        if recomputed_hash != record.content_sha256 {
            return Ok(false);
        }

        let Ok(expected_sig) = hex::decode(&record.attestation_hmac) else {
            return Ok(false);
        };

        let mut mac = HmacSha256::new_from_slice(signing_secret)
            .map_err(|e| PdfExportError::Validation(format!("invalid signing secret: {e}")))?;
        let msg = Self::attestation_message(&record.tenant_id, &record.job_id, &recomputed_hash);
        mac.update(msg.as_bytes());
        Ok(mac.verify_slice(&expected_sig).is_ok())
    }

    pub fn set_degraded(&self, tenant_id: &str, degraded: bool) -> Result<(), PdfExportError> {
        Self::validate_non_empty("tenant_id", tenant_id)?;
        let mut wtxn = self.env.write_txn().map_err(|e| PdfExportError::Storage(e.to_string()))?;
        self.degraded
            .put(&mut wtxn, tenant_id, &degraded)
            .map_err(|e| PdfExportError::Storage(e.to_string()))?;
        wtxn.commit().map_err(|e| PdfExportError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn is_degraded(&self, tenant_id: &str) -> Result<bool, PdfExportError> {
        Self::validate_non_empty("tenant_id", tenant_id)?;
        let rtxn = self.env.read_txn().map_err(|e| PdfExportError::Storage(e.to_string()))?;
        let flag = self
            .degraded
            .get(&rtxn, tenant_id)
            .map_err(|e| PdfExportError::Storage(e.to_string()))?;
        Ok(flag.unwrap_or(false))
    }

    pub fn list_events(&self, tenant_id: &str) -> Result<Vec<CloudEventEnvelope>, PdfExportError> {
        Self::validate_non_empty("tenant_id", tenant_id)?;
        let rtxn = self.env.read_txn().map_err(|e| PdfExportError::Storage(e.to_string()))?;
        let prefix = Self::tenant_prefix(tenant_id);
        let iter = self
            .events
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| PdfExportError::Storage(e.to_string()))?;
        let mut results = Vec::new();
        for entry in iter {
            let (_, event) = entry.map_err(|e| PdfExportError::Storage(e.to_string()))?;
            results.push(event);
        }
        Ok(results)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn sample_sections() -> Vec<ReportSection> {
        vec![
            ReportSection {
                section_id: "summary".to_string(),
                title: "Executive Summary".to_string(),
                depends_on: vec![],
            },
            ReportSection {
                section_id: "metrics".to_string(),
                title: "KPI Metrics".to_string(),
                depends_on: vec!["summary".to_string()],
            },
            ReportSection {
                section_id: "appendix".to_string(),
                title: "Appendix".to_string(),
                depends_on: vec!["metrics".to_string()],
            },
        ]
    }

    fn sample_input() -> CreateExportJobInput {
        CreateExportJobInput {
            template_id: "board-pack-v1".to_string(),
            brand_theme: "strata-light".to_string(),
            pdf_profile: "PDF/A-2b".to_string(),
            sections: sample_sections(),
        }
    }

    fn open_temp_store() -> (TempDir, PdfExportStore) {
        let dir = TempDir::new().expect("create temp dir");
        let store = PdfExportStore::open(dir.path()).expect("open store");
        (dir, store)
    }

    #[test]
    fn test_crud_lifecycle() {
        let (_dir, store) = open_temp_store();
        let secret = b"unit-test-hmac-secret-key-01";

        let created = store
            .create_job("tenant-a", "user-1", sample_input(), secret, None)
            .expect("create job");
        assert_eq!(created.version, 1);
        assert_eq!(created.status, ExportJobStatus::Queued);
        assert_eq!(created.pdf_profile, "PDF/A-2b");

        let fetched = store.get_job("tenant-a", &created.job_id).expect("get job");
        assert_eq!(fetched.job_id, created.job_id);

        let all = store.list_jobs("tenant-a").expect("list jobs");
        assert_eq!(all.len(), 1);

        let updated = store
            .update_job(
                "tenant-a",
                "renderer-1",
                &created.job_id,
                UpdateExportJobInput {
                    expected_version: 1,
                    status: Some(ExportJobStatus::Rendering),
                    render_duration_ms: Some(420),
                    artifact_uri: None,
                },
            )
            .expect("update job");
        assert_eq!(updated.version, 2);
        assert_eq!(updated.status, ExportJobStatus::Rendering);
        assert_eq!(updated.render_duration_ms, Some(420));

        store.delete_job("tenant-a", "user-1", &created.job_id).expect("delete job");
        assert!(matches!(
            store.get_job("tenant-a", &created.job_id),
            Err(PdfExportError::NotFound(_))
        ));
    }

    #[test]
    fn test_kahn_dag_valid_deterministic_order() {
        let (_dir, store) = open_temp_store();
        let secret = b"unit-test-hmac-secret-key-02";

        let input_a = CreateExportJobInput {
            template_id: "t1".to_string(),
            brand_theme: "dark".to_string(),
            pdf_profile: "PDF/A-1b".to_string(),
            sections: vec![
                ReportSection {
                    section_id: "c".to_string(),
                    title: "C".to_string(),
                    depends_on: vec!["b".to_string(), "a".to_string()],
                },
                ReportSection {
                    section_id: "b".to_string(),
                    title: "B".to_string(),
                    depends_on: vec![],
                },
                ReportSection {
                    section_id: "a".to_string(),
                    title: "A".to_string(),
                    depends_on: vec![],
                },
            ],
        };
        let input_b = CreateExportJobInput {
            template_id: "t1".to_string(),
            brand_theme: "dark".to_string(),
            pdf_profile: "PDF/A-1b".to_string(),
            sections: vec![
                ReportSection {
                    section_id: "a".to_string(),
                    title: "A".to_string(),
                    depends_on: vec![],
                },
                ReportSection {
                    section_id: "b".to_string(),
                    title: "B".to_string(),
                    depends_on: vec![],
                },
                ReportSection {
                    section_id: "c".to_string(),
                    title: "C".to_string(),
                    depends_on: vec!["a".to_string(), "b".to_string()],
                },
            ],
        };

        let job_a =
            store.create_job("tenant-a", "user-1", input_a, secret, None).expect("create job a");
        let job_b =
            store.create_job("tenant-a", "user-1", input_b, secret, None).expect("create job b");

        assert_eq!(job_a.section_order, vec!["a", "b", "c"]);
        assert_eq!(job_b.section_order, vec!["a", "b", "c"]);
        assert_eq!(job_a.content_sha256, job_b.content_sha256);
    }

    #[test]
    fn test_kahn_dag_rejects_cycle_and_missing_dep() {
        let (_dir, store) = open_temp_store();
        let secret = b"unit-test-hmac-secret-key-03";

        let cyclic = CreateExportJobInput {
            template_id: "t-cycle".to_string(),
            brand_theme: "light".to_string(),
            pdf_profile: "PDF/A-3b".to_string(),
            sections: vec![
                ReportSection {
                    section_id: "s1".to_string(),
                    title: "S1".to_string(),
                    depends_on: vec!["s2".to_string()],
                },
                ReportSection {
                    section_id: "s2".to_string(),
                    title: "S2".to_string(),
                    depends_on: vec!["s1".to_string()],
                },
            ],
        };
        assert!(matches!(
            store.create_job("tenant-a", "user-1", cyclic, secret, None),
            Err(PdfExportError::CycleDetected(_))
        ));

        let missing_dep = CreateExportJobInput {
            template_id: "t-missing".to_string(),
            brand_theme: "light".to_string(),
            pdf_profile: "PDF/A-3b".to_string(),
            sections: vec![ReportSection {
                section_id: "s1".to_string(),
                title: "S1".to_string(),
                depends_on: vec!["nonexistent".to_string()],
            }],
        };
        assert!(matches!(
            store.create_job("tenant-a", "user-1", missing_dep, secret, None),
            Err(PdfExportError::Validation(_))
        ));
    }

    #[test]
    fn test_hmac_attestation_verify_pass_and_fail() {
        let (_dir, store) = open_temp_store();
        let secret = b"unit-test-hmac-secret-key-04";
        let wrong_secret = b"wrong-hmac-secret-key-04";

        let job = store
            .create_job("tenant-a", "user-1", sample_input(), secret, None)
            .expect("create job");

        assert!(store
            .verify_export_attestation("tenant-a", &job.job_id, secret)
            .expect("verify pass"));
        assert!(!store
            .verify_export_attestation("tenant-a", &job.job_id, wrong_secret)
            .expect("verify fail"));
        assert!(matches!(
            store.verify_export_attestation("tenant-a", &job.job_id, b""),
            Err(PdfExportError::Validation(_))
        ));
    }

    #[test]
    fn test_state_machine_valid_transitions() {
        let (_dir, store) = open_temp_store();
        let secret = b"unit-test-hmac-secret-key-05";
        let job = store
            .create_job("tenant-a", "user-1", sample_input(), secret, None)
            .expect("create job");

        let rendering = store
            .update_job(
                "tenant-a",
                "worker",
                &job.job_id,
                UpdateExportJobInput {
                    expected_version: 1,
                    status: Some(ExportJobStatus::Rendering),
                    render_duration_ms: None,
                    artifact_uri: None,
                },
            )
            .expect("queued -> rendering");
        assert_eq!(rendering.status, ExportJobStatus::Rendering);

        let failed = store
            .update_job(
                "tenant-a",
                "worker",
                &job.job_id,
                UpdateExportJobInput {
                    expected_version: 2,
                    status: Some(ExportJobStatus::Failed),
                    render_duration_ms: Some(120),
                    artifact_uri: None,
                },
            )
            .expect("rendering -> failed");
        assert_eq!(failed.status, ExportJobStatus::Failed);

        let requeued = store
            .update_job(
                "tenant-a",
                "worker",
                &job.job_id,
                UpdateExportJobInput {
                    expected_version: 3,
                    status: Some(ExportJobStatus::Queued),
                    render_duration_ms: None,
                    artifact_uri: None,
                },
            )
            .expect("failed -> queued");
        assert_eq!(requeued.status, ExportJobStatus::Queued);

        let rendering_again = store
            .update_job(
                "tenant-a",
                "worker",
                &job.job_id,
                UpdateExportJobInput {
                    expected_version: 4,
                    status: Some(ExportJobStatus::Rendering),
                    render_duration_ms: None,
                    artifact_uri: None,
                },
            )
            .expect("queued -> rendering");
        assert_eq!(rendering_again.status, ExportJobStatus::Rendering);

        let completed = store
            .update_job(
                "tenant-a",
                "worker",
                &job.job_id,
                UpdateExportJobInput {
                    expected_version: 5,
                    status: Some(ExportJobStatus::Completed),
                    render_duration_ms: Some(980),
                    artifact_uri: Some("s3://exports/tenant-a/report.pdf".to_string()),
                },
            )
            .expect("rendering -> completed");
        assert_eq!(completed.status, ExportJobStatus::Completed);
        assert_eq!(completed.artifact_uri.as_deref(), Some("s3://exports/tenant-a/report.pdf"));
    }

    #[test]
    fn test_state_machine_invalid_transitions_and_profile_validation() {
        let (_dir, store) = open_temp_store();
        let secret = b"unit-test-hmac-secret-key-06";

        let mut bad_profile = sample_input();
        bad_profile.pdf_profile = "PDF-1.7".to_string();
        assert!(matches!(
            store.create_job("tenant-a", "user-1", bad_profile, secret, None),
            Err(PdfExportError::Validation(_))
        ));

        let job = store
            .create_job("tenant-a", "user-1", sample_input(), secret, None)
            .expect("create job");

        let res = store.update_job(
            "tenant-a",
            "worker",
            &job.job_id,
            UpdateExportJobInput {
                expected_version: 1,
                status: Some(ExportJobStatus::Completed),
                render_duration_ms: None,
                artifact_uri: None,
            },
        );
        assert!(matches!(res, Err(PdfExportError::InvalidTransition(_))));
    }

    #[test]
    fn test_restart_persistence() {
        let dir = TempDir::new().expect("create temp dir");
        let secret = b"unit-test-hmac-secret-key-07";

        let job_id = {
            let store = PdfExportStore::open(dir.path()).expect("open store 1");
            let job = store
                .create_job("tenant-persist", "user-1", sample_input(), secret, Some("idem-1"))
                .expect("create job");
            store.set_degraded("tenant-persist", true).expect("set degraded");
            job.job_id
        };

        let reopened = PdfExportStore::open(dir.path()).expect("reopen store");
        let fetched = reopened.get_job("tenant-persist", &job_id).expect("fetch after restart");
        assert_eq!(fetched.job_id, job_id);
        assert!(reopened
            .verify_export_attestation("tenant-persist", &job_id, secret)
            .expect("verify after restart"));
        assert!(reopened.is_degraded("tenant-persist").expect("degraded after restart"));
        assert_eq!(reopened.list_events("tenant-persist").expect("events").len(), 1);
    }

    #[test]
    fn test_idempotency_replay() {
        let (_dir, store) = open_temp_store();
        let secret = b"unit-test-hmac-secret-key-08";

        let first = store
            .create_job("tenant-a", "user-1", sample_input(), secret, Some("req-abc-123"))
            .expect("first create");
        let replay = store
            .create_job("tenant-a", "user-1", sample_input(), secret, Some("req-abc-123"))
            .expect("replay create");

        assert_eq!(first.job_id, replay.job_id);
        assert_eq!(first.attestation_hmac, replay.attestation_hmac);
        assert_eq!(store.list_jobs("tenant-a").expect("list jobs").len(), 1);
        assert_eq!(store.list_events("tenant-a").expect("list events").len(), 1);
    }

    #[test]
    fn test_optimistic_locking_version_conflict() {
        let (_dir, store) = open_temp_store();
        let secret = b"unit-test-hmac-secret-key-09";
        let job = store
            .create_job("tenant-a", "user-1", sample_input(), secret, None)
            .expect("create job");

        let _ = store
            .update_job(
                "tenant-a",
                "worker",
                &job.job_id,
                UpdateExportJobInput {
                    expected_version: 1,
                    status: Some(ExportJobStatus::Rendering),
                    render_duration_ms: None,
                    artifact_uri: None,
                },
            )
            .expect("v1 -> v2");

        let conflict = store.update_job(
            "tenant-a",
            "worker",
            &job.job_id,
            UpdateExportJobInput {
                expected_version: 1,
                status: Some(ExportJobStatus::Completed),
                render_duration_ms: None,
                artifact_uri: None,
            },
        );
        assert!(matches!(
            conflict,
            Err(PdfExportError::VersionConflict { expected: 1, actual: 2 })
        ));
    }

    #[test]
    fn test_tenant_idor_isolation() {
        let (_dir, store) = open_temp_store();
        let secret = b"unit-test-hmac-secret-key-10";
        let job = store
            .create_job("tenant-alpha", "user-a", sample_input(), secret, Some("shared-key"))
            .expect("create tenant alpha job");

        assert!(matches!(
            store.get_job("tenant-beta", &job.job_id),
            Err(PdfExportError::NotFound(_))
        ));
        assert!(matches!(
            store.update_job(
                "tenant-beta",
                "attacker",
                &job.job_id,
                UpdateExportJobInput {
                    expected_version: 1,
                    status: Some(ExportJobStatus::Rendering),
                    render_duration_ms: None,
                    artifact_uri: None,
                },
            ),
            Err(PdfExportError::NotFound(_))
        ));
        assert!(matches!(
            store.delete_job("tenant-beta", "attacker", &job.job_id),
            Err(PdfExportError::NotFound(_))
        ));
        assert!(matches!(
            store.verify_export_attestation("tenant-beta", &job.job_id, secret),
            Err(PdfExportError::NotFound(_))
        ));
        assert!(store.list_jobs("tenant-beta").expect("list beta").is_empty());
        assert!(store.list_events("tenant-beta").expect("events beta").is_empty());

        let beta_job = store
            .create_job("tenant-beta", "user-b", sample_input(), secret, Some("shared-key"))
            .expect("create tenant beta job with same idem key");
        assert_ne!(beta_job.job_id, job.job_id);
    }

    #[test]
    fn test_cascading_delete_and_immutable_event_ledger_survival() {
        let (_dir, store) = open_temp_store();
        let secret = b"unit-test-hmac-secret-key-11";
        let job = store
            .create_job("tenant-a", "user-1", sample_input(), secret, Some("del-idem"))
            .expect("create job");

        let _ = store
            .update_job(
                "tenant-a",
                "worker",
                &job.job_id,
                UpdateExportJobInput {
                    expected_version: 1,
                    status: Some(ExportJobStatus::Rendering),
                    render_duration_ms: None,
                    artifact_uri: None,
                },
            )
            .expect("update job");

        store.delete_job("tenant-a", "admin", &job.job_id).expect("delete job");
        assert!(store.list_jobs("tenant-a").expect("list jobs").is_empty());

        let events = store.list_events("tenant-a").expect("events survive delete");
        assert_eq!(events.len(), 3);
        assert!(events.iter().all(|e| e.specversion == "1.0" && e.event_type == CLOUDEVENT_TYPE));

        let recreated = store
            .create_job("tenant-a", "user-1", sample_input(), secret, Some("del-idem"))
            .expect("recreate with cleared idem key");
        assert_ne!(recreated.job_id, job.job_id);
    }

    #[test]
    fn test_per_tenant_degraded_mode() {
        let (_dir, store) = open_temp_store();
        assert!(!store.is_degraded("tenant-a").expect("default false"));
        assert!(!store.is_degraded("tenant-b").expect("default false"));

        store.set_degraded("tenant-a", true).expect("enable degraded a");
        assert!(store.is_degraded("tenant-a").expect("a degraded"));
        assert!(!store.is_degraded("tenant-b").expect("b unaffected"));

        store.set_degraded("tenant-a", false).expect("disable degraded a");
        assert!(!store.is_degraded("tenant-a").expect("a recovered"));
    }
}
