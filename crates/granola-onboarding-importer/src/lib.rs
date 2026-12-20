//! Granola R24-F19: Zero-Friction Importer & Interactive Templates.
//!
//! Provides a tenant-isolated, ACID LMDB-backed onboarding importer and interactive template store:
//! - Kahn's algorithm DAG topological validation with missing-dependency and cycle detection
//! - Progressive disclosure state machine (`Draft -> Mapping -> Validating -> Importing -> Completed | Failed`, `Failed -> Mapping`)
//! - Deterministic SHA-256 import payload fingerprinting over template slug, source format, and canonical steps
//! - `Idempotency-Key` deduplication persisted in LMDB, optimistic locking (`expected_version`),
//!   immutable CloudEvents 1.0 audit ledger surviving delete, cascading delete without resurrection,
//!   strict per-tenant isolation, and per-tenant `[SES-2]` degraded mode.

#![deny(clippy::todo)]

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use heed::types::{SerdeJson, Str};
use heed::{CommitOrAbort, Database, Env, EnvOpenOptions, WithoutTls};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub const DOMAIN_ENTITY_F19: &str = "granola_onboarding_progress_f19";
pub const CONTRACT_SCHEMA_VERSION: &str = "internal.core.v1";
pub const EVENT_TYPE_F19: &str = "com.strataiq.r24.zero_friction_importer_interactive_templates.v1";
pub const CLOUDEVENT_SOURCE: &str = "urn:granola:onboarding-importer:f19";

const SUPPORTED_SOURCE_FORMATS: [&str; 5] = ["csv", "json", "notion", "confluence", "markdown"];

#[derive(Debug, Error, PartialEq, Eq)]
pub enum OnboardingError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("cycle detected in template DAG: {0}")]
    CycleDetected(String),
    #[error("invalid onboarding stage transition from {from:?} to {to:?}")]
    InvalidTransition { from: OnboardingStage, to: OnboardingStage },
    #[error("onboarding record not found: {0}")]
    NotFound(String),
    #[error("optimistic lock conflict: expected version {expected}, actual version {actual}")]
    VersionConflict { expected: u64, actual: u64 },
    #[error("storage error: {0}")]
    Storage(String),
}

impl From<heed::Error> for OnboardingError {
    fn from(err: heed::Error) -> Self {
        Self::Storage(err.to_string())
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OnboardingStage {
    Draft,
    Mapping,
    Validating,
    Importing,
    Completed,
    Failed,
}

impl OnboardingStage {
    /// Enforces the progressive disclosure onboarding state machine:
    /// `Draft -> Mapping -> Validating -> Importing -> Completed | Failed`
    /// and recovery transition `Failed -> Mapping`.
    pub fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Draft, Self::Mapping)
                | (Self::Mapping, Self::Validating)
                | (Self::Validating, Self::Importing)
                | (Self::Importing, Self::Completed | Self::Failed)
                | (Self::Failed, Self::Mapping)
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TemplateStep {
    pub step_id: String,
    #[serde(default)]
    pub depends_on: Vec<String>,
    #[serde(default)]
    pub completed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateOnboardingInput {
    pub template_slug: String,
    pub source_format: String,
    pub steps: Vec<TemplateStep>,
    #[serde(default)]
    pub metadata: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct UpdateOnboardingInput {
    pub expected_version: u64,
    pub stage: Option<OnboardingStage>,
    pub steps: Option<Vec<TemplateStep>>,
    pub source_format: Option<String>,
    pub metadata: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct OnboardingProgressRecord {
    pub id: String,
    pub entity: String,
    pub tenant_id: String,
    pub actor_id: String,
    pub idempotency_key: Option<String>,
    pub version: u64,
    pub template_slug: String,
    pub source_format: String,
    pub stage: OnboardingStage,
    pub steps: Vec<TemplateStep>,
    pub topological_order: Vec<String>,
    pub payload_fingerprint_sha256: String,
    pub degraded_mode: bool,
    pub metadata: serde_json::Value,
    pub created_at_epoch_ms: u64,
    pub updated_at_epoch_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CloudEventEnvelope {
    pub specversion: String,
    pub id: String,
    pub source: String,
    #[serde(rename = "type")]
    pub event_type: String,
    pub subject: String,
    pub dataschema: String,
    pub datacontenttype: String,
    pub time_epoch_ms: u64,
    pub tenant_id: String,
    pub actor_id: String,
    pub action: String,
    pub data: serde_json::Value,
}

/// Validates template steps as a DAG using Kahn's algorithm.
///
/// Returns a deterministic lexicographical topological order of step IDs,
/// `OnboardingError::Validation` for empty/duplicate/missing dependency references,
/// or `OnboardingError::CycleDetected` if the dependency graph contains a cycle.
pub fn validate_template_dag(steps: &[TemplateStep]) -> Result<Vec<String>, OnboardingError> {
    if steps.is_empty() {
        return Err(OnboardingError::Validation(
            "template must contain at least one step".to_string(),
        ));
    }

    let mut step_set = BTreeSet::new();
    for step in steps {
        let trimmed = step.step_id.trim();
        if trimmed.is_empty() {
            return Err(OnboardingError::Validation(
                "template step_id must not be empty".to_string(),
            ));
        }
        if trimmed != step.step_id {
            return Err(OnboardingError::Validation(format!(
                "template step_id '{}' must not have leading or trailing whitespace",
                step.step_id
            )));
        }
        if !step_set.insert(step.step_id.clone()) {
            return Err(OnboardingError::Validation(format!(
                "duplicate template step_id: '{}'",
                step.step_id
            )));
        }
    }

    let mut adjacency: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut in_degree: BTreeMap<String, usize> = BTreeMap::new();
    for step_id in &step_set {
        adjacency.insert(step_id.clone(), BTreeSet::new());
        in_degree.insert(step_id.clone(), 0);
    }

    for step in steps {
        for dep in &step.depends_on {
            if !step_set.contains(dep) {
                return Err(OnboardingError::Validation(format!(
                    "step '{}' depends on missing step '{dep}'",
                    step.step_id
                )));
            }
            if dep == &step.step_id {
                return Err(OnboardingError::CycleDetected(format!(
                    "self-dependency cycle on step '{}'",
                    step.step_id
                )));
            }
            if let Some(neighbors) = adjacency.get_mut(dep) {
                if neighbors.insert(step.step_id.clone()) {
                    if let Some(deg) = in_degree.get_mut(&step.step_id) {
                        *deg += 1;
                    }
                }
            }
        }
    }

    let mut ready: BinaryHeap<Reverse<String>> = BinaryHeap::new();
    for (step_id, &deg) in &in_degree {
        if deg == 0 {
            ready.push(Reverse(step_id.clone()));
        }
    }

    let mut topo_order = Vec::with_capacity(step_set.len());
    while let Some(Reverse(current)) = ready.pop() {
        topo_order.push(current.clone());
        if let Some(neighbors) = adjacency.get(&current) {
            for next in neighbors {
                if let Some(deg) = in_degree.get_mut(next) {
                    *deg -= 1;
                    if *deg == 0 {
                        ready.push(Reverse(next.clone()));
                    }
                }
            }
        }
    }

    if topo_order.len() != step_set.len() {
        let cycle_nodes: Vec<String> = in_degree
            .into_iter()
            .filter_map(|(step_id, deg)| if deg > 0 { Some(step_id) } else { None })
            .collect();
        return Err(OnboardingError::CycleDetected(format!(
            "steps involved in cycle: {}",
            cycle_nodes.join(", ")
        )));
    }

    Ok(topo_order)
}

/// Computes a deterministic SHA-256 fingerprint over `template_slug`, normalized `source_format`,
/// and canonicalized `steps` (sorted by `step_id`, with `depends_on` sorted and deduplicated).
pub fn compute_import_fingerprint(
    template_slug: &str,
    source_format: &str,
    steps: &[TemplateStep],
) -> String {
    let mut canonical_steps: Vec<(&str, Vec<&str>, bool)> = steps
        .iter()
        .map(|s| {
            let mut deps: Vec<&str> = s.depends_on.iter().map(String::as_str).collect();
            deps.sort_unstable();
            deps.dedup();
            (s.step_id.as_str(), deps, s.completed)
        })
        .collect();
    canonical_steps.sort_by(|a, b| a.0.cmp(b.0));

    let mut hasher = Sha256::new();
    hasher.update(CONTRACT_SCHEMA_VERSION.as_bytes());
    hasher.update(b"\0");
    hasher.update(template_slug.as_bytes());
    hasher.update(b"\0");
    hasher.update(source_format.as_bytes());
    hasher.update(b"\0");
    for (step_id, deps, completed) in canonical_steps {
        hasher.update(step_id.as_bytes());
        hasher.update(b":");
        for dep in deps {
            hasher.update(dep.as_bytes());
            hasher.update(b",");
        }
        hasher.update(if completed { b"1" } else { b"0" });
        hasher.update(b"\n");
    }
    hex::encode(hasher.finalize())
}

#[derive(Clone)]
pub struct OnboardingImporterStore {
    env: Env<WithoutTls>,
    progress: Database<'static, Str, SerdeJson<OnboardingProgressRecord>>,
    idempotency: Database<'static, Str, Str>,
    events: Database<'static, Str, SerdeJson<CloudEventEnvelope>>,
    degraded: Database<'static, Str, SerdeJson<bool>>,
}

impl OnboardingImporterStore {
    pub fn open(path: &Path) -> Result<Self, OnboardingError> {
        fs::create_dir_all(path)
            .map_err(|e| OnboardingError::Storage(format!("create_dir_all failed: {e}")))?;

        let options = EnvOpenOptions::new();
        let mut options = options.read_txn_without_tls();
        options.map_size(64 * 1024 * 1024);
        options.max_dbs(8);

        // SAFETY: `EnvOpenOptions::open` requires that no other process opens the same LMDB
        // environment with incompatible flags. Each store directory is owned exclusively by this
        // process with fixed WithoutTls flags, map size, and max_dbs.
        let env = unsafe {
            options
                .open(path)
                .map_err(|e| OnboardingError::Storage(format!("lmdb open failed: {e}")))?
        };

        let wtxn = env
            .write_txn()
            .map_err(|e| OnboardingError::Storage(format!("write_txn failed: {e}")))?;
        let (progress, idempotency, events, degraded) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, OnboardingError> {
                let progress = dbo.create_database(wtxn, Some("progress")).map_err(|e| {
                    OnboardingError::Storage(format!("create progress db failed: {e}"))
                })?;
                let idempotency = dbo.create_database(wtxn, Some("idempotency")).map_err(|e| {
                    OnboardingError::Storage(format!("create idempotency db failed: {e}"))
                })?;
                let events = dbo.create_database(wtxn, Some("events")).map_err(|e| {
                    OnboardingError::Storage(format!("create events db failed: {e}"))
                })?;
                let degraded = dbo.create_database(wtxn, Some("degraded")).map_err(|e| {
                    OnboardingError::Storage(format!("create degraded db failed: {e}"))
                })?;
                Ok(CommitOrAbort::<_, ()>::Commit((progress, idempotency, events, degraded)))
            })
            .map_err(|e| OnboardingError::Storage(format!("create dbs failed: {e}")))?
            .unwrap_commit();

        Ok(Self { env, progress, idempotency, events, degraded })
    }

    pub fn create_onboarding(
        &self,
        tenant_id: &str,
        actor_id: &str,
        input: CreateOnboardingInput,
        idempotency_key: Option<&str>,
    ) -> Result<OnboardingProgressRecord, OnboardingError> {
        validate_identifier("tenant_id", tenant_id)?;
        validate_identifier("actor_id", actor_id)?;
        validate_non_empty("template_slug", &input.template_slug)?;
        if let Some(key) = idempotency_key {
            validate_identifier("idempotency_key", key)?;
        }

        let source_format = normalize_source_format(&input.source_format)?;
        let topological_order = validate_template_dag(&input.steps)?;
        let fingerprint =
            compute_import_fingerprint(&input.template_slug, &source_format, &input.steps);

        let mut wtxn = self
            .env
            .write_txn()
            .map_err(|e| OnboardingError::Storage(format!("write_txn failed: {e}")))?;

        if let Some(key) = idempotency_key {
            let idem_key = composite_key(tenant_id, key);
            if let Some(existing_id) = self
                .idempotency
                .get(&wtxn, &idem_key)
                .map_err(|e| OnboardingError::Storage(format!("idempotency get failed: {e}")))?
            {
                let record_key = composite_key(tenant_id, existing_id);
                if let Some(existing) = self
                    .progress
                    .get(&wtxn, &record_key)
                    .map_err(|e| OnboardingError::Storage(format!("progress get failed: {e}")))?
                {
                    return Ok(existing);
                }
            }
        }

        let degraded_mode = self
            .degraded
            .get(&wtxn, tenant_id)
            .map_err(|e| OnboardingError::Storage(format!("degraded get failed: {e}")))?
            .unwrap_or(false);

        let id = format!("onb-{}", Uuid::new_v4());
        let now = now_epoch_ms();

        let record = OnboardingProgressRecord {
            id: id.clone(),
            entity: DOMAIN_ENTITY_F19.to_string(),
            tenant_id: tenant_id.to_string(),
            actor_id: actor_id.to_string(),
            idempotency_key: idempotency_key.map(ToString::to_string),
            version: 1,
            template_slug: input.template_slug,
            source_format,
            stage: OnboardingStage::Draft,
            steps: input.steps,
            topological_order,
            payload_fingerprint_sha256: fingerprint,
            degraded_mode,
            metadata: input.metadata,
            created_at_epoch_ms: now,
            updated_at_epoch_ms: now,
        };

        let record_key = composite_key(tenant_id, &id);
        self.progress
            .put(&mut wtxn, &record_key, &record)
            .map_err(|e| OnboardingError::Storage(format!("progress put failed: {e}")))?;

        if let Some(key) = idempotency_key {
            let idem_key = composite_key(tenant_id, key);
            self.idempotency
                .put(&mut wtxn, &idem_key, &id)
                .map_err(|e| OnboardingError::Storage(format!("idempotency put failed: {e}")))?;
        }

        let event = build_cloudevent(
            tenant_id,
            actor_id,
            &id,
            "created",
            now,
            serde_json::json!({
                "entity": DOMAIN_ENTITY_F19,
                "record_id": id,
                "version": record.version,
                "stage": record.stage,
                "template_slug": record.template_slug,
                "source_format": record.source_format,
                "payload_fingerprint_sha256": record.payload_fingerprint_sha256,
                "degraded_mode": record.degraded_mode,
            }),
        );
        let event_key = event_storage_key(tenant_id, now, &event.id);
        self.events
            .put(&mut wtxn, &event_key, &event)
            .map_err(|e| OnboardingError::Storage(format!("events put failed: {e}")))?;

        wtxn.commit()
            .map_err(|e| OnboardingError::Storage(format!("commit create failed: {e}")))?;

        Ok(record)
    }

    pub fn get_onboarding(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<OnboardingProgressRecord, OnboardingError> {
        validate_identifier("tenant_id", tenant_id)?;
        validate_identifier("id", id)?;

        let rtxn = self
            .env
            .read_txn()
            .map_err(|e| OnboardingError::Storage(format!("read_txn failed: {e}")))?;
        let key = composite_key(tenant_id, id);
        self.progress
            .get(&rtxn, &key)
            .map_err(|e| OnboardingError::Storage(format!("progress get failed: {e}")))?
            .ok_or_else(|| OnboardingError::NotFound(id.to_string()))
    }

    pub fn list_onboardings(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<OnboardingProgressRecord>, OnboardingError> {
        validate_identifier("tenant_id", tenant_id)?;

        let rtxn = self
            .env
            .read_txn()
            .map_err(|e| OnboardingError::Storage(format!("read_txn failed: {e}")))?;
        let prefix = tenant_prefix(tenant_id);
        let iter = self
            .progress
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| OnboardingError::Storage(format!("progress prefix_iter failed: {e}")))?;

        let mut records = Vec::new();
        for item in iter {
            let (_, record) =
                item.map_err(|e| OnboardingError::Storage(format!("progress iter failed: {e}")))?;
            records.push(record);
        }
        records.sort_by(|a, b| {
            a.created_at_epoch_ms.cmp(&b.created_at_epoch_ms).then_with(|| a.id.cmp(&b.id))
        });
        Ok(records)
    }

    pub fn update_onboarding(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        input: UpdateOnboardingInput,
    ) -> Result<OnboardingProgressRecord, OnboardingError> {
        validate_identifier("tenant_id", tenant_id)?;
        validate_identifier("actor_id", actor_id)?;
        validate_identifier("id", id)?;

        let key = composite_key(tenant_id, id);
        let mut wtxn = self
            .env
            .write_txn()
            .map_err(|e| OnboardingError::Storage(format!("write_txn failed: {e}")))?;

        let mut record = self
            .progress
            .get(&wtxn, &key)
            .map_err(|e| OnboardingError::Storage(format!("progress get failed: {e}")))?
            .ok_or_else(|| OnboardingError::NotFound(id.to_string()))?;

        if record.version != input.expected_version {
            return Err(OnboardingError::VersionConflict {
                expected: input.expected_version,
                actual: record.version,
            });
        }

        if let Some(next_stage) = input.stage {
            if !record.stage.can_transition_to(next_stage) {
                return Err(OnboardingError::InvalidTransition {
                    from: record.stage,
                    to: next_stage,
                });
            }
            record.stage = next_stage;
        }

        if let Some(next_format) = input.source_format {
            record.source_format = normalize_source_format(&next_format)?;
        }

        if let Some(next_steps) = input.steps {
            let topo = validate_template_dag(&next_steps)?;
            record.steps = next_steps;
            record.topological_order = topo;
        }

        if let Some(next_metadata) = input.metadata {
            record.metadata = next_metadata;
        }

        let degraded_mode = self
            .degraded
            .get(&wtxn, tenant_id)
            .map_err(|e| OnboardingError::Storage(format!("degraded get failed: {e}")))?
            .unwrap_or(false);

        let now = now_epoch_ms();
        record.version += 1;
        record.actor_id = actor_id.to_string();
        record.degraded_mode = degraded_mode;
        record.payload_fingerprint_sha256 =
            compute_import_fingerprint(&record.template_slug, &record.source_format, &record.steps);
        record.updated_at_epoch_ms = now;

        self.progress
            .put(&mut wtxn, &key, &record)
            .map_err(|e| OnboardingError::Storage(format!("progress put failed: {e}")))?;

        let event = build_cloudevent(
            tenant_id,
            actor_id,
            id,
            "updated",
            now,
            serde_json::json!({
                "entity": DOMAIN_ENTITY_F19,
                "record_id": id,
                "version": record.version,
                "stage": record.stage,
                "source_format": record.source_format,
                "payload_fingerprint_sha256": record.payload_fingerprint_sha256,
                "degraded_mode": record.degraded_mode,
            }),
        );
        let event_key = event_storage_key(tenant_id, now, &event.id);
        self.events
            .put(&mut wtxn, &event_key, &event)
            .map_err(|e| OnboardingError::Storage(format!("events put failed: {e}")))?;

        wtxn.commit()
            .map_err(|e| OnboardingError::Storage(format!("commit update failed: {e}")))?;

        Ok(record)
    }

    pub fn delete_onboarding(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
    ) -> Result<(), OnboardingError> {
        validate_identifier("tenant_id", tenant_id)?;
        validate_identifier("actor_id", actor_id)?;
        validate_identifier("id", id)?;

        let key = composite_key(tenant_id, id);
        let mut wtxn = self
            .env
            .write_txn()
            .map_err(|e| OnboardingError::Storage(format!("write_txn failed: {e}")))?;

        let record = self
            .progress
            .get(&wtxn, &key)
            .map_err(|e| OnboardingError::Storage(format!("progress get failed: {e}")))?
            .ok_or_else(|| OnboardingError::NotFound(id.to_string()))?;

        self.progress
            .delete(&mut wtxn, &key)
            .map_err(|e| OnboardingError::Storage(format!("progress delete failed: {e}")))?;

        if let Some(ref idem) = record.idempotency_key {
            let idem_key = composite_key(tenant_id, idem);
            self.idempotency
                .delete(&mut wtxn, &idem_key)
                .map_err(|e| OnboardingError::Storage(format!("idempotency delete failed: {e}")))?;
        }

        let now = now_epoch_ms();
        let event = build_cloudevent(
            tenant_id,
            actor_id,
            id,
            "deleted",
            now,
            serde_json::json!({
                "entity": DOMAIN_ENTITY_F19,
                "record_id": id,
                "final_version": record.version,
                "final_stage": record.stage,
                "template_slug": record.template_slug,
            }),
        );
        let event_key = event_storage_key(tenant_id, now, &event.id);
        self.events
            .put(&mut wtxn, &event_key, &event)
            .map_err(|e| OnboardingError::Storage(format!("events put failed: {e}")))?;

        wtxn.commit()
            .map_err(|e| OnboardingError::Storage(format!("commit delete failed: {e}")))?;

        Ok(())
    }

    pub fn set_degraded(&self, tenant_id: &str, degraded: bool) -> Result<(), OnboardingError> {
        validate_identifier("tenant_id", tenant_id)?;
        let mut wtxn = self
            .env
            .write_txn()
            .map_err(|e| OnboardingError::Storage(format!("write_txn failed: {e}")))?;
        self.degraded
            .put(&mut wtxn, tenant_id, &degraded)
            .map_err(|e| OnboardingError::Storage(format!("degraded put failed: {e}")))?;
        wtxn.commit()
            .map_err(|e| OnboardingError::Storage(format!("commit degraded failed: {e}")))?;
        Ok(())
    }

    pub fn is_degraded(&self, tenant_id: &str) -> Result<bool, OnboardingError> {
        validate_identifier("tenant_id", tenant_id)?;
        let rtxn = self
            .env
            .read_txn()
            .map_err(|e| OnboardingError::Storage(format!("read_txn failed: {e}")))?;
        let degraded = self
            .degraded
            .get(&rtxn, tenant_id)
            .map_err(|e| OnboardingError::Storage(format!("degraded get failed: {e}")))?
            .unwrap_or(false);
        Ok(degraded)
    }

    pub fn list_events(&self, tenant_id: &str) -> Result<Vec<CloudEventEnvelope>, OnboardingError> {
        validate_identifier("tenant_id", tenant_id)?;
        let rtxn = self
            .env
            .read_txn()
            .map_err(|e| OnboardingError::Storage(format!("read_txn failed: {e}")))?;
        let prefix = tenant_prefix(tenant_id);
        let iter = self
            .events
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| OnboardingError::Storage(format!("events prefix_iter failed: {e}")))?;

        let mut events = Vec::new();
        for item in iter {
            let (_, event) =
                item.map_err(|e| OnboardingError::Storage(format!("events iter failed: {e}")))?;
            events.push(event);
        }
        Ok(events)
    }
}

fn composite_key(tenant_id: &str, id: &str) -> String {
    format!("{tenant_id}\0{id}")
}

fn tenant_prefix(tenant_id: &str) -> String {
    format!("{tenant_id}\0")
}

fn event_storage_key(tenant_id: &str, time_epoch_ms: u64, event_id: &str) -> String {
    format!("{tenant_id}\0{time_epoch_ms:020}\0{event_id}")
}

fn validate_identifier(field: &str, value: &str) -> Result<(), OnboardingError> {
    if value.trim().is_empty() {
        return Err(OnboardingError::Validation(format!("{field} must not be empty")));
    }
    if value.contains('\0') {
        return Err(OnboardingError::Validation(format!("{field} must not contain NUL bytes")));
    }
    Ok(())
}

fn validate_non_empty(field: &str, value: &str) -> Result<(), OnboardingError> {
    if value.trim().is_empty() {
        return Err(OnboardingError::Validation(format!("{field} must not be empty")));
    }
    Ok(())
}

fn normalize_source_format(format: &str) -> Result<String, OnboardingError> {
    let normalized = format.trim().to_ascii_lowercase();
    if SUPPORTED_SOURCE_FORMATS.contains(&normalized.as_str()) {
        Ok(normalized)
    } else {
        Err(OnboardingError::Validation(format!(
            "unsupported source_format '{format}'; expected one of: {}",
            SUPPORTED_SOURCE_FORMATS.join(", ")
        )))
    }
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn build_cloudevent(
    tenant_id: &str,
    actor_id: &str,
    record_id: &str,
    action: &str,
    time_epoch_ms: u64,
    data: serde_json::Value,
) -> CloudEventEnvelope {
    CloudEventEnvelope {
        specversion: "1.0".to_string(),
        id: format!("evt-{}", Uuid::new_v4()),
        source: CLOUDEVENT_SOURCE.to_string(),
        event_type: EVENT_TYPE_F19.to_string(),
        subject: format!("tenant/{tenant_id}/onboarding/{record_id}"),
        dataschema: CONTRACT_SCHEMA_VERSION.to_string(),
        datacontenttype: "application/json".to_string(),
        time_epoch_ms,
        tenant_id: tenant_id.to_string(),
        actor_id: actor_id.to_string(),
        action: action.to_string(),
        data,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn sample_steps() -> Vec<TemplateStep> {
        vec![
            TemplateStep {
                step_id: "upload_source".to_string(),
                depends_on: vec![],
                completed: true,
            },
            TemplateStep {
                step_id: "map_columns".to_string(),
                depends_on: vec!["upload_source".to_string()],
                completed: false,
            },
            TemplateStep {
                step_id: "preview_rows".to_string(),
                depends_on: vec!["map_columns".to_string()],
                completed: false,
            },
        ]
    }

    fn sample_create_input() -> CreateOnboardingInput {
        CreateOnboardingInput {
            template_slug: "crm-contacts-starter".to_string(),
            source_format: "CSV".to_string(),
            steps: sample_steps(),
            metadata: serde_json::json!({"source": "wizard"}),
        }
    }

    #[test]
    fn test_crud_lifecycle_and_fingerprint_determinism() {
        let dir = tempdir().expect("tempdir");
        let store = OnboardingImporterStore::open(dir.path()).expect("open store");

        let created = store
            .create_onboarding("tenant-a", "user-1", sample_create_input(), Some("idem-1"))
            .expect("create");
        assert_eq!(created.entity, DOMAIN_ENTITY_F19);
        assert_eq!(created.version, 1);
        assert_eq!(created.stage, OnboardingStage::Draft);
        assert_eq!(created.source_format, "csv");
        assert_eq!(created.payload_fingerprint_sha256.len(), 64);

        // Reordered steps should produce the exact same deterministic SHA-256 fingerprint.
        let mut reversed_steps = sample_steps();
        reversed_steps.reverse();
        let fp_reordered =
            compute_import_fingerprint("crm-contacts-starter", "csv", &reversed_steps);
        assert_eq!(created.payload_fingerprint_sha256, fp_reordered);

        let fetched = store.get_onboarding("tenant-a", &created.id).expect("get");
        assert_eq!(fetched, created);

        let listed = store.list_onboardings("tenant-a").expect("list");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, created.id);

        let updated = store
            .update_onboarding(
                "tenant-a",
                "user-2",
                &created.id,
                UpdateOnboardingInput {
                    expected_version: 1,
                    stage: Some(OnboardingStage::Mapping),
                    source_format: Some("notion".to_string()),
                    steps: None,
                    metadata: Some(serde_json::json!({"source": "wizard", "mapped": true})),
                },
            )
            .expect("update");
        assert_eq!(updated.version, 2);
        assert_eq!(updated.stage, OnboardingStage::Mapping);
        assert_eq!(updated.source_format, "notion");
        assert_ne!(updated.payload_fingerprint_sha256, created.payload_fingerprint_sha256);

        store.delete_onboarding("tenant-a", "user-2", &created.id).expect("delete");
        let err = store.get_onboarding("tenant-a", &created.id).unwrap_err();
        assert!(matches!(err, OnboardingError::NotFound(_)));
        assert!(store.list_onboardings("tenant-a").expect("list").is_empty());
    }

    #[test]
    fn test_kahn_dag_valid_topological_order() {
        let steps = vec![
            TemplateStep {
                step_id: "step_d".to_string(),
                depends_on: vec!["step_b".to_string(), "step_c".to_string()],
                completed: false,
            },
            TemplateStep {
                step_id: "step_c".to_string(),
                depends_on: vec!["step_a".to_string()],
                completed: false,
            },
            TemplateStep {
                step_id: "step_b".to_string(),
                depends_on: vec!["step_a".to_string()],
                completed: false,
            },
            TemplateStep { step_id: "step_a".to_string(), depends_on: vec![], completed: true },
        ];

        let order = validate_template_dag(&steps).expect("valid dag");
        assert_eq!(order, vec!["step_a", "step_b", "step_c", "step_d"]);
    }

    #[test]
    fn test_kahn_dag_cycle_detection_error() {
        let dir = tempdir().expect("tempdir");
        let store = OnboardingImporterStore::open(dir.path()).expect("open store");

        let cyclic_steps = vec![
            TemplateStep {
                step_id: "a".to_string(),
                depends_on: vec!["c".to_string()],
                completed: false,
            },
            TemplateStep {
                step_id: "b".to_string(),
                depends_on: vec!["a".to_string()],
                completed: false,
            },
            TemplateStep {
                step_id: "c".to_string(),
                depends_on: vec!["b".to_string()],
                completed: false,
            },
        ];

        let err = store
            .create_onboarding(
                "tenant-a",
                "user-1",
                CreateOnboardingInput {
                    template_slug: "cyclic-template".to_string(),
                    source_format: "json".to_string(),
                    steps: cyclic_steps,
                    metadata: serde_json::Value::Null,
                },
                None,
            )
            .unwrap_err();

        assert!(matches!(err, OnboardingError::CycleDetected(_)));
    }

    #[test]
    fn test_kahn_dag_missing_dependency_error() {
        let steps = vec![TemplateStep {
            step_id: "map_fields".to_string(),
            depends_on: vec!["nonexistent_step".to_string()],
            completed: false,
        }];

        let err = validate_template_dag(&steps).unwrap_err();
        assert!(matches!(err, OnboardingError::Validation(_)));
    }

    #[test]
    fn test_progressive_state_machine_valid_transitions() {
        let dir = tempdir().expect("tempdir");
        let store = OnboardingImporterStore::open(dir.path()).expect("open store");

        let rec = store
            .create_onboarding("tenant-a", "user-1", sample_create_input(), None)
            .expect("create");
        assert_eq!(rec.stage, OnboardingStage::Draft);

        // Draft -> Mapping -> Validating -> Importing -> Failed -> Mapping -> Validating -> Importing -> Completed
        let transitions = [
            OnboardingStage::Mapping,
            OnboardingStage::Validating,
            OnboardingStage::Importing,
            OnboardingStage::Failed,
            OnboardingStage::Mapping,
            OnboardingStage::Validating,
            OnboardingStage::Importing,
            OnboardingStage::Completed,
        ];

        let mut version = rec.version;
        for next_stage in transitions {
            let updated = store
                .update_onboarding(
                    "tenant-a",
                    "user-1",
                    &rec.id,
                    UpdateOnboardingInput {
                        expected_version: version,
                        stage: Some(next_stage),
                        ..Default::default()
                    },
                )
                .expect("valid transition");
            assert_eq!(updated.stage, next_stage);
            version = updated.version;
        }
        assert_eq!(version, 9);
    }

    #[test]
    fn test_progressive_state_machine_invalid_transitions() {
        let dir = tempdir().expect("tempdir");
        let store = OnboardingImporterStore::open(dir.path()).expect("open store");

        let rec = store
            .create_onboarding("tenant-a", "user-1", sample_create_input(), None)
            .expect("create");

        // Skipping directly from Draft to Completed must fail.
        let err = store
            .update_onboarding(
                "tenant-a",
                "user-1",
                &rec.id,
                UpdateOnboardingInput {
                    expected_version: 1,
                    stage: Some(OnboardingStage::Completed),
                    ..Default::default()
                },
            )
            .unwrap_err();
        assert_eq!(
            err,
            OnboardingError::InvalidTransition {
                from: OnboardingStage::Draft,
                to: OnboardingStage::Completed,
            }
        );

        // Skipping from Draft to Validating must fail.
        let err = store
            .update_onboarding(
                "tenant-a",
                "user-1",
                &rec.id,
                UpdateOnboardingInput {
                    expected_version: 1,
                    stage: Some(OnboardingStage::Validating),
                    ..Default::default()
                },
            )
            .unwrap_err();
        assert_eq!(
            err,
            OnboardingError::InvalidTransition {
                from: OnboardingStage::Draft,
                to: OnboardingStage::Validating,
            }
        );
    }

    #[test]
    fn test_restart_persistence_across_reopen() {
        let dir = tempdir().expect("tempdir");
        let created_id;
        let expected_fp;

        {
            let store = OnboardingImporterStore::open(dir.path()).expect("open 1");
            let rec = store
                .create_onboarding(
                    "tenant-persist",
                    "actor-1",
                    CreateOnboardingInput {
                        template_slug: "confluence-wiki".to_string(),
                        source_format: "confluence".to_string(),
                        steps: sample_steps(),
                        metadata: serde_json::json!({"space": "ENG"}),
                    },
                    Some("idem-persist"),
                )
                .expect("create");
            created_id = rec.id;
            expected_fp = rec.payload_fingerprint_sha256;
            store.set_degraded("tenant-persist", true).expect("set degraded");
        }

        let reopened = OnboardingImporterStore::open(dir.path()).expect("reopen");
        let fetched =
            reopened.get_onboarding("tenant-persist", &created_id).expect("get after reopen");
        assert_eq!(fetched.id, created_id);
        assert_eq!(fetched.source_format, "confluence");
        assert_eq!(fetched.payload_fingerprint_sha256, expected_fp);
        assert!(reopened.is_degraded("tenant-persist").expect("is degraded"));
        assert_eq!(reopened.list_events("tenant-persist").expect("events").len(), 1);
    }

    #[test]
    fn test_idempotency_key_replay_deduplication() {
        let dir = tempdir().expect("tempdir");
        let store = OnboardingImporterStore::open(dir.path()).expect("open store");

        let first = store
            .create_onboarding("tenant-a", "user-1", sample_create_input(), Some("idem-key-42"))
            .expect("first create");
        let replay = store
            .create_onboarding("tenant-a", "user-1", sample_create_input(), Some("idem-key-42"))
            .expect("replay create");

        assert_eq!(first.id, replay.id);
        assert_eq!(first, replay);
        assert_eq!(store.list_onboardings("tenant-a").expect("list").len(), 1);
        assert_eq!(store.list_events("tenant-a").expect("events").len(), 1);
    }

    #[test]
    fn test_optimistic_lock_version_conflict() {
        let dir = tempdir().expect("tempdir");
        let store = OnboardingImporterStore::open(dir.path()).expect("open store");

        let rec = store
            .create_onboarding("tenant-a", "user-1", sample_create_input(), None)
            .expect("create");

        let v2 = store
            .update_onboarding(
                "tenant-a",
                "user-1",
                &rec.id,
                UpdateOnboardingInput {
                    expected_version: 1,
                    stage: Some(OnboardingStage::Mapping),
                    ..Default::default()
                },
            )
            .expect("v2");
        assert_eq!(v2.version, 2);

        let err = store
            .update_onboarding(
                "tenant-a",
                "user-2",
                &rec.id,
                UpdateOnboardingInput {
                    expected_version: 1,
                    stage: Some(OnboardingStage::Validating),
                    ..Default::default()
                },
            )
            .unwrap_err();
        assert_eq!(err, OnboardingError::VersionConflict { expected: 1, actual: 2 });
    }

    #[test]
    fn test_strict_tenant_idor_isolation() {
        let dir = tempdir().expect("tempdir");
        let store = OnboardingImporterStore::open(dir.path()).expect("open store");

        let rec_a = store
            .create_onboarding("tenant-a", "alice", sample_create_input(), Some("shared-idem"))
            .expect("create tenant-a");
        let rec_b = store
            .create_onboarding(
                "tenant-b",
                "bob",
                CreateOnboardingInput {
                    template_slug: "md-notes".to_string(),
                    source_format: "markdown".to_string(),
                    steps: sample_steps(),
                    metadata: serde_json::Value::Null,
                },
                Some("shared-idem"),
            )
            .expect("create tenant-b");

        assert_ne!(rec_a.id, rec_b.id);

        // Cross-tenant GET, UPDATE, DELETE must fail with NotFound.
        assert!(matches!(
            store.get_onboarding("tenant-b", &rec_a.id),
            Err(OnboardingError::NotFound(_))
        ));
        assert!(matches!(
            store.update_onboarding(
                "tenant-b",
                "bob",
                &rec_a.id,
                UpdateOnboardingInput {
                    expected_version: 1,
                    stage: Some(OnboardingStage::Mapping),
                    ..Default::default()
                }
            ),
            Err(OnboardingError::NotFound(_))
        ));
        assert!(matches!(
            store.delete_onboarding("tenant-b", "bob", &rec_a.id),
            Err(OnboardingError::NotFound(_))
        ));

        // Lists and events are strictly scoped per tenant.
        let list_a = store.list_onboardings("tenant-a").expect("list a");
        let list_b = store.list_onboardings("tenant-b").expect("list b");
        assert_eq!(list_a.len(), 1);
        assert_eq!(list_b.len(), 1);
        assert_eq!(list_a[0].id, rec_a.id);
        assert_eq!(list_b[0].id, rec_b.id);

        let events_a = store.list_events("tenant-a").expect("events a");
        let events_b = store.list_events("tenant-b").expect("events b");
        assert_eq!(events_a.len(), 1);
        assert_eq!(events_b.len(), 1);
        assert_eq!(events_a[0].tenant_id, "tenant-a");
        assert_eq!(events_b[0].tenant_id, "tenant-b");
    }

    #[test]
    fn test_cascading_delete_and_immutable_event_ledger_survival() {
        let dir = tempdir().expect("tempdir");
        let store = OnboardingImporterStore::open(dir.path()).expect("open store");

        let rec = store
            .create_onboarding("tenant-a", "user-1", sample_create_input(), Some("idem-del"))
            .expect("create");
        store
            .update_onboarding(
                "tenant-a",
                "user-1",
                &rec.id,
                UpdateOnboardingInput {
                    expected_version: 1,
                    stage: Some(OnboardingStage::Mapping),
                    ..Default::default()
                },
            )
            .expect("update");
        store.delete_onboarding("tenant-a", "user-1", &rec.id).expect("delete");

        // Record must not resurrect; deleting again fails with NotFound.
        assert!(matches!(
            store.get_onboarding("tenant-a", &rec.id),
            Err(OnboardingError::NotFound(_))
        ));
        assert!(matches!(
            store.delete_onboarding("tenant-a", "user-1", &rec.id),
            Err(OnboardingError::NotFound(_))
        ));

        // Immutable CloudEvents audit ledger survives deletion with created, updated, deleted entries.
        let events = store.list_events("tenant-a").expect("events");
        assert_eq!(events.len(), 3);
        let actions: Vec<&str> = events.iter().map(|e| e.action.as_str()).collect();
        assert!(actions.contains(&"created"));
        assert!(actions.contains(&"updated"));
        assert!(actions.contains(&"deleted"));
        for evt in &events {
            assert_eq!(evt.specversion, "1.0");
            assert_eq!(evt.event_type, EVENT_TYPE_F19);
            assert_eq!(evt.dataschema, CONTRACT_SCHEMA_VERSION);
        }

        // Reusing the same idempotency key after delete creates a brand new record (no resurrection).
        let fresh = store
            .create_onboarding("tenant-a", "user-1", sample_create_input(), Some("idem-del"))
            .expect("recreate");
        assert_ne!(fresh.id, rec.id);
    }

    #[test]
    fn test_per_tenant_degraded_mode() {
        let dir = tempdir().expect("tempdir");
        let store = OnboardingImporterStore::open(dir.path()).expect("open store");

        assert!(!store.is_degraded("tenant-a").expect("default false"));
        assert!(!store.is_degraded("tenant-b").expect("default false"));

        store.set_degraded("tenant-a", true).expect("enable degraded");
        assert!(store.is_degraded("tenant-a").expect("tenant-a degraded"));
        assert!(!store.is_degraded("tenant-b").expect("tenant-b unaffected"));

        let rec_a = store
            .create_onboarding("tenant-a", "user-1", sample_create_input(), None)
            .expect("create a");
        let rec_b = store
            .create_onboarding("tenant-b", "user-2", sample_create_input(), None)
            .expect("create b");
        assert!(rec_a.degraded_mode);
        assert!(!rec_b.degraded_mode);

        store.set_degraded("tenant-a", false).expect("disable degraded");
        let updated_a = store
            .update_onboarding(
                "tenant-a",
                "user-1",
                &rec_a.id,
                UpdateOnboardingInput {
                    expected_version: 1,
                    stage: Some(OnboardingStage::Mapping),
                    ..Default::default()
                },
            )
            .expect("update a");
        assert!(!updated_a.degraded_mode);
    }
}
