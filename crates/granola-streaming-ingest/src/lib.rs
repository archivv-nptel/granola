//! Feature R24-F08: Streaming gRPC/Arrow Bulk Ingest store and DAG validator.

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

/// LMDB database name for `StreamingIngestState` entities.
pub const STATE_DB_NAME: &str = "granola_core_f08_state_f08";
/// LMDB database name for tenant-scoped idempotency keys.
pub const IDEMPOTENCY_DB_NAME: &str = "granola_core_f08_idempotency";
/// LMDB database name for per-tenant `[SES-2]` degraded-mode flags.
pub const DEGRADED_DB_NAME: &str = "granola_core_f08_degraded";

/// CloudEvents 1.0 specification version.
pub const CLOUDEVENT_SPECVERSION: &str = "1.0";
/// CloudEvents 1.0 event type for Feature R24-F08.
pub const CLOUDEVENT_TYPE: &str = "com.strataiq.r24.streaming_grpc_arrow_bulk_ingest.v1";
/// CloudEvents 1.0 data content type.
pub const CLOUDEVENT_DATACONTENTTYPE: &str = "application/json";

const DEFAULT_MAP_SIZE_BYTES: usize = 64 * 1024 * 1024;
const MAX_LMDB_DBS: u32 = 8;

/// CloudEvents 1.0 envelope attached to pipeline state transitions and batch ingests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudEventEnvelope {
    pub specversion: String,
    pub id: String,
    pub source: String,
    pub event_type: String,
    pub subject: String,
    pub time_epoch_ms: u64,
    pub datacontenttype: String,
}

impl CloudEventEnvelope {
    fn new(tenant_id: &str, subject: String, time_epoch_ms: u64) -> Self {
        Self {
            specversion: CLOUDEVENT_SPECVERSION.to_owned(),
            id: Uuid::new_v4().to_string(),
            source: format!("urn:granola:streaming-ingest:{tenant_id}"),
            event_type: CLOUDEVENT_TYPE.to_owned(),
            subject,
            time_epoch_ms,
            datacontenttype: CLOUDEVENT_DATACONTENTTYPE.to_owned(),
        }
    }
}

/// Persistent state entity (`granola_core_f08_state_f08`) for a streaming Arrow ingest pipeline.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StreamingIngestState {
    pub id: String,
    pub tenant_id: String,
    pub idempotency_key: String,
    pub version: u64,
    pub status: String,
    pub pipeline_name: String,
    pub abi_version: String,
    pub arrow_schema_fields: Vec<String>,
    pub dag_edges: Vec<(String, String)>,
    pub topological_order: Vec<String>,
    pub cpu_quota_ms: u64,
    pub ram_quota_mb: u64,
    pub ingested_rows: u64,
    pub degraded_mode: bool,
    pub payload_json: serde_json::Value,
    pub cloudevent: CloudEventEnvelope,
    pub audit_checksum: String,
    pub created_at_epoch_ms: u64,
    pub updated_at_epoch_ms: u64,
}

/// Request payload to create a new streaming ingest pipeline.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CreateIngestPipelineRequest {
    pub pipeline_name: String,
    pub abi_version: String,
    pub arrow_schema_fields: Vec<String>,
    pub dag_edges: Vec<(String, String)>,
    pub cpu_quota_ms: u64,
    pub ram_quota_mb: u64,
    pub payload_json: serde_json::Value,
    pub simulate_degraded: bool,
}

/// Request payload to update an existing streaming ingest pipeline with optimistic locking.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UpdateIngestPipelineRequest {
    pub expected_version: u64,
    pub status: Option<String>,
    pub dag_edges: Option<Vec<(String, String)>>,
    pub cpu_quota_ms: Option<u64>,
    pub ram_quota_mb: Option<u64>,
    pub payload_json: Option<serde_json::Value>,
}

/// Request payload to ingest a batch of Arrow-aligned rows into an existing pipeline.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IngestBatchRequest {
    pub rows: Vec<serde_json::Value>,
    pub estimated_cpu_ms: u64,
    pub estimated_ram_mb: u64,
}

/// Response returned after successfully ingesting a batch of rows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngestBatchResponse {
    pub accepted_rows: u64,
    pub total_ingested_rows: u64,
    pub degraded_fallback: bool,
    pub batch_checksum: String,
    pub cloudevent: CloudEventEnvelope,
}

/// Error types returned by `StreamingIngestStore` and DAG validation routines.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum StreamingIngestError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("cyclic DAG detected: {0}")]
    CyclicDag(String),
    #[error("quota exceeded: {0}")]
    QuotaExceeded(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("version conflict: expected {expected}, actual {actual}")]
    VersionConflict { expected: u64, actual: u64 },
    #[error("storage error: {0}")]
    Storage(String),
}

impl From<heed::Error> for StreamingIngestError {
    fn from(err: heed::Error) -> Self {
        Self::Storage(err.to_string())
    }
}

/// Validates a directed graph using Kahn's algorithm and returns a deterministic
/// lexicographically ordered topological sort.
///
/// Returns `StreamingIngestError::Validation` for empty node names and
/// `StreamingIngestError::CyclicDag` if any self-loop or cycle is present.
pub fn validate_and_sort_dag(
    edges: &[(String, String)],
) -> Result<Vec<String>, StreamingIngestError> {
    if edges.is_empty() {
        return Ok(Vec::new());
    }

    let mut adjacency: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut in_degree: BTreeMap<String, usize> = BTreeMap::new();

    for (from, to) in edges {
        let from_trimmed = from.trim();
        let to_trimmed = to.trim();
        if from_trimmed.is_empty() || to_trimmed.is_empty() {
            return Err(StreamingIngestError::Validation(
                "DAG edge endpoints must be non-empty".to_owned(),
            ));
        }
        if from_trimmed == to_trimmed {
            return Err(StreamingIngestError::CyclicDag(format!(
                "self-loop detected on node '{from_trimmed}'"
            )));
        }

        let from_node = from_trimmed.to_owned();
        let to_node = to_trimmed.to_owned();

        in_degree.entry(from_node.clone()).or_insert(0);
        in_degree.entry(to_node.clone()).or_insert(0);

        let inserted = adjacency.entry(from_node).or_default().insert(to_node.clone());
        if inserted {
            if let Some(deg) = in_degree.get_mut(&to_node) {
                *deg += 1;
            }
        }
    }

    let mut ready: BTreeSet<String> = in_degree
        .iter()
        .filter_map(|(node, &deg)| if deg == 0 { Some(node.clone()) } else { None })
        .collect();

    let mut order = Vec::with_capacity(in_degree.len());
    while let Some(node) = ready.pop_first() {
        if let Some(neighbors) = adjacency.get(&node) {
            for neighbor in neighbors {
                if let Some(deg) = in_degree.get_mut(neighbor) {
                    *deg -= 1;
                    if *deg == 0 {
                        ready.insert(neighbor.clone());
                    }
                }
            }
        }
        order.push(node);
    }

    if order.len() != in_degree.len() {
        let remaining: Vec<String> = in_degree
            .into_iter()
            .filter_map(|(node, deg)| if deg > 0 { Some(node) } else { None })
            .collect();
        return Err(StreamingIngestError::CyclicDag(format!(
            "cycle involves nodes: {}",
            remaining.join(", ")
        )));
    }

    Ok(order)
}

/// Computes a canonical SHA-256 hex digest over any JSON value by recursively sorting object keys.
pub fn compute_canonical_checksum(value: &serde_json::Value) -> String {
    let canonical = canonicalize_json(value);
    let serialized = serde_json::to_string(&canonical).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(serialized.as_bytes());
    hex::encode(hasher.finalize())
}

fn canonicalize_json(value: &serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(map) => {
            let mut sorted: BTreeMap<&String, serde_json::Value> = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k, canonicalize_json(v));
            }
            let mut out = serde_json::Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k.clone(), v);
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.iter().map(canonicalize_json).collect())
        }
        other => other.clone(),
    }
}

fn compute_state_audit_checksum(state: &StreamingIngestState) -> String {
    let payload = serde_json::json!({
        "id": &state.id,
        "tenant_id": &state.tenant_id,
        "idempotency_key": &state.idempotency_key,
        "version": state.version,
        "status": &state.status,
        "pipeline_name": &state.pipeline_name,
        "abi_version": &state.abi_version,
        "arrow_schema_fields": &state.arrow_schema_fields,
        "dag_edges": &state.dag_edges,
        "topological_order": &state.topological_order,
        "cpu_quota_ms": state.cpu_quota_ms,
        "ram_quota_mb": state.ram_quota_mb,
        "ingested_rows": state.ingested_rows,
        "degraded_mode": state.degraded_mode,
        "payload_json": &state.payload_json,
        "cloudevent": &state.cloudevent,
        "created_at_epoch_ms": state.created_at_epoch_ms,
        "updated_at_epoch_ms": state.updated_at_epoch_ms,
    });
    compute_canonical_checksum(&payload)
}

fn current_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn validate_identifier(name: &str, value: &str) -> Result<(), StreamingIngestError> {
    if value.trim().is_empty() {
        return Err(StreamingIngestError::Validation(format!("{name} must not be empty")));
    }
    if value.contains("::") {
        return Err(StreamingIngestError::Validation(format!(
            "{name} must not contain composite delimiter '::'"
        )));
    }
    Ok(())
}

fn validate_schema_fields(fields: &[String]) -> Result<Vec<String>, StreamingIngestError> {
    if fields.is_empty() {
        return Err(StreamingIngestError::Validation(
            "arrow_schema_fields must contain at least one field".to_owned(),
        ));
    }
    let mut seen = BTreeSet::new();
    let mut cleaned = Vec::with_capacity(fields.len());
    for field in fields {
        let trimmed = field.trim();
        if trimmed.is_empty() {
            return Err(StreamingIngestError::Validation(
                "arrow_schema_fields entries must not be empty".to_owned(),
            ));
        }
        if !seen.insert(trimmed.to_owned()) {
            return Err(StreamingIngestError::Validation(format!(
                "duplicate Arrow schema field '{trimmed}'"
            )));
        }
        cleaned.push(trimmed.to_owned());
    }
    Ok(cleaned)
}

fn state_key(tenant_id: &str, id: &str) -> String {
    format!("{tenant_id}::{id}")
}

fn idempotency_composite_key(tenant_id: &str, idempotency_key: &str) -> String {
    format!("{tenant_id}::idem::{idempotency_key}")
}

fn tenant_key_prefix(tenant_id: &str) -> String {
    format!("{tenant_id}::")
}

/// ACID LMDB-backed store for streaming gRPC/Arrow bulk ingest pipelines.
#[derive(Clone)]
pub struct StreamingIngestStore {
    env: Env<WithoutTls>,
    states: Database<'static, Str, SerdeJson<StreamingIngestState>>,
    idempotency: Database<'static, Str, Str>,
    degraded_flags: Database<'static, Str, SerdeJson<bool>>,
}

impl StreamingIngestStore {
    /// Opens or initializes an LMDB environment at `path`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StreamingIngestError> {
        let dir = path.as_ref();
        fs::create_dir_all(dir).map_err(|e| {
            StreamingIngestError::Storage(format!(
                "failed to create LMDB directory '{}': {e}",
                dir.display()
            ))
        })?;

        let options = EnvOpenOptions::new();
        let mut options = options.read_txn_without_tls();
        options.map_size(DEFAULT_MAP_SIZE_BYTES);
        options.max_dbs(MAX_LMDB_DBS);

        // SAFETY: `heed::EnvOpenOptions::open` requires that no other handle in the same
        // process opens the same LMDB environment with incompatible flags. This store owns `dir`.
        let env = unsafe { options.open(dir) }.map_err(|e| {
            StreamingIngestError::Storage(format!("failed to open LMDB environment: {e}"))
        })?;

        let wtxn = env.write_txn().map_err(|e| {
            StreamingIngestError::Storage(format!("failed to begin init write txn: {e}"))
        })?;
        let (states, idempotency, degraded_flags) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, StreamingIngestError> {
                let states = dbo.create_database(wtxn, Some(STATE_DB_NAME)).map_err(|e| {
                    StreamingIngestError::Storage(format!(
                        "failed to open '{STATE_DB_NAME}' db: {e}"
                    ))
                })?;
                let idempotency =
                    dbo.create_database(wtxn, Some(IDEMPOTENCY_DB_NAME)).map_err(|e| {
                        StreamingIngestError::Storage(format!(
                            "failed to open '{IDEMPOTENCY_DB_NAME}' db: {e}"
                        ))
                    })?;
                let degraded_flags =
                    dbo.create_database(wtxn, Some(DEGRADED_DB_NAME)).map_err(|e| {
                        StreamingIngestError::Storage(format!(
                            "failed to open '{DEGRADED_DB_NAME}' db: {e}"
                        ))
                    })?;
                Ok(CommitOrAbort::<_, ()>::Commit((states, idempotency, degraded_flags)))
            })
            .map_err(|e| StreamingIngestError::Storage(format!("failed to init LMDB dbs: {e}")))?
            .unwrap_commit();

        Ok(Self { env, states, idempotency, degraded_flags })
    }

    /// Creates a new pipeline, or returns the existing pipeline if `idempotency_key`
    /// was already committed for `tenant_id`.
    pub fn create(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
        req: CreateIngestPipelineRequest,
    ) -> Result<StreamingIngestState, StreamingIngestError> {
        validate_identifier("tenant_id", tenant_id)?;
        validate_identifier("idempotency_key", idempotency_key)?;

        if req.pipeline_name.trim().is_empty() {
            return Err(StreamingIngestError::Validation(
                "pipeline_name must not be empty".to_owned(),
            ));
        }
        if req.abi_version.trim().is_empty() {
            return Err(StreamingIngestError::Validation(
                "abi_version must not be empty".to_owned(),
            ));
        }
        if req.cpu_quota_ms == 0 {
            return Err(StreamingIngestError::Validation(
                "cpu_quota_ms must be greater than zero".to_owned(),
            ));
        }
        if req.ram_quota_mb == 0 {
            return Err(StreamingIngestError::Validation(
                "ram_quota_mb must be greater than zero".to_owned(),
            ));
        }

        let arrow_schema_fields = validate_schema_fields(&req.arrow_schema_fields)?;
        let topological_order = validate_and_sort_dag(&req.dag_edges)?;

        let mut wtxn = self.env.write_txn().map_err(|e| {
            StreamingIngestError::Storage(format!("failed to begin write txn: {e}"))
        })?;

        let idem_key = idempotency_composite_key(tenant_id, idempotency_key);
        if let Some(existing_id) = self.idempotency.get(&wtxn, &idem_key).map_err(|e| {
            StreamingIngestError::Storage(format!("failed to read idempotency index: {e}"))
        })? {
            let existing_state_key = state_key(tenant_id, existing_id);
            if let Some(existing) = self.states.get(&wtxn, &existing_state_key).map_err(|e| {
                StreamingIngestError::Storage(format!("failed to read existing pipeline: {e}"))
            })? {
                return Ok(existing);
            }
        }

        let tenant_degraded = self
            .degraded_flags
            .get(&wtxn, tenant_id)
            .map_err(|e| {
                StreamingIngestError::Storage(format!("failed to read degraded flag: {e}"))
            })?
            .unwrap_or(false);

        let degraded_mode = req.simulate_degraded || tenant_degraded;
        let id = Uuid::new_v4().to_string();
        let now_ms = current_epoch_ms();
        let status = if degraded_mode { "degraded".to_owned() } else { "active".to_owned() };

        let cloudevent = CloudEventEnvelope::new(tenant_id, format!("pipeline/{id}"), now_ms);

        let mut state = StreamingIngestState {
            id: id.clone(),
            tenant_id: tenant_id.to_owned(),
            idempotency_key: idempotency_key.to_owned(),
            version: 1,
            status,
            pipeline_name: req.pipeline_name.trim().to_owned(),
            abi_version: req.abi_version.trim().to_owned(),
            arrow_schema_fields,
            dag_edges: req.dag_edges,
            topological_order,
            cpu_quota_ms: req.cpu_quota_ms,
            ram_quota_mb: req.ram_quota_mb,
            ingested_rows: 0,
            degraded_mode,
            payload_json: req.payload_json,
            cloudevent,
            audit_checksum: String::new(),
            created_at_epoch_ms: now_ms,
            updated_at_epoch_ms: now_ms,
        };
        state.audit_checksum = compute_state_audit_checksum(&state);

        let s_key = state_key(tenant_id, &id);
        self.states
            .put(&mut wtxn, &s_key, &state)
            .map_err(|e| StreamingIngestError::Storage(format!("failed to write state: {e}")))?;
        self.idempotency.put(&mut wtxn, &idem_key, &id).map_err(|e| {
            StreamingIngestError::Storage(format!("failed to write idempotency key: {e}"))
        })?;

        wtxn.commit().map_err(|e| {
            StreamingIngestError::Storage(format!("failed to commit create txn: {e}"))
        })?;

        Ok(state)
    }

    /// Retrieves a pipeline scoped strictly to `tenant_id`.
    pub fn get(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<StreamingIngestState, StreamingIngestError> {
        validate_identifier("tenant_id", tenant_id)?;
        validate_identifier("id", id)?;

        let rtxn = self
            .env
            .read_txn()
            .map_err(|e| StreamingIngestError::Storage(format!("failed to begin read txn: {e}")))?;

        let s_key = state_key(tenant_id, id);
        self.states
            .get(&rtxn, &s_key)
            .map_err(|e| StreamingIngestError::Storage(format!("failed to read state: {e}")))?
            .ok_or_else(|| {
                StreamingIngestError::NotFound(format!(
                    "pipeline '{id}' not found for tenant '{tenant_id}'"
                ))
            })
    }

    /// Lists all pipelines belonging to `tenant_id` in deterministic order.
    pub fn list(&self, tenant_id: &str) -> Result<Vec<StreamingIngestState>, StreamingIngestError> {
        validate_identifier("tenant_id", tenant_id)?;

        let rtxn = self
            .env
            .read_txn()
            .map_err(|e| StreamingIngestError::Storage(format!("failed to begin read txn: {e}")))?;

        let prefix = tenant_key_prefix(tenant_id);
        let iter = self.states.prefix_iter(&rtxn, &prefix).map_err(|e| {
            StreamingIngestError::Storage(format!("failed to iterate tenant states: {e}"))
        })?;

        let mut results = Vec::new();
        for entry in iter {
            let (_key, state) = entry.map_err(|e| {
                StreamingIngestError::Storage(format!("failed to decode state entry: {e}"))
            })?;
            if state.tenant_id == tenant_id {
                results.push(state);
            }
        }

        results.sort_by(|a, b| {
            a.created_at_epoch_ms.cmp(&b.created_at_epoch_ms).then_with(|| a.id.cmp(&b.id))
        });

        Ok(results)
    }

    /// Updates a pipeline with optimistic concurrency control (`expected_version`)
    /// and re-validates DAG acyclicity when `dag_edges` are updated.
    pub fn update(
        &self,
        tenant_id: &str,
        id: &str,
        req: UpdateIngestPipelineRequest,
    ) -> Result<StreamingIngestState, StreamingIngestError> {
        validate_identifier("tenant_id", tenant_id)?;
        validate_identifier("id", id)?;

        let validated_dag = match req.dag_edges {
            Some(edges) => {
                let order = validate_and_sort_dag(&edges)?;
                Some((edges, order))
            }
            None => None,
        };

        if let Some(ref status) = req.status {
            if status.trim().is_empty() {
                return Err(StreamingIngestError::Validation(
                    "status must not be empty".to_owned(),
                ));
            }
        }
        if let Some(cpu) = req.cpu_quota_ms {
            if cpu == 0 {
                return Err(StreamingIngestError::Validation(
                    "cpu_quota_ms must be greater than zero".to_owned(),
                ));
            }
        }
        if let Some(ram) = req.ram_quota_mb {
            if ram == 0 {
                return Err(StreamingIngestError::Validation(
                    "ram_quota_mb must be greater than zero".to_owned(),
                ));
            }
        }

        let mut wtxn = self.env.write_txn().map_err(|e| {
            StreamingIngestError::Storage(format!("failed to begin write txn: {e}"))
        })?;

        let s_key = state_key(tenant_id, id);
        let mut state = self
            .states
            .get(&wtxn, &s_key)
            .map_err(|e| StreamingIngestError::Storage(format!("failed to read state: {e}")))?
            .ok_or_else(|| {
                StreamingIngestError::NotFound(format!(
                    "pipeline '{id}' not found for tenant '{tenant_id}'"
                ))
            })?;

        if state.version != req.expected_version {
            return Err(StreamingIngestError::VersionConflict {
                expected: req.expected_version,
                actual: state.version,
            });
        }

        if let Some(status) = req.status {
            state.status = status.trim().to_owned();
        }
        if let Some((edges, order)) = validated_dag {
            state.dag_edges = edges;
            state.topological_order = order;
        }
        if let Some(cpu) = req.cpu_quota_ms {
            state.cpu_quota_ms = cpu;
        }
        if let Some(ram) = req.ram_quota_mb {
            state.ram_quota_mb = ram;
        }
        if let Some(payload) = req.payload_json {
            state.payload_json = payload;
        }

        let now_ms = current_epoch_ms();
        state.version += 1;
        state.updated_at_epoch_ms = now_ms;
        state.cloudevent =
            CloudEventEnvelope::new(tenant_id, format!("pipeline/{id}/update"), now_ms);
        state.audit_checksum = compute_state_audit_checksum(&state);

        self.states
            .put(&mut wtxn, &s_key, &state)
            .map_err(|e| StreamingIngestError::Storage(format!("failed to update state: {e}")))?;

        wtxn.commit().map_err(|e| {
            StreamingIngestError::Storage(format!("failed to commit update txn: {e}"))
        })?;

        Ok(state)
    }

    /// Deletes a pipeline and cascades removal of its tenant-scoped idempotency key.
    pub fn delete(&self, tenant_id: &str, id: &str) -> Result<(), StreamingIngestError> {
        validate_identifier("tenant_id", tenant_id)?;
        validate_identifier("id", id)?;

        let mut wtxn = self.env.write_txn().map_err(|e| {
            StreamingIngestError::Storage(format!("failed to begin write txn: {e}"))
        })?;

        let s_key = state_key(tenant_id, id);
        let existing = self
            .states
            .get(&wtxn, &s_key)
            .map_err(|e| StreamingIngestError::Storage(format!("failed to read state: {e}")))?
            .ok_or_else(|| {
                StreamingIngestError::NotFound(format!(
                    "pipeline '{id}' not found for tenant '{tenant_id}'"
                ))
            })?;

        self.states
            .delete(&mut wtxn, &s_key)
            .map_err(|e| StreamingIngestError::Storage(format!("failed to delete state: {e}")))?;

        let idem_key = idempotency_composite_key(tenant_id, &existing.idempotency_key);
        self.idempotency.delete(&mut wtxn, &idem_key).map_err(|e| {
            StreamingIngestError::Storage(format!("failed to cascade delete idempotency key: {e}"))
        })?;

        wtxn.commit().map_err(|e| {
            StreamingIngestError::Storage(format!("failed to commit delete txn: {e}"))
        })?;

        Ok(())
    }

    /// Ingests a batch of rows into a pipeline, enforcing hard CPU/RAM quotas,
    /// Arrow schema field presence, and `[SES-2]` degraded-mode fallback semantics.
    pub fn ingest_batch(
        &self,
        tenant_id: &str,
        id: &str,
        req: IngestBatchRequest,
    ) -> Result<IngestBatchResponse, StreamingIngestError> {
        validate_identifier("tenant_id", tenant_id)?;
        validate_identifier("id", id)?;

        if req.rows.is_empty() {
            return Err(StreamingIngestError::Validation(
                "ingest batch must contain at least one row".to_owned(),
            ));
        }

        let mut wtxn = self.env.write_txn().map_err(|e| {
            StreamingIngestError::Storage(format!("failed to begin write txn: {e}"))
        })?;

        let s_key = state_key(tenant_id, id);
        let mut state = self
            .states
            .get(&wtxn, &s_key)
            .map_err(|e| StreamingIngestError::Storage(format!("failed to read state: {e}")))?
            .ok_or_else(|| {
                StreamingIngestError::NotFound(format!(
                    "pipeline '{id}' not found for tenant '{tenant_id}'"
                ))
            })?;

        if req.estimated_cpu_ms > state.cpu_quota_ms {
            return Err(StreamingIngestError::QuotaExceeded(format!(
                "estimated CPU {}ms exceeds hard quota {}ms",
                req.estimated_cpu_ms, state.cpu_quota_ms
            )));
        }
        if req.estimated_ram_mb > state.ram_quota_mb {
            return Err(StreamingIngestError::QuotaExceeded(format!(
                "estimated RAM {}MB exceeds hard quota {}MB",
                req.estimated_ram_mb, state.ram_quota_mb
            )));
        }

        for (idx, row) in req.rows.iter().enumerate() {
            let obj = row.as_object().ok_or_else(|| {
                StreamingIngestError::Validation(format!(
                    "row at index {idx} must be a JSON object"
                ))
            })?;
            for field in &state.arrow_schema_fields {
                if !obj.contains_key(field) {
                    return Err(StreamingIngestError::Validation(format!(
                        "row at index {idx} is missing required Arrow schema field '{field}'"
                    )));
                }
            }
        }

        let tenant_degraded = self
            .degraded_flags
            .get(&wtxn, tenant_id)
            .map_err(|e| {
                StreamingIngestError::Storage(format!("failed to read degraded flag: {e}"))
            })?
            .unwrap_or(false);
        let degraded_fallback = state.degraded_mode || tenant_degraded;

        let accepted_rows = u64::try_from(req.rows.len()).unwrap_or(u64::MAX);
        let now_ms = current_epoch_ms();

        let batch_checksum = compute_canonical_checksum(&serde_json::json!({
            "tenant_id": tenant_id,
            "pipeline_id": id,
            "degraded_fallback": degraded_fallback,
            "rows": &req.rows,
        }));

        let cloudevent = CloudEventEnvelope::new(tenant_id, format!("pipeline/{id}/batch"), now_ms);

        state.ingested_rows = state.ingested_rows.saturating_add(accepted_rows);
        state.version += 1;
        state.updated_at_epoch_ms = now_ms;
        if degraded_fallback {
            state.degraded_mode = true;
            state.status = "degraded".to_owned();
        }
        state.cloudevent = cloudevent.clone();
        state.audit_checksum = compute_state_audit_checksum(&state);

        self.states
            .put(&mut wtxn, &s_key, &state)
            .map_err(|e| StreamingIngestError::Storage(format!("failed to persist batch: {e}")))?;

        wtxn.commit().map_err(|e| {
            StreamingIngestError::Storage(format!("failed to commit ingest batch txn: {e}"))
        })?;

        Ok(IngestBatchResponse {
            accepted_rows,
            total_ingested_rows: state.ingested_rows,
            degraded_fallback,
            batch_checksum,
            cloudevent,
        })
    }

    /// Sets or clears the per-tenant `[SES-2]` degraded-mode flag.
    pub fn set_tenant_degraded(
        &self,
        tenant_id: &str,
        degraded: bool,
    ) -> Result<(), StreamingIngestError> {
        validate_identifier("tenant_id", tenant_id)?;

        let mut wtxn = self.env.write_txn().map_err(|e| {
            StreamingIngestError::Storage(format!("failed to begin write txn: {e}"))
        })?;

        self.degraded_flags.put(&mut wtxn, tenant_id, &degraded).map_err(|e| {
            StreamingIngestError::Storage(format!("failed to write degraded flag: {e}"))
        })?;

        wtxn.commit().map_err(|e| {
            StreamingIngestError::Storage(format!("failed to commit degraded flag txn: {e}"))
        })?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use tempfile::TempDir;

    use super::*;

    fn sample_create_request(simulate_degraded: bool) -> CreateIngestPipelineRequest {
        CreateIngestPipelineRequest {
            pipeline_name: "arrow-events-v1".to_owned(),
            abi_version: "arrow-c-data-1.0".to_owned(),
            arrow_schema_fields: vec!["ts".to_owned(), "event_id".to_owned(), "value".to_owned()],
            dag_edges: vec![
                ("source".to_owned(), "decode".to_owned()),
                ("decode".to_owned(), "validate".to_owned()),
                ("validate".to_owned(), "sink".to_owned()),
            ],
            cpu_quota_ms: 500,
            ram_quota_mb: 256,
            payload_json: json!({ "compression": "zstd", "batch_target": 1024 }),
            simulate_degraded,
        }
    }

    #[test]
    fn test_lmdb_persistence_across_reopen() {
        let dir = TempDir::new().expect("tempdir");
        let created_id = {
            let store = StreamingIngestStore::open(dir.path()).expect("open store");
            let created = store
                .create("tenant-alpha", "idem-persist-1", sample_create_request(false))
                .expect("create pipeline");
            assert_eq!(created.version, 1);
            assert_eq!(created.cloudevent.specversion, CLOUDEVENT_SPECVERSION);
            assert_eq!(created.cloudevent.event_type, CLOUDEVENT_TYPE);
            assert_eq!(created.cloudevent.datacontenttype, CLOUDEVENT_DATACONTENTTYPE);
            assert_eq!(created.audit_checksum.len(), 64);
            created.id
        };

        let reopened = StreamingIngestStore::open(dir.path()).expect("reopen store");
        let fetched = reopened.get("tenant-alpha", &created_id).expect("get after reopen");
        assert_eq!(fetched.id, created_id);
        assert_eq!(fetched.pipeline_name, "arrow-events-v1");
        assert_eq!(fetched.topological_order, vec!["source", "decode", "validate", "sink"]);
    }

    #[test]
    fn test_crud_lifecycle() {
        let dir = TempDir::new().expect("tempdir");
        let store = StreamingIngestStore::open(dir.path()).expect("open store");

        let created = store
            .create("tenant-crud", "idem-crud-1", sample_create_request(false))
            .expect("create");
        assert_eq!(created.status, "active");

        let listed = store.list("tenant-crud").expect("list");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, created.id);

        let updated = store
            .update(
                "tenant-crud",
                &created.id,
                UpdateIngestPipelineRequest {
                    expected_version: 1,
                    status: Some("paused".to_owned()),
                    dag_edges: Some(vec![
                        ("ingest".to_owned(), "enrich".to_owned()),
                        ("enrich".to_owned(), "sink".to_owned()),
                    ]),
                    cpu_quota_ms: Some(1000),
                    ram_quota_mb: Some(512),
                    payload_json: Some(json!({ "compression": "lz4" })),
                },
            )
            .expect("update");
        assert_eq!(updated.version, 2);
        assert_eq!(updated.status, "paused");
        assert_eq!(updated.cpu_quota_ms, 1000);
        assert_eq!(updated.ram_quota_mb, 512);
        assert_eq!(updated.topological_order, vec!["ingest", "enrich", "sink"]);
        assert_ne!(updated.audit_checksum, created.audit_checksum);

        store.delete("tenant-crud", &created.id).expect("delete");
        assert!(matches!(
            store.get("tenant-crud", &created.id),
            Err(StreamingIngestError::NotFound(_))
        ));
        assert!(store.list("tenant-crud").expect("list after delete").is_empty());
    }

    #[test]
    fn test_kahn_dag_cycle_rejection_on_create_and_update() {
        let dir = TempDir::new().expect("tempdir");
        let store = StreamingIngestStore::open(dir.path()).expect("open store");

        let mut cyclic_req = sample_create_request(false);
        cyclic_req.dag_edges = vec![
            ("a".to_owned(), "b".to_owned()),
            ("b".to_owned(), "c".to_owned()),
            ("c".to_owned(), "a".to_owned()),
        ];

        let err = store
            .create("tenant-dag", "idem-cycle", cyclic_req)
            .expect_err("must reject cyclic DAG");
        assert!(matches!(err, StreamingIngestError::CyclicDag(_)));

        let self_loop = validate_and_sort_dag(&[("node1".to_owned(), "node1".to_owned())]);
        assert!(matches!(self_loop, Err(StreamingIngestError::CyclicDag(_))));

        let valid = store
            .create("tenant-dag", "idem-valid", sample_create_request(false))
            .expect("create valid pipeline");

        let update_err = store
            .update(
                "tenant-dag",
                &valid.id,
                UpdateIngestPipelineRequest {
                    expected_version: 1,
                    status: None,
                    dag_edges: Some(vec![
                        ("x".to_owned(), "y".to_owned()),
                        ("y".to_owned(), "x".to_owned()),
                    ]),
                    cpu_quota_ms: None,
                    ram_quota_mb: None,
                    payload_json: None,
                },
            )
            .expect_err("must reject cyclic update");
        assert!(matches!(update_err, StreamingIngestError::CyclicDag(_)));
    }

    #[test]
    fn test_optimistic_locking_version_conflict() {
        let dir = TempDir::new().expect("tempdir");
        let store = StreamingIngestStore::open(dir.path()).expect("open store");

        let created =
            store.create("tenant-lock", "idem-lock", sample_create_request(false)).expect("create");

        let _v2 = store
            .update(
                "tenant-lock",
                &created.id,
                UpdateIngestPipelineRequest {
                    expected_version: 1,
                    status: Some("paused".to_owned()),
                    dag_edges: None,
                    cpu_quota_ms: None,
                    ram_quota_mb: None,
                    payload_json: None,
                },
            )
            .expect("update to v2");

        let conflict = store
            .update(
                "tenant-lock",
                &created.id,
                UpdateIngestPipelineRequest {
                    expected_version: 1,
                    status: Some("active".to_owned()),
                    dag_edges: None,
                    cpu_quota_ms: None,
                    ram_quota_mb: None,
                    payload_json: None,
                },
            )
            .expect_err("must fail with VersionConflict");

        assert_eq!(conflict, StreamingIngestError::VersionConflict { expected: 1, actual: 2 });
    }

    #[test]
    fn test_hard_cpu_and_ram_quota_rejection() {
        let dir = TempDir::new().expect("tempdir");
        let store = StreamingIngestStore::open(dir.path()).expect("open store");

        let created = store
            .create("tenant-quota", "idem-quota", sample_create_request(false))
            .expect("create");

        let valid_row = json!({ "ts": 1700000000, "event_id": "e1", "value": 42 });

        let cpu_err = store
            .ingest_batch(
                "tenant-quota",
                &created.id,
                IngestBatchRequest {
                    rows: vec![valid_row.clone()],
                    estimated_cpu_ms: 501,
                    estimated_ram_mb: 100,
                },
            )
            .expect_err("CPU over quota must fail");
        assert!(matches!(cpu_err, StreamingIngestError::QuotaExceeded(_)));

        let ram_err = store
            .ingest_batch(
                "tenant-quota",
                &created.id,
                IngestBatchRequest {
                    rows: vec![valid_row.clone()],
                    estimated_cpu_ms: 100,
                    estimated_ram_mb: 257,
                },
            )
            .expect_err("RAM over quota must fail");
        assert!(matches!(ram_err, StreamingIngestError::QuotaExceeded(_)));

        let ok = store
            .ingest_batch(
                "tenant-quota",
                &created.id,
                IngestBatchRequest {
                    rows: vec![valid_row],
                    estimated_cpu_ms: 500,
                    estimated_ram_mb: 256,
                },
            )
            .expect("within quota must succeed");
        assert_eq!(ok.accepted_rows, 1);
        assert_eq!(ok.total_ingested_rows, 1);
        assert!(!ok.degraded_fallback);
        assert_eq!(ok.batch_checksum.len(), 64);
    }

    #[test]
    fn test_tenant_scoped_idempotency_key_deduplication() {
        let dir = TempDir::new().expect("tempdir");
        let store = StreamingIngestStore::open(dir.path()).expect("open store");

        let first = store
            .create("tenant-a", "shared-idem-key", sample_create_request(false))
            .expect("first create");
        let duplicate = store
            .create("tenant-a", "shared-idem-key", sample_create_request(false))
            .expect("duplicate create");
        assert_eq!(first.id, duplicate.id);
        assert_eq!(first.audit_checksum, duplicate.audit_checksum);

        let other_tenant = store
            .create("tenant-b", "shared-idem-key", sample_create_request(false))
            .expect("other tenant create");
        assert_ne!(first.id, other_tenant.id);
        assert_eq!(store.list("tenant-a").expect("list a").len(), 1);
        assert_eq!(store.list("tenant-b").expect("list b").len(), 1);
    }

    #[test]
    fn test_cross_tenant_idor_isolation() {
        let dir = TempDir::new().expect("tempdir");
        let store = StreamingIngestStore::open(dir.path()).expect("open store");

        let owner_pipeline = store
            .create("tenant-owner", "idem-idor", sample_create_request(false))
            .expect("create owner pipeline");

        assert!(matches!(
            store.get("tenant-attacker", &owner_pipeline.id),
            Err(StreamingIngestError::NotFound(_))
        ));

        assert!(matches!(
            store.update(
                "tenant-attacker",
                &owner_pipeline.id,
                UpdateIngestPipelineRequest {
                    expected_version: 1,
                    status: Some("hijacked".to_owned()),
                    dag_edges: None,
                    cpu_quota_ms: None,
                    ram_quota_mb: None,
                    payload_json: None,
                },
            ),
            Err(StreamingIngestError::NotFound(_))
        ));

        assert!(matches!(
            store.delete("tenant-attacker", &owner_pipeline.id),
            Err(StreamingIngestError::NotFound(_))
        ));

        assert!(matches!(
            store.ingest_batch(
                "tenant-attacker",
                &owner_pipeline.id,
                IngestBatchRequest {
                    rows: vec![json!({ "ts": 1, "event_id": "e", "value": 1 })],
                    estimated_cpu_ms: 10,
                    estimated_ram_mb: 10,
                },
            ),
            Err(StreamingIngestError::NotFound(_))
        ));

        assert!(store.list("tenant-attacker").expect("list attacker").is_empty());
        assert_eq!(
            store.get("tenant-owner", &owner_pipeline.id).expect("owner still intact").status,
            "active"
        );
    }

    #[test]
    fn test_cascading_delete_without_resurrection() {
        let dir = TempDir::new().expect("tempdir");
        let store = StreamingIngestStore::open(dir.path()).expect("open store");

        let original = store
            .create("tenant-del", "reusable-idem", sample_create_request(false))
            .expect("create original");

        store.delete("tenant-del", &original.id).expect("delete original");

        assert!(matches!(
            store.get("tenant-del", &original.id),
            Err(StreamingIngestError::NotFound(_))
        ));

        let recreated = store
            .create("tenant-del", "reusable-idem", sample_create_request(false))
            .expect("recreate with same idempotency key");
        assert_ne!(recreated.id, original.id);
        assert_eq!(store.list("tenant-del").expect("list").len(), 1);
    }

    #[test]
    fn test_ses2_degraded_mode_fallback_pipeline_and_tenant_level() {
        let dir = TempDir::new().expect("tempdir");
        let store = StreamingIngestStore::open(dir.path()).expect("open store");

        let sim_degraded = store
            .create("tenant-deg-1", "idem-deg-1", sample_create_request(true))
            .expect("create degraded");
        assert!(sim_degraded.degraded_mode);
        assert_eq!(sim_degraded.status, "degraded");

        let resp1 = store
            .ingest_batch(
                "tenant-deg-1",
                &sim_degraded.id,
                IngestBatchRequest {
                    rows: vec![json!({ "ts": 100, "event_id": "a", "value": 1 })],
                    estimated_cpu_ms: 50,
                    estimated_ram_mb: 32,
                },
            )
            .expect("ingest in simulated degraded mode");
        assert!(resp1.degraded_fallback);
        assert_eq!(resp1.accepted_rows, 1);

        let normal = store
            .create("tenant-deg-2", "idem-deg-2", sample_create_request(false))
            .expect("create normal");
        assert!(!normal.degraded_mode);

        store.set_tenant_degraded("tenant-deg-2", true).expect("enable tenant degraded flag");

        let resp2 = store
            .ingest_batch(
                "tenant-deg-2",
                &normal.id,
                IngestBatchRequest {
                    rows: vec![
                        json!({ "ts": 200, "event_id": "b", "value": 2 }),
                        json!({ "ts": 201, "event_id": "c", "value": 3 }),
                    ],
                    estimated_cpu_ms: 80,
                    estimated_ram_mb: 64,
                },
            )
            .expect("ingest under tenant degraded flag");
        assert!(resp2.degraded_fallback);
        assert_eq!(resp2.accepted_rows, 2);
        assert_eq!(resp2.total_ingested_rows, 2);

        let updated = store.get("tenant-deg-2", &normal.id).expect("get after degraded ingest");
        assert!(updated.degraded_mode);
        assert_eq!(updated.status, "degraded");
    }

    #[test]
    fn test_validation_errors_and_arrow_schema_enforcement() {
        let dir = TempDir::new().expect("tempdir");
        let store = StreamingIngestStore::open(dir.path()).expect("open store");

        let mut bad_name = sample_create_request(false);
        bad_name.pipeline_name = "   ".to_owned();
        assert!(matches!(
            store.create("tenant-val", "idem-1", bad_name),
            Err(StreamingIngestError::Validation(_))
        ));

        let mut bad_schema = sample_create_request(false);
        bad_schema.arrow_schema_fields = Vec::new();
        assert!(matches!(
            store.create("tenant-val", "idem-2", bad_schema),
            Err(StreamingIngestError::Validation(_))
        ));

        let mut dup_schema = sample_create_request(false);
        dup_schema.arrow_schema_fields = vec!["ts".to_owned(), "ts".to_owned()];
        assert!(matches!(
            store.create("tenant-val", "idem-3", dup_schema),
            Err(StreamingIngestError::Validation(_))
        ));

        let mut zero_quota = sample_create_request(false);
        zero_quota.cpu_quota_ms = 0;
        assert!(matches!(
            store.create("tenant-val", "idem-4", zero_quota),
            Err(StreamingIngestError::Validation(_))
        ));

        assert!(matches!(
            store.create("bad::tenant", "idem-5", sample_create_request(false)),
            Err(StreamingIngestError::Validation(_))
        ));

        let valid = store
            .create("tenant-val", "idem-ok", sample_create_request(false))
            .expect("create valid");

        let empty_batch = store.ingest_batch(
            "tenant-val",
            &valid.id,
            IngestBatchRequest { rows: Vec::new(), estimated_cpu_ms: 10, estimated_ram_mb: 10 },
        );
        assert!(matches!(empty_batch, Err(StreamingIngestError::Validation(_))));

        let missing_field = store.ingest_batch(
            "tenant-val",
            &valid.id,
            IngestBatchRequest {
                rows: vec![json!({ "ts": 1, "event_id": "e1" })],
                estimated_cpu_ms: 10,
                estimated_ram_mb: 10,
            },
        );
        assert!(matches!(missing_field, Err(StreamingIngestError::Validation(_))));
    }

    #[test]
    fn test_canonical_sha256_checksum_is_key_order_independent() {
        let a = json!({ "b": 2, "a": 1, "nested": { "y": true, "x": false } });
        let b = json!({ "nested": { "x": false, "y": true }, "a": 1, "b": 2 });
        let digest_a = compute_canonical_checksum(&a);
        let digest_b = compute_canonical_checksum(&b);
        assert_eq!(digest_a, digest_b);
        assert_eq!(digest_a.len(), 64);
    }
}
