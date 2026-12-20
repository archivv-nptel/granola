//! R24-F60: Automated Synonym Mining & Taxonomy Builder.
//!
//! ACID LMDB-backed store for synonym mining from anonymized query reformulation
//! pairs and DAG-validated hierarchical taxonomies, with optimistic locking,
//! idempotency, per-tenant degraded-mode gating, 1-click HITL candidate review,
//! and immutable CloudEvents 1.0 audit logging.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use heed::types::{SerdeJson, Str};
use heed::{CommitOrAbort, Database, Env, EnvOpenOptions, WithoutTls};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub const FEATURE_ID: &str = "R24-F60";
pub const SCHEMA_VERSION: &str = "1";
pub const EVENT_SOURCE: &str = "granola://synonym-taxonomy/r24-f60";

const DB_RECORDS: &str = "granola_synonym_taxonomy_f60_records";
const DB_IDEMP: &str = "granola_synonym_taxonomy_f60_idemp";
const DB_EVENTS: &str = "granola_synonym_taxonomy_f60_events";
const DB_META: &str = "granola_synonym_taxonomy_f60_meta";
const DB_DEGRADED: &str = "granola_synonym_taxonomy_f60_degraded";

const META_SCHEMA_VERSION_KEY: &str = "schema_version";

#[derive(Debug, Error)]
pub enum SynonymTaxonomyError {
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("version conflict: expected {expected}, actual {actual}")]
    VersionConflict { expected: u64, actual: u64 },
    #[error("cycle detected in taxonomy DAG: {0}")]
    CycleDetected(String),
    #[error("storage error: {0}")]
    Storage(String),
    #[error("serialization error: {0}")]
    Serialization(String),
}

impl From<heed::Error> for SynonymTaxonomyError {
    fn from(err: heed::Error) -> Self {
        Self::Storage(err.to_string())
    }
}

impl From<serde_json::Error> for SynonymTaxonomyError {
    fn from(err: serde_json::Error) -> Self {
        Self::Serialization(err.to_string())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SynonymApprovalStatus {
    Pending,
    Approved,
    Rejected,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SynonymCandidate {
    pub candidate_id: String,
    pub source_term: String,
    pub target_term: String,
    pub confidence: f64,
    pub co_occurrence_count: u64,
    pub status: SynonymApprovalStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaxonomyNode {
    pub id: String,
    pub label: String,
    pub parent_id: Option<String>,
    pub synonyms: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SynonymTaxonomyRecord {
    pub id: String,
    pub tenant_id: String,
    pub name: String,
    pub auto_approve_threshold: f64,
    pub candidates: Vec<SynonymCandidate>,
    pub taxonomy_nodes: Vec<TaxonomyNode>,
    pub version: u64,
    pub created_at: u64,
    pub updated_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateSynonymTaxonomyRequest {
    pub name: String,
    pub auto_approve_threshold: f64,
    #[serde(default)]
    pub taxonomy_nodes: Vec<TaxonomyNode>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateSynonymTaxonomyRequest {
    pub expected_version: u64,
    pub name: Option<String>,
    pub auto_approve_threshold: Option<f64>,
    pub taxonomy_nodes: Option<Vec<TaxonomyNode>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueryReformulationPair {
    pub session_hash: String,
    pub original_query: String,
    pub reformulated_query: String,
    pub clicked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MineSynonymsRequest {
    pub pairs: Vec<QueryReformulationPair>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MineSynonymsResponse {
    pub taxonomy_id: String,
    pub mined_count: usize,
    pub auto_approved_count: usize,
    pub pending_hitl_count: usize,
    pub candidates: Vec<SynonymCandidate>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReviewCandidateRequest {
    pub candidate_id: String,
    pub approve: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CloudEventRecord {
    pub specversion: String,
    pub id: String,
    pub source: String,
    pub r#type: String,
    pub subject: String,
    pub time: u64,
    pub tenant_id: String,
    pub actor_id: String,
    pub data: serde_json::Value,
}

pub struct SynonymTaxonomyStore {
    env: Env<WithoutTls>,
    records: Database<'static, Str, SerdeJson<SynonymTaxonomyRecord>>,
    idemp: Database<'static, Str, Str>,
    events: Database<'static, Str, SerdeJson<CloudEventRecord>>,
    meta: Database<'static, Str, Str>,
    degraded: Database<'static, Str, SerdeJson<bool>>,
}

impl SynonymTaxonomyStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, SynonymTaxonomyError> {
        let dir = path.as_ref();
        fs::create_dir_all(dir).map_err(|e| SynonymTaxonomyError::Storage(e.to_string()))?;
        let env = unsafe {
            EnvOpenOptions::new()
                .read_txn_without_tls()
                .map_size(64 * 1024 * 1024)
                .max_dbs(8)
                .open(dir)?
        };
        let wtxn = env.write_txn()?;
        let CommitOrAbort::Commit((records, idemp, events, meta, degraded)) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, heed::Error> {
                let records = dbo.create_database(wtxn, Some(DB_RECORDS))?;
                let idemp = dbo.create_database(wtxn, Some(DB_IDEMP))?;
                let events = dbo.create_database(wtxn, Some(DB_EVENTS))?;
                let meta = dbo.create_database(wtxn, Some(DB_META))?;
                let degraded = dbo.create_database(wtxn, Some(DB_DEGRADED))?;
                Ok(CommitOrAbort::<_, ()>::Commit((records, idemp, events, meta, degraded)))
            })
            .map_err(|e| SynonymTaxonomyError::Storage(format!("lmdb init failed: {e:?}")))?
        else {
            return Err(SynonymTaxonomyError::Storage("lmdb init aborted".to_string()));
        };

        let mut schema_txn = env.write_txn()?;
        match meta.get(&schema_txn, META_SCHEMA_VERSION_KEY)? {
            Some(existing) if existing != SCHEMA_VERSION => {
                return Err(SynonymTaxonomyError::Storage(format!(
                    "unsupported schema version: expected {SCHEMA_VERSION}, found {existing}"
                )));
            }
            Some(_) => {}
            None => {
                meta.put(&mut schema_txn, META_SCHEMA_VERSION_KEY, SCHEMA_VERSION)?;
            }
        }
        schema_txn.commit()?;

        Ok(Self { env, records, idemp, events, meta, degraded })
    }

    pub fn create(
        &self,
        tenant_id: &str,
        actor_id: &str,
        idempotency_key: Option<&str>,
        req: CreateSynonymTaxonomyRequest,
    ) -> Result<SynonymTaxonomyRecord, SynonymTaxonomyError> {
        validate_identifier(tenant_id, "tenant_id")?;
        validate_identifier(actor_id, "actor_id")?;
        let name = req.name.trim();
        if name.is_empty() {
            return Err(SynonymTaxonomyError::InvalidInput("name must not be empty".to_string()));
        }
        validate_threshold(req.auto_approve_threshold)?;
        validate_taxonomy_dag(&req.taxonomy_nodes)?;

        let mut wtxn = self.env.write_txn()?;
        if let Some(key) = idempotency_key.filter(|k| !k.trim().is_empty()) {
            let ikey = format!("{tenant_id}::{}", key.trim());
            if let Some(existing_id) = self.idemp.get(&wtxn, &ikey)? {
                let rkey = record_key(tenant_id, existing_id);
                if let Some(existing) = self.records.get(&wtxn, &rkey)? {
                    return Ok(existing);
                }
            }
        }

        let id = Uuid::new_v4().to_string();
        let now = now_epoch_secs();
        let record = SynonymTaxonomyRecord {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            name: name.to_string(),
            auto_approve_threshold: req.auto_approve_threshold,
            candidates: Vec::new(),
            taxonomy_nodes: req.taxonomy_nodes,
            version: 1,
            created_at: now,
            updated_at: now,
        };

        let rkey = record_key(tenant_id, &id);
        self.records.put(&mut wtxn, &rkey, &record)?;
        if let Some(key) = idempotency_key.filter(|k| !k.trim().is_empty()) {
            let ikey = format!("{tenant_id}::{}", key.trim());
            self.idemp.put(&mut wtxn, &ikey, &id)?;
        }

        self.append_event(
            &mut wtxn,
            tenant_id,
            actor_id,
            "com.strataiq.r24.synonym_taxonomy.created.v1",
            &id,
            serde_json::json!({
                "name": record.name,
                "auto_approve_threshold": record.auto_approve_threshold,
                "taxonomy_node_count": record.taxonomy_nodes.len(),
                "version": record.version,
            }),
        )?;

        wtxn.commit()?;
        Ok(record)
    }

    pub fn get(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<SynonymTaxonomyRecord, SynonymTaxonomyError> {
        validate_identifier(tenant_id, "tenant_id")?;
        validate_identifier(id, "id")?;
        let rtxn = self.env.read_txn()?;
        let rkey = record_key(tenant_id, id);
        self.records
            .get(&rtxn, &rkey)?
            .ok_or_else(|| SynonymTaxonomyError::NotFound(format!("taxonomy {id} not found")))
    }

    pub fn list(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<SynonymTaxonomyRecord>, SynonymTaxonomyError> {
        validate_identifier(tenant_id, "tenant_id")?;
        let rtxn = self.env.read_txn()?;
        let prefix = format!("{tenant_id}::");
        let mut results = Vec::new();
        for item in self.records.prefix_iter(&rtxn, &prefix)? {
            let (_k, v) = item?;
            results.push(v);
        }
        Ok(results)
    }

    pub fn update(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        req: UpdateSynonymTaxonomyRequest,
    ) -> Result<SynonymTaxonomyRecord, SynonymTaxonomyError> {
        validate_identifier(tenant_id, "tenant_id")?;
        validate_identifier(actor_id, "actor_id")?;
        validate_identifier(id, "id")?;

        if let Some(ref raw_name) = req.name {
            if raw_name.trim().is_empty() {
                return Err(SynonymTaxonomyError::InvalidInput(
                    "name must not be empty".to_string(),
                ));
            }
        }
        if let Some(threshold) = req.auto_approve_threshold {
            validate_threshold(threshold)?;
        }
        if let Some(ref nodes) = req.taxonomy_nodes {
            validate_taxonomy_dag(nodes)?;
        }

        let mut wtxn = self.env.write_txn()?;
        let rkey = record_key(tenant_id, id);
        let mut record = self
            .records
            .get(&wtxn, &rkey)?
            .ok_or_else(|| SynonymTaxonomyError::NotFound(format!("taxonomy {id} not found")))?;

        if record.version != req.expected_version {
            return Err(SynonymTaxonomyError::VersionConflict {
                expected: req.expected_version,
                actual: record.version,
            });
        }

        if let Some(raw_name) = req.name {
            record.name = raw_name.trim().to_string();
        }
        if let Some(threshold) = req.auto_approve_threshold {
            record.auto_approve_threshold = threshold;
        }
        if let Some(nodes) = req.taxonomy_nodes {
            record.taxonomy_nodes = nodes;
        }
        record.version += 1;
        record.updated_at = now_epoch_secs();

        self.records.put(&mut wtxn, &rkey, &record)?;
        self.append_event(
            &mut wtxn,
            tenant_id,
            actor_id,
            "com.strataiq.r24.synonym_taxonomy.updated.v1",
            id,
            serde_json::json!({
                "name": record.name,
                "auto_approve_threshold": record.auto_approve_threshold,
                "taxonomy_node_count": record.taxonomy_nodes.len(),
                "version": record.version,
            }),
        )?;

        wtxn.commit()?;
        Ok(record)
    }

    pub fn delete(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
    ) -> Result<(), SynonymTaxonomyError> {
        validate_identifier(tenant_id, "tenant_id")?;
        validate_identifier(actor_id, "actor_id")?;
        validate_identifier(id, "id")?;

        let mut wtxn = self.env.write_txn()?;
        let rkey = record_key(tenant_id, id);
        let removed = self.records.delete(&mut wtxn, &rkey)?;
        if !removed {
            return Err(SynonymTaxonomyError::NotFound(format!("taxonomy {id} not found")));
        }

        let idemp_prefix = format!("{tenant_id}::");
        let stale_keys: Vec<String> = self
            .idemp
            .prefix_iter(&wtxn, &idemp_prefix)?
            .filter_map(|res| res.ok())
            .filter(|(_k, v)| *v == id)
            .map(|(k, _v)| k.to_string())
            .collect();
        for key in stale_keys {
            self.idemp.delete(&mut wtxn, &key)?;
        }

        self.append_event(
            &mut wtxn,
            tenant_id,
            actor_id,
            "com.strataiq.r24.synonym_taxonomy.deleted.v1",
            id,
            serde_json::json!({
                "taxonomy_id": id,
                "deleted": true,
            }),
        )?;

        wtxn.commit()?;
        Ok(())
    }

    pub fn set_degraded_mode(
        &self,
        tenant_id: &str,
        actor_id: &str,
        degraded: bool,
    ) -> Result<bool, SynonymTaxonomyError> {
        validate_identifier(tenant_id, "tenant_id")?;
        validate_identifier(actor_id, "actor_id")?;

        let mut wtxn = self.env.write_txn()?;
        self.degraded.put(&mut wtxn, tenant_id, &degraded)?;
        self.append_event(
            &mut wtxn,
            tenant_id,
            actor_id,
            "com.strataiq.r24.synonym_taxonomy.degraded_mode_changed.v1",
            tenant_id,
            serde_json::json!({
                "degraded": degraded,
            }),
        )?;
        wtxn.commit()?;
        Ok(degraded)
    }

    pub fn is_degraded(&self, tenant_id: &str) -> Result<bool, SynonymTaxonomyError> {
        validate_identifier(tenant_id, "tenant_id")?;
        let rtxn = self.env.read_txn()?;
        Ok(self.degraded.get(&rtxn, tenant_id)?.unwrap_or(false))
    }

    pub fn list_events(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<CloudEventRecord>, SynonymTaxonomyError> {
        validate_identifier(tenant_id, "tenant_id")?;
        let rtxn = self.env.read_txn()?;
        let prefix = format!("{tenant_id}::");
        let mut events = Vec::new();
        for item in self.events.prefix_iter(&rtxn, &prefix)? {
            let (_k, v) = item?;
            events.push(v);
        }
        Ok(events)
    }

    pub fn mine_synonyms(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        req: MineSynonymsRequest,
    ) -> Result<MineSynonymsResponse, SynonymTaxonomyError> {
        validate_identifier(tenant_id, "tenant_id")?;
        validate_identifier(actor_id, "actor_id")?;
        validate_identifier(id, "id")?;

        let mut wtxn = self.env.write_txn()?;
        let rkey = record_key(tenant_id, id);
        let mut record = self
            .records
            .get(&wtxn, &rkey)?
            .ok_or_else(|| SynonymTaxonomyError::NotFound(format!("taxonomy {id} not found")))?;

        let degraded = self.degraded.get(&wtxn, tenant_id)?.unwrap_or(false);

        #[derive(Default)]
        struct PairStats {
            total: u64,
            clicked: u64,
            session_digests: BTreeSet<String>,
        }

        let mut grouped: BTreeMap<(String, String), PairStats> = BTreeMap::new();
        for pair in &req.pairs {
            let src = normalize_term(&pair.original_query);
            let dst = normalize_term(&pair.reformulated_query);
            if src.is_empty() || dst.is_empty() || src == dst {
                continue;
            }
            let session_digest = sha256_hex(&pair.session_hash);
            let entry = grouped.entry((src, dst)).or_default();
            entry.total += 1;
            if pair.clicked {
                entry.clicked += 1;
            }
            entry.session_digests.insert(session_digest);
        }

        let mut mined_candidates = Vec::with_capacity(grouped.len());
        let mut auto_approved_count = 0usize;
        let mut pending_hitl_count = 0usize;

        for ((source_term, target_term), stats) in grouped {
            let confidence =
                if stats.total == 0 { 0.0 } else { stats.clicked as f64 / stats.total as f64 };
            let status = if confidence >= record.auto_approve_threshold && !degraded {
                auto_approved_count += 1;
                SynonymApprovalStatus::Approved
            } else {
                pending_hitl_count += 1;
                SynonymApprovalStatus::Pending
            };

            let candidate_id = compute_candidate_id(tenant_id, id, &source_term, &target_term);
            mined_candidates.push(SynonymCandidate {
                candidate_id,
                source_term,
                target_term,
                confidence,
                co_occurrence_count: stats.total,
                status,
            });
        }

        for candidate in &mined_candidates {
            if let Some(existing) =
                record.candidates.iter_mut().find(|c| c.candidate_id == candidate.candidate_id)
            {
                *existing = candidate.clone();
            } else {
                record.candidates.push(candidate.clone());
            }
        }

        record.version += 1;
        record.updated_at = now_epoch_secs();
        self.records.put(&mut wtxn, &rkey, &record)?;

        let mined_count = mined_candidates.len();
        self.append_event(
            &mut wtxn,
            tenant_id,
            actor_id,
            "com.strataiq.r24.synonym_taxonomy.mined.v1",
            id,
            serde_json::json!({
                "taxonomy_id": id,
                "mined_count": mined_count,
                "auto_approved_count": auto_approved_count,
                "pending_hitl_count": pending_hitl_count,
                "degraded_mode": degraded,
                "version": record.version,
            }),
        )?;

        wtxn.commit()?;

        Ok(MineSynonymsResponse {
            taxonomy_id: id.to_string(),
            mined_count,
            auto_approved_count,
            pending_hitl_count,
            candidates: mined_candidates,
        })
    }

    pub fn review_candidate(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        req: ReviewCandidateRequest,
    ) -> Result<SynonymTaxonomyRecord, SynonymTaxonomyError> {
        validate_identifier(tenant_id, "tenant_id")?;
        validate_identifier(actor_id, "actor_id")?;
        validate_identifier(id, "id")?;
        validate_identifier(&req.candidate_id, "candidate_id")?;

        let mut wtxn = self.env.write_txn()?;
        let rkey = record_key(tenant_id, id);
        let mut record = self
            .records
            .get(&wtxn, &rkey)?
            .ok_or_else(|| SynonymTaxonomyError::NotFound(format!("taxonomy {id} not found")))?;

        let candidate =
            record.candidates.iter_mut().find(|c| c.candidate_id == req.candidate_id).ok_or_else(
                || {
                    SynonymTaxonomyError::NotFound(format!(
                        "candidate {} not found in taxonomy {id}",
                        req.candidate_id
                    ))
                },
            )?;

        candidate.status = if req.approve {
            SynonymApprovalStatus::Approved
        } else {
            SynonymApprovalStatus::Rejected
        };
        let new_status = candidate.status.clone();

        record.version += 1;
        record.updated_at = now_epoch_secs();
        self.records.put(&mut wtxn, &rkey, &record)?;

        self.append_event(
            &mut wtxn,
            tenant_id,
            actor_id,
            "com.strataiq.r24.synonym_taxonomy.candidate_reviewed.v1",
            id,
            serde_json::json!({
                "taxonomy_id": id,
                "candidate_id": req.candidate_id,
                "status": new_status,
                "version": record.version,
            }),
        )?;

        wtxn.commit()?;
        Ok(record)
    }

    fn append_event(
        &self,
        wtxn: &mut heed::RwTxn<'_>,
        tenant_id: &str,
        actor_id: &str,
        event_type: &str,
        subject: &str,
        data: serde_json::Value,
    ) -> Result<CloudEventRecord, SynonymTaxonomyError> {
        let seq_key = format!("event_seq::{tenant_id}");
        let next_seq =
            self.meta.get(wtxn, &seq_key)?.and_then(|s| s.parse::<u64>().ok()).unwrap_or(0) + 1;
        let seq_str = next_seq.to_string();
        self.meta.put(wtxn, &seq_key, &seq_str)?;

        let event = CloudEventRecord {
            specversion: "1.0".to_string(),
            id: Uuid::new_v4().to_string(),
            source: EVENT_SOURCE.to_string(),
            r#type: event_type.to_string(),
            subject: subject.to_string(),
            time: now_epoch_secs(),
            tenant_id: tenant_id.to_string(),
            actor_id: actor_id.to_string(),
            data,
        };
        let ekey = format!("{tenant_id}::{next_seq:020}::{}", event.id);
        self.events.put(wtxn, &ekey, &event)?;
        Ok(event)
    }
}

fn validate_identifier(value: &str, field: &str) -> Result<(), SynonymTaxonomyError> {
    if value.trim().is_empty() {
        return Err(SynonymTaxonomyError::InvalidInput(format!("{field} must not be empty")));
    }
    Ok(())
}

fn validate_threshold(threshold: f64) -> Result<(), SynonymTaxonomyError> {
    if !threshold.is_finite() || threshold <= 0.0 || threshold > 1.0 {
        return Err(SynonymTaxonomyError::InvalidInput(
            "auto_approve_threshold must be in (0.0, 1.0]".to_string(),
        ));
    }
    Ok(())
}

/// Validates that `nodes` have unique non-empty IDs, non-empty labels, valid parent references,
/// and form a directed acyclic graph (DAG) using Kahn's topological sort algorithm.
fn validate_taxonomy_dag(nodes: &[TaxonomyNode]) -> Result<(), SynonymTaxonomyError> {
    let mut node_ids: HashSet<&str> = HashSet::with_capacity(nodes.len());
    for node in nodes {
        let id = node.id.trim();
        if id.is_empty() {
            return Err(SynonymTaxonomyError::InvalidInput(
                "taxonomy node id must not be empty".to_string(),
            ));
        }
        if node.label.trim().is_empty() {
            return Err(SynonymTaxonomyError::InvalidInput(format!(
                "taxonomy node '{id}' label must not be empty"
            )));
        }
        if !node_ids.insert(id) {
            return Err(SynonymTaxonomyError::InvalidInput(format!(
                "duplicate taxonomy node id '{id}'"
            )));
        }
    }

    let mut adj: HashMap<&str, Vec<&str>> = HashMap::with_capacity(nodes.len());
    let mut in_degree: HashMap<&str, usize> = HashMap::with_capacity(nodes.len());
    for &id in &node_ids {
        adj.insert(id, Vec::new());
        in_degree.insert(id, 0);
    }

    for node in nodes {
        let id = node.id.trim();
        if let Some(ref raw_parent) = node.parent_id {
            let parent_id = raw_parent.trim();
            if parent_id == id {
                return Err(SynonymTaxonomyError::CycleDetected(format!(
                    "self-cycle on node '{id}'"
                )));
            }
            if !node_ids.contains(parent_id) {
                return Err(SynonymTaxonomyError::InvalidInput(format!(
                    "node '{id}' references missing parent '{parent_id}'"
                )));
            }
            if let Some(children) = adj.get_mut(parent_id) {
                children.push(id);
            }
            if let Some(deg) = in_degree.get_mut(id) {
                *deg += 1;
            }
        }
    }

    let mut queue: VecDeque<&str> =
        in_degree.iter().filter_map(|(&id, &deg)| if deg == 0 { Some(id) } else { None }).collect();

    let mut visited = 0usize;
    while let Some(current) = queue.pop_front() {
        visited += 1;
        if let Some(children) = adj.get(current) {
            for &child in children {
                if let Some(deg) = in_degree.get_mut(child) {
                    *deg -= 1;
                    if *deg == 0 {
                        queue.push_back(child);
                    }
                }
            }
        }
    }

    if visited != node_ids.len() {
        return Err(SynonymTaxonomyError::CycleDetected(format!(
            "detected cycle involving {} of {} taxonomy nodes",
            node_ids.len() - visited,
            node_ids.len()
        )));
    }

    Ok(())
}

fn record_key(tenant_id: &str, id: &str) -> String {
    format!("{tenant_id}::{id}")
}

fn normalize_term(term: &str) -> String {
    term.split_whitespace().map(|s| s.to_lowercase()).collect::<Vec<_>>().join(" ")
}

fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

fn compute_candidate_id(tenant_id: &str, taxonomy_id: &str, source: &str, target: &str) -> String {
    let payload = format!("{tenant_id}::{taxonomy_id}::{source}::{target}");
    let digest = sha256_hex(&payload);
    format!("cand_{}", &digest[..16])
}

fn now_epoch_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn sample_dag() -> Vec<TaxonomyNode> {
        vec![
            TaxonomyNode {
                id: "electronics".to_string(),
                label: "Electronics".to_string(),
                parent_id: None,
                synonyms: vec!["tech".to_string()],
            },
            TaxonomyNode {
                id: "laptops".to_string(),
                label: "Laptops".to_string(),
                parent_id: Some("electronics".to_string()),
                synonyms: vec!["notebooks".to_string()],
            },
            TaxonomyNode {
                id: "ultrabooks".to_string(),
                label: "Ultrabooks".to_string(),
                parent_id: Some("laptops".to_string()),
                synonyms: vec!["thin-and-light".to_string()],
            },
        ]
    }

    #[test]
    fn crud_lifecycle_works() {
        let dir = tempdir().expect("tempdir");
        let store = SynonymTaxonomyStore::open(dir.path()).expect("open");

        let created = store
            .create(
                "tenant-a",
                "alice",
                None,
                CreateSynonymTaxonomyRequest {
                    name: "Catalog Synonyms".to_string(),
                    auto_approve_threshold: 0.75,
                    taxonomy_nodes: sample_dag(),
                },
            )
            .expect("create");
        assert_eq!(created.version, 1);
        assert_eq!(created.tenant_id, "tenant-a");
        assert_eq!(created.name, "Catalog Synonyms");
        assert_eq!(created.taxonomy_nodes.len(), 3);

        let fetched = store.get("tenant-a", &created.id).expect("get");
        assert_eq!(fetched, created);

        let listed = store.list("tenant-a").expect("list");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, created.id);

        let updated = store
            .update(
                "tenant-a",
                "alice",
                &created.id,
                UpdateSynonymTaxonomyRequest {
                    expected_version: 1,
                    name: Some("Catalog Synonyms v2".to_string()),
                    auto_approve_threshold: Some(0.8),
                    taxonomy_nodes: None,
                },
            )
            .expect("update");
        assert_eq!(updated.version, 2);
        assert_eq!(updated.name, "Catalog Synonyms v2");
        assert_eq!(updated.auto_approve_threshold, 0.8);

        store.delete("tenant-a", "alice", &created.id).expect("delete");
        assert!(matches!(
            store.get("tenant-a", &created.id),
            Err(SynonymTaxonomyError::NotFound(_))
        ));
    }

    #[test]
    fn lmdb_reopen_persistence() {
        let dir = tempdir().expect("tempdir");
        let created_id = {
            let store = SynonymTaxonomyStore::open(dir.path()).expect("open 1");
            let rec = store
                .create(
                    "tenant-p",
                    "bob",
                    None,
                    CreateSynonymTaxonomyRequest {
                        name: "Persistent Tax".to_string(),
                        auto_approve_threshold: 0.6,
                        taxonomy_nodes: sample_dag(),
                    },
                )
                .expect("create");
            store
                .mine_synonyms(
                    "tenant-p",
                    "bob",
                    &rec.id,
                    MineSynonymsRequest {
                        pairs: vec![QueryReformulationPair {
                            session_hash: "sess-1".to_string(),
                            original_query: "laptop".to_string(),
                            reformulated_query: "notebook".to_string(),
                            clicked: true,
                        }],
                    },
                )
                .expect("mine");
            rec.id
        };

        let reopened = SynonymTaxonomyStore::open(dir.path()).expect("open 2");
        let fetched = reopened.get("tenant-p", &created_id).expect("get after reopen");
        assert_eq!(fetched.name, "Persistent Tax");
        assert_eq!(fetched.version, 2);
        assert_eq!(fetched.candidates.len(), 1);
        assert_eq!(fetched.candidates[0].status, SynonymApprovalStatus::Approved);
        assert_eq!(reopened.list_events("tenant-p").expect("events").len(), 2);
    }

    #[test]
    fn cross_tenant_idor_isolation() {
        let dir = tempdir().expect("tempdir");
        let store = SynonymTaxonomyStore::open(dir.path()).expect("open");

        let rec = store
            .create(
                "tenant-a",
                "alice",
                None,
                CreateSynonymTaxonomyRequest {
                    name: "Secret Tax".to_string(),
                    auto_approve_threshold: 0.7,
                    taxonomy_nodes: sample_dag(),
                },
            )
            .expect("create");

        assert!(matches!(store.get("tenant-b", &rec.id), Err(SynonymTaxonomyError::NotFound(_))));
        assert!(store.list("tenant-b").expect("list b").is_empty());
        assert!(matches!(
            store.update(
                "tenant-b",
                "mallory",
                &rec.id,
                UpdateSynonymTaxonomyRequest {
                    expected_version: 1,
                    name: Some("Pwned".to_string()),
                    auto_approve_threshold: None,
                    taxonomy_nodes: None,
                },
            ),
            Err(SynonymTaxonomyError::NotFound(_))
        ));
        assert!(matches!(
            store.delete("tenant-b", "mallory", &rec.id),
            Err(SynonymTaxonomyError::NotFound(_))
        ));
        assert!(store.list_events("tenant-b").expect("events b").is_empty());
    }

    #[test]
    fn idempotency_returns_same_record() {
        let dir = tempdir().expect("tempdir");
        let store = SynonymTaxonomyStore::open(dir.path()).expect("open");

        let first = store
            .create(
                "tenant-i",
                "alice",
                Some("idem-key-1"),
                CreateSynonymTaxonomyRequest {
                    name: "Idemp Tax".to_string(),
                    auto_approve_threshold: 0.7,
                    taxonomy_nodes: vec![],
                },
            )
            .expect("first create");

        let second = store
            .create(
                "tenant-i",
                "alice",
                Some("idem-key-1"),
                CreateSynonymTaxonomyRequest {
                    name: "Different Name".to_string(),
                    auto_approve_threshold: 0.9,
                    taxonomy_nodes: vec![],
                },
            )
            .expect("second create");

        assert_eq!(first.id, second.id);
        assert_eq!(second.name, "Idemp Tax");
        assert_eq!(store.list("tenant-i").expect("list").len(), 1);
    }

    #[test]
    fn optimistic_lock_version_conflict() {
        let dir = tempdir().expect("tempdir");
        let store = SynonymTaxonomyStore::open(dir.path()).expect("open");

        let rec = store
            .create(
                "tenant-v",
                "alice",
                None,
                CreateSynonymTaxonomyRequest {
                    name: "Locked Tax".to_string(),
                    auto_approve_threshold: 0.5,
                    taxonomy_nodes: vec![],
                },
            )
            .expect("create");

        store
            .update(
                "tenant-v",
                "alice",
                &rec.id,
                UpdateSynonymTaxonomyRequest {
                    expected_version: 1,
                    name: Some("Updated".to_string()),
                    auto_approve_threshold: None,
                    taxonomy_nodes: None,
                },
            )
            .expect("update v1->v2");

        let err = store
            .update(
                "tenant-v",
                "alice",
                &rec.id,
                UpdateSynonymTaxonomyRequest {
                    expected_version: 1,
                    name: Some("Stale".to_string()),
                    auto_approve_threshold: None,
                    taxonomy_nodes: None,
                },
            )
            .expect_err("must conflict");

        assert!(matches!(err, SynonymTaxonomyError::VersionConflict { expected: 1, actual: 2 }));
    }

    #[test]
    fn kahn_dag_cycle_detection_on_create_and_update() {
        let dir = tempdir().expect("tempdir");
        let store = SynonymTaxonomyStore::open(dir.path()).expect("open");

        let cyclic_nodes = vec![
            TaxonomyNode {
                id: "a".to_string(),
                label: "Node A".to_string(),
                parent_id: Some("c".to_string()),
                synonyms: vec![],
            },
            TaxonomyNode {
                id: "b".to_string(),
                label: "Node B".to_string(),
                parent_id: Some("a".to_string()),
                synonyms: vec![],
            },
            TaxonomyNode {
                id: "c".to_string(),
                label: "Node C".to_string(),
                parent_id: Some("b".to_string()),
                synonyms: vec![],
            },
        ];

        assert!(matches!(
            store.create(
                "tenant-c",
                "alice",
                None,
                CreateSynonymTaxonomyRequest {
                    name: "Cyclic Tax".to_string(),
                    auto_approve_threshold: 0.7,
                    taxonomy_nodes: cyclic_nodes.clone(),
                },
            ),
            Err(SynonymTaxonomyError::CycleDetected(_))
        ));

        let self_cycle = vec![TaxonomyNode {
            id: "self".to_string(),
            label: "Self".to_string(),
            parent_id: Some("self".to_string()),
            synonyms: vec![],
        }];
        assert!(matches!(
            store.create(
                "tenant-c",
                "alice",
                None,
                CreateSynonymTaxonomyRequest {
                    name: "Self Cycle".to_string(),
                    auto_approve_threshold: 0.7,
                    taxonomy_nodes: self_cycle,
                },
            ),
            Err(SynonymTaxonomyError::CycleDetected(_))
        ));

        let valid = store
            .create(
                "tenant-c",
                "alice",
                None,
                CreateSynonymTaxonomyRequest {
                    name: "Valid Then Cyclic".to_string(),
                    auto_approve_threshold: 0.7,
                    taxonomy_nodes: sample_dag(),
                },
            )
            .expect("valid create");

        assert!(matches!(
            store.update(
                "tenant-c",
                "alice",
                &valid.id,
                UpdateSynonymTaxonomyRequest {
                    expected_version: 1,
                    name: None,
                    auto_approve_threshold: None,
                    taxonomy_nodes: Some(cyclic_nodes),
                },
            ),
            Err(SynonymTaxonomyError::CycleDetected(_))
        ));
    }

    #[test]
    fn mine_synonyms_auto_approve_vs_hitl_pending() {
        let dir = tempdir().expect("tempdir");
        let store = SynonymTaxonomyStore::open(dir.path()).expect("open");

        let rec = store
            .create(
                "tenant-m",
                "miner",
                None,
                CreateSynonymTaxonomyRequest {
                    name: "Mining Tax".to_string(),
                    auto_approve_threshold: 0.75,
                    taxonomy_nodes: sample_dag(),
                },
            )
            .expect("create");

        let resp = store
            .mine_synonyms(
                "tenant-m",
                "miner",
                &rec.id,
                MineSynonymsRequest {
                    pairs: vec![
                        // 3/4 clicked = 0.75 -> Approved
                        QueryReformulationPair {
                            session_hash: "s1".to_string(),
                            original_query: "TV".to_string(),
                            reformulated_query: "television".to_string(),
                            clicked: true,
                        },
                        QueryReformulationPair {
                            session_hash: "s2".to_string(),
                            original_query: "tv".to_string(),
                            reformulated_query: "Television".to_string(),
                            clicked: true,
                        },
                        QueryReformulationPair {
                            session_hash: "s3".to_string(),
                            original_query: "tv".to_string(),
                            reformulated_query: "television".to_string(),
                            clicked: true,
                        },
                        QueryReformulationPair {
                            session_hash: "s4".to_string(),
                            original_query: "tv".to_string(),
                            reformulated_query: "television".to_string(),
                            clicked: false,
                        },
                        // 1/2 clicked = 0.50 -> Pending HITL
                        QueryReformulationPair {
                            session_hash: "s5".to_string(),
                            original_query: "fridge".to_string(),
                            reformulated_query: "refrigerator".to_string(),
                            clicked: true,
                        },
                        QueryReformulationPair {
                            session_hash: "s6".to_string(),
                            original_query: "fridge".to_string(),
                            reformulated_query: "refrigerator".to_string(),
                            clicked: false,
                        },
                    ],
                },
            )
            .expect("mine");

        assert_eq!(resp.taxonomy_id, rec.id);
        assert_eq!(resp.mined_count, 2);
        assert_eq!(resp.auto_approved_count, 1);
        assert_eq!(resp.pending_hitl_count, 1);

        let tv = resp.candidates.iter().find(|c| c.source_term == "tv").expect("tv candidate");
        assert!((tv.confidence - 0.75).abs() < 1e-9);
        assert_eq!(tv.co_occurrence_count, 4);
        assert_eq!(tv.status, SynonymApprovalStatus::Approved);

        let fridge =
            resp.candidates.iter().find(|c| c.source_term == "fridge").expect("fridge candidate");
        assert!((fridge.confidence - 0.5).abs() < 1e-9);
        assert_eq!(fridge.co_occurrence_count, 2);
        assert_eq!(fridge.status, SynonymApprovalStatus::Pending);
    }

    #[test]
    fn hitl_review_approve_and_reject() {
        let dir = tempdir().expect("tempdir");
        let store = SynonymTaxonomyStore::open(dir.path()).expect("open");

        let rec = store
            .create(
                "tenant-r",
                "alice",
                None,
                CreateSynonymTaxonomyRequest {
                    name: "Review Tax".to_string(),
                    auto_approve_threshold: 0.95,
                    taxonomy_nodes: vec![],
                },
            )
            .expect("create");

        let mined = store
            .mine_synonyms(
                "tenant-r",
                "miner",
                &rec.id,
                MineSynonymsRequest {
                    pairs: vec![
                        QueryReformulationPair {
                            session_hash: "s1".to_string(),
                            original_query: "sofa".to_string(),
                            reformulated_query: "couch".to_string(),
                            clicked: true,
                        },
                        QueryReformulationPair {
                            session_hash: "s2".to_string(),
                            original_query: "sofa".to_string(),
                            reformulated_query: "couch".to_string(),
                            clicked: false,
                        },
                        QueryReformulationPair {
                            session_hash: "s3".to_string(),
                            original_query: "car".to_string(),
                            reformulated_query: "bicycle".to_string(),
                            clicked: false,
                        },
                    ],
                },
            )
            .expect("mine");
        assert_eq!(mined.pending_hitl_count, 2);

        let sofa_id = mined
            .candidates
            .iter()
            .find(|c| c.source_term == "sofa")
            .expect("sofa")
            .candidate_id
            .clone();
        let car_id = mined
            .candidates
            .iter()
            .find(|c| c.source_term == "car")
            .expect("car")
            .candidate_id
            .clone();

        let after_approve = store
            .review_candidate(
                "tenant-r",
                "reviewer",
                &rec.id,
                ReviewCandidateRequest { candidate_id: sofa_id.clone(), approve: true },
            )
            .expect("approve");
        assert_eq!(after_approve.version, 3);
        let sofa =
            after_approve.candidates.iter().find(|c| c.candidate_id == sofa_id).expect("sofa");
        assert_eq!(sofa.status, SynonymApprovalStatus::Approved);

        let after_reject = store
            .review_candidate(
                "tenant-r",
                "reviewer",
                &rec.id,
                ReviewCandidateRequest { candidate_id: car_id.clone(), approve: false },
            )
            .expect("reject");
        assert_eq!(after_reject.version, 4);
        let car = after_reject.candidates.iter().find(|c| c.candidate_id == car_id).expect("car");
        assert_eq!(car.status, SynonymApprovalStatus::Rejected);
    }

    #[test]
    fn degraded_mode_forces_hitl_pending() {
        let dir = tempdir().expect("tempdir");
        let store = SynonymTaxonomyStore::open(dir.path()).expect("open");

        let rec = store
            .create(
                "tenant-d",
                "alice",
                None,
                CreateSynonymTaxonomyRequest {
                    name: "Degraded Tax".to_string(),
                    auto_approve_threshold: 0.5,
                    taxonomy_nodes: vec![],
                },
            )
            .expect("create");

        assert!(!store.is_degraded("tenant-d").expect("is_degraded false"));
        assert!(store.set_degraded_mode("tenant-d", "ops", true).expect("enable degraded"));
        assert!(store.is_degraded("tenant-d").expect("is_degraded true"));

        let resp = store
            .mine_synonyms(
                "tenant-d",
                "miner",
                &rec.id,
                MineSynonymsRequest {
                    pairs: vec![QueryReformulationPair {
                        session_hash: "s1".to_string(),
                        original_query: "phone".to_string(),
                        reformulated_query: "smartphone".to_string(),
                        clicked: true,
                    }],
                },
            )
            .expect("mine while degraded");

        assert_eq!(resp.mined_count, 1);
        assert_eq!(resp.auto_approved_count, 0);
        assert_eq!(resp.pending_hitl_count, 1);
        assert_eq!(resp.candidates[0].status, SynonymApprovalStatus::Pending);
    }

    #[test]
    fn cascading_delete_preserves_audit_events() {
        let dir = tempdir().expect("tempdir");
        let store = SynonymTaxonomyStore::open(dir.path()).expect("open");

        let rec = store
            .create(
                "tenant-e",
                "alice",
                Some("idem-del"),
                CreateSynonymTaxonomyRequest {
                    name: "Ephemeral Tax".to_string(),
                    auto_approve_threshold: 0.7,
                    taxonomy_nodes: sample_dag(),
                },
            )
            .expect("create");

        store.delete("tenant-e", "alice", &rec.id).expect("delete");
        assert!(matches!(store.get("tenant-e", &rec.id), Err(SynonymTaxonomyError::NotFound(_))));

        let events = store.list_events("tenant-e").expect("list events");
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].r#type, "com.strataiq.r24.synonym_taxonomy.created.v1");
        assert_eq!(events[1].r#type, "com.strataiq.r24.synonym_taxonomy.deleted.v1");
        assert_eq!(events[1].subject, rec.id);

        // Creating again with the old idempotency key produces a fresh record because stale idemp entry was cleared
        let recreated = store
            .create(
                "tenant-e",
                "alice",
                Some("idem-del"),
                CreateSynonymTaxonomyRequest {
                    name: "Recreated Tax".to_string(),
                    auto_approve_threshold: 0.7,
                    taxonomy_nodes: vec![],
                },
            )
            .expect("recreate");
        assert_ne!(recreated.id, rec.id);
    }

    #[test]
    fn validation_rejects_bad_threshold_and_missing_parent() {
        let dir = tempdir().expect("tempdir");
        let store = SynonymTaxonomyStore::open(dir.path()).expect("open");

        assert!(matches!(
            store.create(
                "tenant-val",
                "alice",
                None,
                CreateSynonymTaxonomyRequest {
                    name: "Bad Low".to_string(),
                    auto_approve_threshold: 0.0,
                    taxonomy_nodes: vec![],
                },
            ),
            Err(SynonymTaxonomyError::InvalidInput(_))
        ));

        assert!(matches!(
            store.create(
                "tenant-val",
                "alice",
                None,
                CreateSynonymTaxonomyRequest {
                    name: "Bad High".to_string(),
                    auto_approve_threshold: 1.5,
                    taxonomy_nodes: vec![],
                },
            ),
            Err(SynonymTaxonomyError::InvalidInput(_))
        ));

        assert!(matches!(
            store.create(
                "tenant-val",
                "alice",
                None,
                CreateSynonymTaxonomyRequest {
                    name: "Orphan Node".to_string(),
                    auto_approve_threshold: 0.7,
                    taxonomy_nodes: vec![TaxonomyNode {
                        id: "child".to_string(),
                        label: "Child".to_string(),
                        parent_id: Some("missing-parent".to_string()),
                        synonyms: vec![],
                    }],
                },
            ),
            Err(SynonymTaxonomyError::InvalidInput(_))
        ));
    }
}
