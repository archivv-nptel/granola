//! Granola `R24-F28` — R42 LightRAG Multi-Hop Context Enrichment (`contracts.rag.graph.http.v1`).
//!
//! Provides ACID LMDB (`heed`) persistence for tenant-scoped LightRAG knowledge graphs
//! (`granola_graph_sync_entities_f28`) with Kahn's algorithm DAG cycle validation,
//! deterministic SHA-256 graph digesting, bounded multi-hop BFS traversal (`1..=3` hops,
//! default 2) with `< 200ms` SLA tracking, optimistic locking, `Idempotency-Key`
//! deduplication, per-tenant degraded-mode flags, cascading deletes without resurrection,
//! and an immutable CloudEvents 1.0 audit ledger surviving deletion.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::Path;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use heed::types::{SerdeJson, Str};
use heed::{Database, Env, EnvOpenOptions, WithoutTls};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub const FEATURE_ID: &str = "R24-F28";
pub const CONTRACT_ID: &str = "contracts.rag.graph.http.v1";
pub const CLOUDEVENT_TYPE: &str = "com.strataiq.r24.r42_lightrag_multi_hop_context_enrichment.v1";
pub const TABLE_NAME: &str = "granola_graph_sync_entities_f28";

const MAX_LMDB_DBS: u32 = 8;
const LMDB_MAP_SIZE: usize = 64 * 1024 * 1024;
const DEFAULT_MAX_HOPS: u8 = 2;
const MIN_HOPS: u8 = 1;
const MAX_HOPS: u8 = 3;
const MULTI_HOP_SLA_MS: u64 = 200;

#[derive(Debug, Error)]
pub enum LightRagGraphError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("cycle detected in graph DAG: {0}")]
    CycleDetected(String),
    #[error("graph not found: {0}")]
    NotFound(String),
    #[error("version conflict: expected {expected}, actual {actual}")]
    VersionConflict { expected: u64, actual: u64 },
    #[error("storage error: {0}")]
    Storage(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GraphEntity {
    pub entity_id: String,
    pub label: String,
    pub entity_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct GraphEdge {
    pub source_id: String,
    pub target_id: String,
    pub relation: String,
    pub weight: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateGraphInput {
    pub namespace: String,
    #[serde(default)]
    pub entities: Vec<GraphEntity>,
    #[serde(default)]
    pub edges: Vec<GraphEdge>,
    #[serde(default)]
    pub enforce_dag: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateGraphInput {
    pub expected_version: u64,
    #[serde(default)]
    pub entities: Option<Vec<GraphEntity>>,
    #[serde(default)]
    pub edges: Option<Vec<GraphEdge>>,
    #[serde(default)]
    pub enforce_dag: Option<bool>,
}

fn default_max_hops() -> u8 {
    DEFAULT_MAX_HOPS
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MultiHopQueryInput {
    pub seed_entity_id: String,
    #[serde(default = "default_max_hops")]
    pub max_hops: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MultiHopHit {
    pub entity: GraphEntity,
    pub hop: u8,
    pub score: f64,
    pub path: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MultiHopQueryResult {
    pub graph_id: String,
    pub tenant_id: String,
    pub seed_entity_id: String,
    pub max_hops: u8,
    pub hits: Vec<MultiHopHit>,
    pub elapsed_ms: u64,
    pub sla_met: bool,
    pub graph_digest_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct GraphRecord {
    pub graph_id: String,
    pub tenant_id: String,
    pub namespace: String,
    pub entities: Vec<GraphEntity>,
    pub edges: Vec<GraphEdge>,
    pub enforce_dag: bool,
    pub graph_digest_sha256: String,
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
struct CanonicalEntity<'a> {
    entity_id: &'a str,
    label: &'a str,
    entity_type: &'a str,
}

#[derive(Serialize)]
struct CanonicalEdge<'a> {
    source_id: &'a str,
    target_id: &'a str,
    relation: &'a str,
    weight_bits: u64,
}

#[derive(Serialize)]
struct CanonicalGraph<'a> {
    tenant_id: &'a str,
    namespace: &'a str,
    enforce_dag: bool,
    entities: Vec<CanonicalEntity<'a>>,
    edges: Vec<CanonicalEdge<'a>>,
}

pub struct LightRagGraphStore {
    env: Env<WithoutTls>,
    graphs: Database<'static, Str, SerdeJson<GraphRecord>>,
    idempotency: Database<'static, Str, SerdeJson<String>>,
    events: Database<'static, Str, SerdeJson<CloudEventEnvelope>>,
    degraded: Database<'static, Str, SerdeJson<bool>>,
}

impl LightRagGraphStore {
    pub fn open(path: &Path) -> Result<Self, LightRagGraphError> {
        fs::create_dir_all(path).map_err(|e| LightRagGraphError::Storage(e.to_string()))?;
        let mut options = EnvOpenOptions::new().read_txn_without_tls();
        options.map_size(LMDB_MAP_SIZE).max_dbs(MAX_LMDB_DBS);
        // SAFETY: Environment is owned exclusively by this store instance with WithoutTls enabled.
        let env = unsafe { options.open(path) }
            .map_err(|e| LightRagGraphError::Storage(e.to_string()))?;
        let wtxn = env.write_txn().map_err(|e| LightRagGraphError::Storage(e.to_string()))?;
        let heed::CommitOrAbort::Commit((graphs, idempotency, events, degraded)) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, heed::Error> {
                let graphs = dbo.create_database(wtxn, Some("graphs"))?;
                let idempotency = dbo.create_database(wtxn, Some("idempotency"))?;
                let events = dbo.create_database(wtxn, Some("events"))?;
                let degraded = dbo.create_database(wtxn, Some("degraded"))?;
                Ok(heed::CommitOrAbort::<_, ()>::Commit((graphs, idempotency, events, degraded)))
            })
            .map_err(|e| LightRagGraphError::Storage(format!("lmdb init failed: {e:?}")))?
        else {
            return Err(LightRagGraphError::Storage("lmdb init aborted".to_string()));
        };
        Ok(Self { env, graphs, idempotency, events, degraded })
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

    fn validate_non_empty(field: &str, value: &str) -> Result<(), LightRagGraphError> {
        if value.trim().is_empty() {
            return Err(LightRagGraphError::Validation(format!("{field} must not be empty")));
        }
        Ok(())
    }

    fn normalize_weight(weight: f64) -> f64 {
        if weight == 0.0 {
            0.0
        } else {
            weight
        }
    }

    fn validate_graph(
        entities: &[GraphEntity],
        edges: &[GraphEdge],
        enforce_dag: bool,
    ) -> Result<(), LightRagGraphError> {
        let mut entity_ids: BTreeSet<&str> = BTreeSet::new();
        for entity in entities {
            Self::validate_non_empty("entity.entity_id", &entity.entity_id)?;
            Self::validate_non_empty("entity.label", &entity.label)?;
            Self::validate_non_empty("entity.entity_type", &entity.entity_type)?;
            if !entity_ids.insert(entity.entity_id.as_str()) {
                return Err(LightRagGraphError::Validation(format!(
                    "duplicate entity_id '{}'",
                    entity.entity_id
                )));
            }
        }

        for edge in edges {
            Self::validate_non_empty("edge.source_id", &edge.source_id)?;
            Self::validate_non_empty("edge.target_id", &edge.target_id)?;
            Self::validate_non_empty("edge.relation", &edge.relation)?;
            if !edge.weight.is_finite() || edge.weight < 0.0 {
                return Err(LightRagGraphError::Validation(format!(
                    "edge weight must be a finite non-negative number, got {}",
                    edge.weight
                )));
            }
            if !entity_ids.contains(edge.source_id.as_str()) {
                return Err(LightRagGraphError::Validation(format!(
                    "edge source_id '{}' does not exist in entities",
                    edge.source_id
                )));
            }
            if !entity_ids.contains(edge.target_id.as_str()) {
                return Err(LightRagGraphError::Validation(format!(
                    "edge target_id '{}' does not exist in entities",
                    edge.target_id
                )));
            }
        }

        if enforce_dag {
            Self::validate_dag_kahn(entities, edges)?;
        }

        Ok(())
    }

    /// Validates that the directed graph is acyclic using Kahn's topological sort algorithm.
    fn validate_dag_kahn(
        entities: &[GraphEntity],
        edges: &[GraphEdge],
    ) -> Result<(), LightRagGraphError> {
        let mut in_degree: BTreeMap<String, usize> = BTreeMap::new();
        let mut adjacency: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for entity in entities {
            in_degree.entry(entity.entity_id.clone()).or_insert(0);
            adjacency.entry(entity.entity_id.clone()).or_default();
        }

        for edge in edges {
            if edge.source_id == edge.target_id {
                return Err(LightRagGraphError::CycleDetected(format!(
                    "self-loop detected on entity '{}'",
                    edge.source_id
                )));
            }
            let targets = adjacency.entry(edge.source_id.clone()).or_default();
            if targets.insert(edge.target_id.clone()) {
                if let Some(deg) = in_degree.get_mut(&edge.target_id) {
                    *deg += 1;
                }
            }
        }

        let mut queue: BTreeSet<String> = in_degree
            .iter()
            .filter_map(|(id, &deg)| if deg == 0 { Some(id.clone()) } else { None })
            .collect();
        let mut visited = 0usize;

        while let Some(current) = queue.pop_first() {
            visited += 1;
            if let Some(neighbors) = adjacency.get(&current) {
                for next in neighbors {
                    if let Some(deg) = in_degree.get_mut(next) {
                        *deg -= 1;
                        if *deg == 0 {
                            queue.insert(next.clone());
                        }
                    }
                }
            }
        }

        if visited != entities.len() {
            return Err(LightRagGraphError::CycleDetected(
                "knowledge graph contains a cycle".to_string(),
            ));
        }

        Ok(())
    }

    fn compute_graph_digest_sha256(
        tenant_id: &str,
        namespace: &str,
        enforce_dag: bool,
        entities: &[GraphEntity],
        edges: &[GraphEdge],
    ) -> Result<String, LightRagGraphError> {
        let mut sorted_entities: Vec<&GraphEntity> = entities.iter().collect();
        sorted_entities.sort_by(|a, b| {
            a.entity_id
                .cmp(&b.entity_id)
                .then_with(|| a.label.cmp(&b.label))
                .then_with(|| a.entity_type.cmp(&b.entity_type))
        });

        let mut sorted_edges: Vec<&GraphEdge> = edges.iter().collect();
        sorted_edges.sort_by(|a, b| {
            a.source_id
                .cmp(&b.source_id)
                .then_with(|| a.target_id.cmp(&b.target_id))
                .then_with(|| a.relation.cmp(&b.relation))
                .then_with(|| {
                    Self::normalize_weight(a.weight).total_cmp(&Self::normalize_weight(b.weight))
                })
        });

        let canonical = CanonicalGraph {
            tenant_id,
            namespace,
            enforce_dag,
            entities: sorted_entities
                .into_iter()
                .map(|e| CanonicalEntity {
                    entity_id: &e.entity_id,
                    label: &e.label,
                    entity_type: &e.entity_type,
                })
                .collect(),
            edges: sorted_edges
                .into_iter()
                .map(|e| CanonicalEdge {
                    source_id: &e.source_id,
                    target_id: &e.target_id,
                    relation: &e.relation,
                    weight_bits: Self::normalize_weight(e.weight).to_bits(),
                })
                .collect(),
        };

        let bytes = serde_json::to_vec(&canonical)
            .map_err(|e| LightRagGraphError::Storage(format!("canonical json failed: {e}")))?;
        let mut hasher = Sha256::new();
        hasher.update(&bytes);
        Ok(hex::encode(hasher.finalize()))
    }

    fn build_event(
        tenant_id: &str,
        graph_id: &str,
        action: &str,
        actor_id: &str,
        now: u64,
        extra: serde_json::Value,
    ) -> CloudEventEnvelope {
        let mut data = serde_json::Map::new();
        data.insert("feature_id".to_string(), serde_json::Value::String(FEATURE_ID.to_string()));
        data.insert("contract_id".to_string(), serde_json::Value::String(CONTRACT_ID.to_string()));
        data.insert("table_name".to_string(), serde_json::Value::String(TABLE_NAME.to_string()));
        data.insert("action".to_string(), serde_json::Value::String(action.to_string()));
        data.insert("actor_id".to_string(), serde_json::Value::String(actor_id.to_string()));
        data.insert("graph_id".to_string(), serde_json::Value::String(graph_id.to_string()));
        data.insert("details".to_string(), extra);

        CloudEventEnvelope {
            specversion: "1.0".to_string(),
            id: Uuid::new_v4().to_string(),
            event_type: CLOUDEVENT_TYPE.to_string(),
            source: CONTRACT_ID.to_string(),
            subject: format!("{tenant_id}/{graph_id}"),
            time: now,
            datacontenttype: "application/json".to_string(),
            tenant_id: tenant_id.to_string(),
            data: serde_json::Value::Object(data),
        }
    }

    fn append_event(
        &self,
        wtxn: &mut heed::RwTxn<'_>,
        event: &CloudEventEnvelope,
    ) -> Result<(), LightRagGraphError> {
        let key = format!("{}\0{:020}\0{}", event.tenant_id, event.time, event.id);
        self.events.put(wtxn, &key, event).map_err(|e| LightRagGraphError::Storage(e.to_string()))
    }

    pub fn create_graph(
        &self,
        tenant_id: &str,
        actor_id: &str,
        idempotency_key: Option<&str>,
        input: CreateGraphInput,
    ) -> Result<GraphRecord, LightRagGraphError> {
        Self::validate_non_empty("tenant_id", tenant_id)?;
        Self::validate_non_empty("actor_id", actor_id)?;
        Self::validate_non_empty("namespace", &input.namespace)?;
        if let Some(key) = idempotency_key {
            Self::validate_non_empty("idempotency_key", key)?;
        }

        Self::validate_graph(&input.entities, &input.edges, input.enforce_dag)?;
        let digest = Self::compute_graph_digest_sha256(
            tenant_id,
            &input.namespace,
            input.enforce_dag,
            &input.entities,
            &input.edges,
        )?;

        let mut wtxn =
            self.env.write_txn().map_err(|e| LightRagGraphError::Storage(e.to_string()))?;

        if let Some(idem_key) = idempotency_key {
            let scoped_idem = Self::tenant_key(tenant_id, idem_key);
            if let Some(existing_graph_id) = self
                .idempotency
                .get(&wtxn, &scoped_idem)
                .map_err(|e| LightRagGraphError::Storage(e.to_string()))?
            {
                let existing_key = Self::tenant_key(tenant_id, &existing_graph_id);
                if let Some(existing_record) = self
                    .graphs
                    .get(&wtxn, &existing_key)
                    .map_err(|e| LightRagGraphError::Storage(e.to_string()))?
                {
                    return Ok(existing_record);
                }
            }
        }

        let now = Self::now_secs();
        let graph_id = Uuid::new_v4().to_string();
        let record = GraphRecord {
            graph_id: graph_id.clone(),
            tenant_id: tenant_id.to_string(),
            namespace: input.namespace,
            entities: input.entities,
            edges: input.edges,
            enforce_dag: input.enforce_dag,
            graph_digest_sha256: digest,
            version: 1,
            created_by: actor_id.to_string(),
            created_at: now,
            updated_at: now,
        };

        let scoped_graph_key = Self::tenant_key(tenant_id, &graph_id);
        self.graphs
            .put(&mut wtxn, &scoped_graph_key, &record)
            .map_err(|e| LightRagGraphError::Storage(e.to_string()))?;

        if let Some(idem_key) = idempotency_key {
            let scoped_idem = Self::tenant_key(tenant_id, idem_key);
            self.idempotency
                .put(&mut wtxn, &scoped_idem, &graph_id)
                .map_err(|e| LightRagGraphError::Storage(e.to_string()))?;
        }

        let event = Self::build_event(
            tenant_id,
            &graph_id,
            "graph.created",
            actor_id,
            now,
            serde_json::json!({
                "namespace": record.namespace,
                "entity_count": record.entities.len(),
                "edge_count": record.edges.len(),
                "enforce_dag": record.enforce_dag,
                "graph_digest_sha256": record.graph_digest_sha256,
                "version": record.version,
            }),
        );
        self.append_event(&mut wtxn, &event)?;

        wtxn.commit().map_err(|e| LightRagGraphError::Storage(e.to_string()))?;
        Ok(record)
    }

    pub fn get_graph(
        &self,
        tenant_id: &str,
        graph_id: &str,
    ) -> Result<GraphRecord, LightRagGraphError> {
        Self::validate_non_empty("tenant_id", tenant_id)?;
        Self::validate_non_empty("graph_id", graph_id)?;

        let rtxn = self.env.read_txn().map_err(|e| LightRagGraphError::Storage(e.to_string()))?;
        let key = Self::tenant_key(tenant_id, graph_id);
        self.graphs
            .get(&rtxn, &key)
            .map_err(|e| LightRagGraphError::Storage(e.to_string()))?
            .ok_or_else(|| LightRagGraphError::NotFound(graph_id.to_string()))
    }

    pub fn list_graphs(&self, tenant_id: &str) -> Result<Vec<GraphRecord>, LightRagGraphError> {
        Self::validate_non_empty("tenant_id", tenant_id)?;

        let rtxn = self.env.read_txn().map_err(|e| LightRagGraphError::Storage(e.to_string()))?;
        let prefix = Self::tenant_prefix(tenant_id);
        let mut records = Vec::new();
        let iter = self
            .graphs
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| LightRagGraphError::Storage(e.to_string()))?;
        for entry in iter {
            let (_key, record) = entry.map_err(|e| LightRagGraphError::Storage(e.to_string()))?;
            records.push(record);
        }
        Ok(records)
    }

    pub fn update_graph(
        &self,
        tenant_id: &str,
        actor_id: &str,
        graph_id: &str,
        input: UpdateGraphInput,
    ) -> Result<GraphRecord, LightRagGraphError> {
        Self::validate_non_empty("tenant_id", tenant_id)?;
        Self::validate_non_empty("actor_id", actor_id)?;
        Self::validate_non_empty("graph_id", graph_id)?;

        let mut wtxn =
            self.env.write_txn().map_err(|e| LightRagGraphError::Storage(e.to_string()))?;
        let key = Self::tenant_key(tenant_id, graph_id);
        let mut record = self
            .graphs
            .get(&wtxn, &key)
            .map_err(|e| LightRagGraphError::Storage(e.to_string()))?
            .ok_or_else(|| LightRagGraphError::NotFound(graph_id.to_string()))?;

        if record.version != input.expected_version {
            return Err(LightRagGraphError::VersionConflict {
                expected: input.expected_version,
                actual: record.version,
            });
        }

        let entities = input.entities.unwrap_or_else(|| record.entities.clone());
        let edges = input.edges.unwrap_or_else(|| record.edges.clone());
        let enforce_dag = input.enforce_dag.unwrap_or(record.enforce_dag);

        Self::validate_graph(&entities, &edges, enforce_dag)?;
        let digest = Self::compute_graph_digest_sha256(
            tenant_id,
            &record.namespace,
            enforce_dag,
            &entities,
            &edges,
        )?;

        let now = Self::now_secs();
        record.entities = entities;
        record.edges = edges;
        record.enforce_dag = enforce_dag;
        record.graph_digest_sha256 = digest;
        record.version += 1;
        record.updated_at = now;

        self.graphs
            .put(&mut wtxn, &key, &record)
            .map_err(|e| LightRagGraphError::Storage(e.to_string()))?;

        let event = Self::build_event(
            tenant_id,
            graph_id,
            "graph.updated",
            actor_id,
            now,
            serde_json::json!({
                "namespace": record.namespace,
                "entity_count": record.entities.len(),
                "edge_count": record.edges.len(),
                "enforce_dag": record.enforce_dag,
                "graph_digest_sha256": record.graph_digest_sha256,
                "version": record.version,
            }),
        );
        self.append_event(&mut wtxn, &event)?;

        wtxn.commit().map_err(|e| LightRagGraphError::Storage(e.to_string()))?;
        Ok(record)
    }

    pub fn delete_graph(
        &self,
        tenant_id: &str,
        actor_id: &str,
        graph_id: &str,
    ) -> Result<(), LightRagGraphError> {
        Self::validate_non_empty("tenant_id", tenant_id)?;
        Self::validate_non_empty("actor_id", actor_id)?;
        Self::validate_non_empty("graph_id", graph_id)?;

        let mut wtxn =
            self.env.write_txn().map_err(|e| LightRagGraphError::Storage(e.to_string()))?;
        let key = Self::tenant_key(tenant_id, graph_id);
        let existed = self
            .graphs
            .delete(&mut wtxn, &key)
            .map_err(|e| LightRagGraphError::Storage(e.to_string()))?;
        if !existed {
            return Err(LightRagGraphError::NotFound(graph_id.to_string()));
        }

        // Cascade delete idempotency entries referencing this graph so deletes never resurrect.
        let prefix = Self::tenant_prefix(tenant_id);
        let mut idem_keys_to_delete = Vec::new();
        {
            let iter = self
                .idempotency
                .prefix_iter(&wtxn, &prefix)
                .map_err(|e| LightRagGraphError::Storage(e.to_string()))?;
            for entry in iter {
                let (idem_key, mapped_graph_id) =
                    entry.map_err(|e| LightRagGraphError::Storage(e.to_string()))?;
                if mapped_graph_id == graph_id {
                    idem_keys_to_delete.push(idem_key.to_string());
                }
            }
        }
        for idem_key in idem_keys_to_delete {
            let _ = self
                .idempotency
                .delete(&mut wtxn, &idem_key)
                .map_err(|e| LightRagGraphError::Storage(e.to_string()))?;
        }

        let now = Self::now_secs();
        let event = Self::build_event(
            tenant_id,
            graph_id,
            "graph.deleted",
            actor_id,
            now,
            serde_json::json!({ "cascaded_idempotency": true }),
        );
        self.append_event(&mut wtxn, &event)?;

        wtxn.commit().map_err(|e| LightRagGraphError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Executes a bounded multi-hop BFS traversal (`1..=3` hops, default 2) from `seed_entity_id`.
    /// Returns reachable entities ranked by descending cumulative path score and ascending hop count.
    pub fn query_multi_hop(
        &self,
        tenant_id: &str,
        actor_id: &str,
        graph_id: &str,
        input: MultiHopQueryInput,
    ) -> Result<MultiHopQueryResult, LightRagGraphError> {
        let start = Instant::now();
        Self::validate_non_empty("tenant_id", tenant_id)?;
        Self::validate_non_empty("actor_id", actor_id)?;
        Self::validate_non_empty("graph_id", graph_id)?;
        Self::validate_non_empty("seed_entity_id", &input.seed_entity_id)?;
        if !(MIN_HOPS..=MAX_HOPS).contains(&input.max_hops) {
            return Err(LightRagGraphError::Validation(format!(
                "max_hops must be between {MIN_HOPS} and {MAX_HOPS}, got {}",
                input.max_hops
            )));
        }

        let record = self.get_graph(tenant_id, graph_id)?;
        let entity_map: BTreeMap<&str, &GraphEntity> =
            record.entities.iter().map(|e| (e.entity_id.as_str(), e)).collect();

        if !entity_map.contains_key(input.seed_entity_id.as_str()) {
            return Err(LightRagGraphError::NotFound(format!(
                "seed_entity_id '{}' not found in graph '{graph_id}'",
                input.seed_entity_id
            )));
        }

        let mut adjacency: BTreeMap<&str, Vec<&GraphEdge>> = BTreeMap::new();
        for edge in &record.edges {
            adjacency.entry(edge.source_id.as_str()).or_default().push(edge);
        }

        let mut visited: BTreeSet<&str> = BTreeSet::new();
        visited.insert(input.seed_entity_id.as_str());

        let mut queue: VecDeque<(&str, u8, f64, Vec<String>)> = VecDeque::new();
        queue.push_back((
            input.seed_entity_id.as_str(),
            0,
            1.0,
            vec![input.seed_entity_id.clone()],
        ));

        let mut hits: Vec<MultiHopHit> = Vec::new();

        while let Some((current, depth, score, path)) = queue.pop_front() {
            if depth >= input.max_hops {
                continue;
            }
            if let Some(edges) = adjacency.get(current) {
                for edge in edges {
                    let target = edge.target_id.as_str();
                    if visited.insert(target) {
                        let next_hop = depth + 1;
                        let edge_weight = Self::normalize_weight(edge.weight);
                        let next_score = score * edge_weight;
                        let mut next_path = path.clone();
                        next_path.push(target.to_string());

                        if let Some(entity) = entity_map.get(target) {
                            hits.push(MultiHopHit {
                                entity: (*entity).clone(),
                                hop: next_hop,
                                score: next_score,
                                path: next_path.clone(),
                            });
                        }
                        queue.push_back((target, next_hop, next_score, next_path));
                    }
                }
            }
        }

        hits.sort_by(|a, b| {
            b.score
                .total_cmp(&a.score)
                .then_with(|| a.hop.cmp(&b.hop))
                .then_with(|| a.entity.entity_id.cmp(&b.entity.entity_id))
        });

        let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
        let sla_met = elapsed_ms < MULTI_HOP_SLA_MS;

        Ok(MultiHopQueryResult {
            graph_id: record.graph_id,
            tenant_id: record.tenant_id,
            seed_entity_id: input.seed_entity_id,
            max_hops: input.max_hops,
            hits,
            elapsed_ms,
            sla_met,
            graph_digest_sha256: record.graph_digest_sha256,
        })
    }

    pub fn set_degraded(&self, tenant_id: &str, degraded: bool) -> Result<(), LightRagGraphError> {
        Self::validate_non_empty("tenant_id", tenant_id)?;
        let mut wtxn =
            self.env.write_txn().map_err(|e| LightRagGraphError::Storage(e.to_string()))?;
        self.degraded
            .put(&mut wtxn, tenant_id, &degraded)
            .map_err(|e| LightRagGraphError::Storage(e.to_string()))?;
        wtxn.commit().map_err(|e| LightRagGraphError::Storage(e.to_string()))
    }

    pub fn is_degraded(&self, tenant_id: &str) -> Result<bool, LightRagGraphError> {
        Self::validate_non_empty("tenant_id", tenant_id)?;
        let rtxn = self.env.read_txn().map_err(|e| LightRagGraphError::Storage(e.to_string()))?;
        Ok(self
            .degraded
            .get(&rtxn, tenant_id)
            .map_err(|e| LightRagGraphError::Storage(e.to_string()))?
            .unwrap_or(false))
    }

    pub fn list_events(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<CloudEventEnvelope>, LightRagGraphError> {
        Self::validate_non_empty("tenant_id", tenant_id)?;
        let rtxn = self.env.read_txn().map_err(|e| LightRagGraphError::Storage(e.to_string()))?;
        let prefix = Self::tenant_prefix(tenant_id);
        let mut events = Vec::new();
        let iter = self
            .events
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| LightRagGraphError::Storage(e.to_string()))?;
        for entry in iter {
            let (_key, event) = entry.map_err(|e| LightRagGraphError::Storage(e.to_string()))?;
            events.push(event);
        }
        Ok(events)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn sample_entities() -> Vec<GraphEntity> {
        vec![
            GraphEntity {
                entity_id: "e1".to_string(),
                label: "Alpha".to_string(),
                entity_type: "Concept".to_string(),
            },
            GraphEntity {
                entity_id: "e2".to_string(),
                label: "Beta".to_string(),
                entity_type: "Concept".to_string(),
            },
            GraphEntity {
                entity_id: "e3".to_string(),
                label: "Gamma".to_string(),
                entity_type: "Person".to_string(),
            },
            GraphEntity {
                entity_id: "e4".to_string(),
                label: "Delta".to_string(),
                entity_type: "Document".to_string(),
            },
        ]
    }

    fn sample_edges() -> Vec<GraphEdge> {
        vec![
            GraphEdge {
                source_id: "e1".to_string(),
                target_id: "e2".to_string(),
                relation: "RELATES_TO".to_string(),
                weight: 0.9,
            },
            GraphEdge {
                source_id: "e2".to_string(),
                target_id: "e3".to_string(),
                relation: "MENTIONS".to_string(),
                weight: 0.8,
            },
            GraphEdge {
                source_id: "e3".to_string(),
                target_id: "e4".to_string(),
                relation: "CITES".to_string(),
                weight: 0.7,
            },
        ]
    }

    fn open_temp_store() -> (TempDir, LightRagGraphStore) {
        let dir = TempDir::new().expect("tempdir");
        let store = LightRagGraphStore::open(dir.path()).expect("open store");
        (dir, store)
    }

    #[test]
    fn crud_lifecycle_works() {
        let (_dir, store) = open_temp_store();
        let created = store
            .create_graph(
                "tenant-a",
                "user-1",
                None,
                CreateGraphInput {
                    namespace: "knowledge-base".to_string(),
                    entities: sample_entities(),
                    edges: sample_edges(),
                    enforce_dag: true,
                },
            )
            .expect("create");
        assert_eq!(created.version, 1);
        assert_eq!(created.namespace, "knowledge-base");
        assert_eq!(created.graph_digest_sha256.len(), 64);

        let fetched = store.get_graph("tenant-a", &created.graph_id).expect("get");
        assert_eq!(fetched, created);

        let listed = store.list_graphs("tenant-a").expect("list");
        assert_eq!(listed.len(), 1);

        let updated = store
            .update_graph(
                "tenant-a",
                "user-2",
                &created.graph_id,
                UpdateGraphInput {
                    expected_version: 1,
                    entities: None,
                    edges: Some(vec![GraphEdge {
                        source_id: "e1".to_string(),
                        target_id: "e2".to_string(),
                        relation: "DEPENDS_ON".to_string(),
                        weight: 0.95,
                    }]),
                    enforce_dag: None,
                },
            )
            .expect("update");
        assert_eq!(updated.version, 2);
        assert_ne!(updated.graph_digest_sha256, created.graph_digest_sha256);

        store.delete_graph("tenant-a", "user-2", &created.graph_id).expect("delete");
        assert!(matches!(
            store.get_graph("tenant-a", &created.graph_id),
            Err(LightRagGraphError::NotFound(_))
        ));
    }

    #[test]
    fn persistence_survives_restart() {
        let dir = TempDir::new().expect("tempdir");
        let graph_id = {
            let store = LightRagGraphStore::open(dir.path()).expect("open 1");
            let rec = store
                .create_graph(
                    "tenant-p",
                    "actor-1",
                    Some("idem-persist"),
                    CreateGraphInput {
                        namespace: "ns-persist".to_string(),
                        entities: sample_entities(),
                        edges: sample_edges(),
                        enforce_dag: true,
                    },
                )
                .expect("create");
            store.set_degraded("tenant-p", true).expect("set degraded");
            rec.graph_id
        };

        let store = LightRagGraphStore::open(dir.path()).expect("open 2");
        let rec = store.get_graph("tenant-p", &graph_id).expect("get after reopen");
        assert_eq!(rec.namespace, "ns-persist");
        assert!(store.is_degraded("tenant-p").expect("is_degraded"));
        let events = store.list_events("tenant-p").expect("events");
        assert_eq!(events.len(), 1);
    }

    #[test]
    fn multi_hop_bfs_two_hop_default_and_ranking() {
        let (_dir, store) = open_temp_store();
        let rec = store
            .create_graph(
                "tenant-m",
                "actor-1",
                None,
                CreateGraphInput {
                    namespace: "rag".to_string(),
                    entities: sample_entities(),
                    edges: sample_edges(),
                    enforce_dag: true,
                },
            )
            .expect("create");

        let query: MultiHopQueryInput =
            serde_json::from_str(r#"{"seed_entity_id":"e1"}"#).expect("deserialize default");
        assert_eq!(query.max_hops, 2);

        let res =
            store.query_multi_hop("tenant-m", "actor-1", &rec.graph_id, query).expect("multi-hop");
        assert_eq!(res.max_hops, 2);
        assert!(res.sla_met);
        assert_eq!(res.hits.len(), 2);
        assert_eq!(res.hits[0].entity.entity_id, "e2");
        assert_eq!(res.hits[0].hop, 1);
        assert_eq!(res.hits[0].path, vec!["e1", "e2"]);
        assert_eq!(res.hits[1].entity.entity_id, "e3");
        assert_eq!(res.hits[1].hop, 2);
        assert_eq!(res.hits[1].path, vec!["e1", "e2", "e3"]);
        assert!((res.hits[1].score - 0.72).abs() < 1e-9);

        let res3 = store
            .query_multi_hop(
                "tenant-m",
                "actor-1",
                &rec.graph_id,
                MultiHopQueryInput { seed_entity_id: "e1".to_string(), max_hops: 3 },
            )
            .expect("3-hop");
        assert_eq!(res3.hits.len(), 3);
    }

    #[test]
    fn multi_hop_rejects_out_of_range_hops() {
        let (_dir, store) = open_temp_store();
        let rec = store
            .create_graph(
                "tenant-h",
                "actor-1",
                None,
                CreateGraphInput {
                    namespace: "rag".to_string(),
                    entities: sample_entities(),
                    edges: sample_edges(),
                    enforce_dag: false,
                },
            )
            .expect("create");

        assert!(matches!(
            store.query_multi_hop(
                "tenant-h",
                "actor-1",
                &rec.graph_id,
                MultiHopQueryInput { seed_entity_id: "e1".to_string(), max_hops: 0 }
            ),
            Err(LightRagGraphError::Validation(_))
        ));
        assert!(matches!(
            store.query_multi_hop(
                "tenant-h",
                "actor-1",
                &rec.graph_id,
                MultiHopQueryInput { seed_entity_id: "e1".to_string(), max_hops: 4 }
            ),
            Err(LightRagGraphError::Validation(_))
        ));
    }

    #[test]
    fn kahn_dag_cycle_detection_rejects_cycles_when_enforced() {
        let (_dir, store) = open_temp_store();
        let cyclic_edges = vec![
            GraphEdge {
                source_id: "e1".to_string(),
                target_id: "e2".to_string(),
                relation: "A".to_string(),
                weight: 1.0,
            },
            GraphEdge {
                source_id: "e2".to_string(),
                target_id: "e3".to_string(),
                relation: "B".to_string(),
                weight: 1.0,
            },
            GraphEdge {
                source_id: "e3".to_string(),
                target_id: "e1".to_string(),
                relation: "C".to_string(),
                weight: 1.0,
            },
        ];

        let err = store
            .create_graph(
                "tenant-c",
                "actor-1",
                None,
                CreateGraphInput {
                    namespace: "dag".to_string(),
                    entities: sample_entities(),
                    edges: cyclic_edges.clone(),
                    enforce_dag: true,
                },
            )
            .expect_err("cycle should fail");
        assert!(matches!(err, LightRagGraphError::CycleDetected(_)));

        let self_loop = store
            .create_graph(
                "tenant-c",
                "actor-1",
                None,
                CreateGraphInput {
                    namespace: "dag".to_string(),
                    entities: sample_entities(),
                    edges: vec![GraphEdge {
                        source_id: "e1".to_string(),
                        target_id: "e1".to_string(),
                        relation: "SELF".to_string(),
                        weight: 1.0,
                    }],
                    enforce_dag: true,
                },
            )
            .expect_err("self loop should fail");
        assert!(matches!(self_loop, LightRagGraphError::CycleDetected(_)));

        let allowed = store
            .create_graph(
                "tenant-c",
                "actor-1",
                None,
                CreateGraphInput {
                    namespace: "non-dag".to_string(),
                    entities: sample_entities(),
                    edges: cyclic_edges,
                    enforce_dag: false,
                },
            )
            .expect("cycle allowed when enforce_dag=false");
        assert!(!allowed.enforce_dag);
    }

    #[test]
    fn graph_digest_sha256_is_deterministic_across_orderings() {
        let (_dir, store) = open_temp_store();
        let mut rev_entities = sample_entities();
        rev_entities.reverse();
        let mut rev_edges = sample_edges();
        rev_edges.reverse();

        let a = store
            .create_graph(
                "tenant-d",
                "actor-1",
                None,
                CreateGraphInput {
                    namespace: "canon".to_string(),
                    entities: sample_entities(),
                    edges: sample_edges(),
                    enforce_dag: true,
                },
            )
            .expect("create a");
        let b = store
            .create_graph(
                "tenant-d",
                "actor-1",
                None,
                CreateGraphInput {
                    namespace: "canon".to_string(),
                    entities: rev_entities,
                    edges: rev_edges,
                    enforce_dag: true,
                },
            )
            .expect("create b");

        assert_eq!(a.graph_digest_sha256, b.graph_digest_sha256);
    }

    #[test]
    fn idor_tenant_isolation_blocks_cross_tenant_access() {
        let (_dir, store) = open_temp_store();
        let rec = store
            .create_graph(
                "tenant-alpha",
                "actor-1",
                None,
                CreateGraphInput {
                    namespace: "secret".to_string(),
                    entities: sample_entities(),
                    edges: sample_edges(),
                    enforce_dag: true,
                },
            )
            .expect("create");

        assert!(matches!(
            store.get_graph("tenant-beta", &rec.graph_id),
            Err(LightRagGraphError::NotFound(_))
        ));
        assert!(matches!(
            store.update_graph(
                "tenant-beta",
                "actor-2",
                &rec.graph_id,
                UpdateGraphInput {
                    expected_version: 1,
                    entities: None,
                    edges: None,
                    enforce_dag: Some(false),
                }
            ),
            Err(LightRagGraphError::NotFound(_))
        ));
        assert!(matches!(
            store.delete_graph("tenant-beta", "actor-2", &rec.graph_id),
            Err(LightRagGraphError::NotFound(_))
        ));
        assert!(matches!(
            store.query_multi_hop(
                "tenant-beta",
                "actor-2",
                &rec.graph_id,
                MultiHopQueryInput { seed_entity_id: "e1".to_string(), max_hops: 2 }
            ),
            Err(LightRagGraphError::NotFound(_))
        ));
        assert!(store.list_graphs("tenant-beta").expect("list").is_empty());
        assert!(store.list_events("tenant-beta").expect("events").is_empty());
    }

    #[test]
    fn optimistic_locking_returns_version_conflict() {
        let (_dir, store) = open_temp_store();
        let rec = store
            .create_graph(
                "tenant-o",
                "actor-1",
                None,
                CreateGraphInput {
                    namespace: "opt".to_string(),
                    entities: sample_entities(),
                    edges: sample_edges(),
                    enforce_dag: true,
                },
            )
            .expect("create");

        let _updated = store
            .update_graph(
                "tenant-o",
                "actor-1",
                &rec.graph_id,
                UpdateGraphInput {
                    expected_version: 1,
                    entities: None,
                    edges: None,
                    enforce_dag: Some(false),
                },
            )
            .expect("update v1 -> v2");

        let err = store
            .update_graph(
                "tenant-o",
                "actor-1",
                &rec.graph_id,
                UpdateGraphInput {
                    expected_version: 1,
                    entities: None,
                    edges: None,
                    enforce_dag: Some(true),
                },
            )
            .expect_err("stale version");
        assert!(matches!(err, LightRagGraphError::VersionConflict { expected: 1, actual: 2 }));
    }

    #[test]
    fn idempotency_key_replays_original_record() {
        let (_dir, store) = open_temp_store();
        let first = store
            .create_graph(
                "tenant-i",
                "actor-1",
                Some("req-123"),
                CreateGraphInput {
                    namespace: "idem".to_string(),
                    entities: sample_entities(),
                    edges: sample_edges(),
                    enforce_dag: true,
                },
            )
            .expect("first");
        let second = store
            .create_graph(
                "tenant-i",
                "actor-1",
                Some("req-123"),
                CreateGraphInput {
                    namespace: "idem-different".to_string(),
                    entities: sample_entities(),
                    edges: vec![],
                    enforce_dag: false,
                },
            )
            .expect("second replay");

        assert_eq!(first, second);
        assert_eq!(store.list_graphs("tenant-i").expect("list").len(), 1);
        assert_eq!(store.list_events("tenant-i").expect("events").len(), 1);
    }

    #[test]
    fn degraded_mode_is_tenant_scoped() {
        let (_dir, store) = open_temp_store();
        assert!(!store.is_degraded("tenant-x").expect("default false"));
        assert!(!store.is_degraded("tenant-y").expect("default false"));

        store.set_degraded("tenant-x", true).expect("enable degraded");
        assert!(store.is_degraded("tenant-x").expect("x degraded"));
        assert!(!store.is_degraded("tenant-y").expect("y unaffected"));

        store.set_degraded("tenant-x", false).expect("disable degraded");
        assert!(!store.is_degraded("tenant-x").expect("x restored"));
    }

    #[test]
    fn cascading_delete_prevents_resurrection_and_preserves_events() {
        let (_dir, store) = open_temp_store();
        let rec = store
            .create_graph(
                "tenant-del",
                "actor-1",
                Some("idem-del-1"),
                CreateGraphInput {
                    namespace: "cascade".to_string(),
                    entities: sample_entities(),
                    edges: sample_edges(),
                    enforce_dag: true,
                },
            )
            .expect("create");

        store.delete_graph("tenant-del", "actor-1", &rec.graph_id).expect("delete");

        assert!(matches!(
            store.get_graph("tenant-del", &rec.graph_id),
            Err(LightRagGraphError::NotFound(_))
        ));

        // Reusing the same idempotency key creates a fresh record instead of resurrecting deleted ID.
        let recreated = store
            .create_graph(
                "tenant-del",
                "actor-1",
                Some("idem-del-1"),
                CreateGraphInput {
                    namespace: "cascade".to_string(),
                    entities: sample_entities(),
                    edges: sample_edges(),
                    enforce_dag: true,
                },
            )
            .expect("recreate");
        assert_ne!(recreated.graph_id, rec.graph_id);

        let events = store.list_events("tenant-del").expect("events");
        assert_eq!(events.len(), 3);
        assert!(events.iter().all(|e| e.specversion == "1.0"));
        assert!(events.iter().all(|e| e.event_type == CLOUDEVENT_TYPE));
        assert!(events.iter().any(|e| e.data["action"] == serde_json::json!("graph.deleted")));
    }
}
