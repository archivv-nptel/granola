//! R24-F67: R42 Graph-Augmented Hybrid Retrieval Bridge (Part of #7).
//!
//! Tenant-scoped LMDB-backed store for graph-augmented hybrid retrieval bridge
//! configurations, ACL-aware graph edges, BFS multi-hop expansion with score
//! fusion, CloudEvents emission, and degraded-mode controls.

use std::collections::{HashMap, VecDeque};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use heed::{types::Str, CommitOrAbort, Database, Env, EnvOpenOptions, WithoutTls};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

const DB_BRIDGES: &str = "bridges";
const DB_EDGES: &str = "edges";
const DB_IDEMPOTENCY: &str = "idempotency";
const DB_EVENTS: &str = "events";
const DB_DEGRADED: &str = "degraded";

const DEFAULT_MAX_HOPS: u8 = 2;
const DEFAULT_TOP_K_PREFILTER: usize = 100;
const DEFAULT_FUSION_ALPHA: f64 = 0.7;
const DEFAULT_ENFORCE_R22_ACL: bool = true;
const DEFAULT_ACTIVE: bool = true;

#[derive(Debug, Error)]
pub enum GraphBridgeError {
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

impl From<heed::Error> for GraphBridgeError {
    fn from(err: heed::Error) -> Self {
        Self::Storage(err.to_string())
    }
}

impl From<serde_json::Error> for GraphBridgeError {
    fn from(err: serde_json::Error) -> Self {
        Self::Storage(err.to_string())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphBridgeConfig {
    pub id: String,
    pub tenant_id: String,
    pub name: String,
    pub source_index_uid: String,
    pub max_hops: u8,
    pub top_k_prefilter: usize,
    pub fusion_alpha: f64,
    pub enforce_r22_acl: bool,
    pub active: bool,
    pub version: u64,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateGraphBridgeRequest {
    pub name: String,
    pub source_index_uid: String,
    pub max_hops: Option<u8>,
    pub top_k_prefilter: Option<usize>,
    pub fusion_alpha: Option<f64>,
    pub enforce_r22_acl: Option<bool>,
    pub active: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateGraphBridgeRequest {
    pub expected_version: u64,
    pub name: Option<String>,
    pub max_hops: Option<u8>,
    pub top_k_prefilter: Option<usize>,
    pub fusion_alpha: Option<f64>,
    pub active: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphEdgeInput {
    pub from_entity: String,
    pub relation: String,
    pub to_entity: String,
    pub weight: f64,
    pub allowed_principals: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpsertEdgesRequest {
    pub edges: Vec<GraphEdgeInput>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpsertEdgesResponse {
    pub bridge_id: String,
    pub stored_edges: usize,
    pub graph_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SeedHit {
    pub entity_id: String,
    pub lexical_score: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExpandHybridRequest {
    pub principal: String,
    pub seed_hits: Vec<SeedHit>,
    pub max_hops_override: Option<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExpandedEntity {
    pub entity_id: String,
    pub hop: u8,
    pub fused_score: f64,
    pub path: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExpandHybridResponse {
    pub bridge_id: String,
    pub principal: String,
    pub acl_filtered_edges: usize,
    pub results: Vec<ExpandedEntity>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphBridgeCloudEvent {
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
pub struct GraphBridgeDegradedState {
    pub tenant_id: String,
    pub degraded: bool,
    pub updated_at_ms: i64,
}

pub struct GraphBridgeStore {
    env: Env<WithoutTls>,
    bridges: Database<'static, Str, Str>,
    edges: Database<'static, Str, Str>,
    idempotency: Database<'static, Str, Str>,
    events: Database<'static, Str, Str>,
    degraded: Database<'static, Str, Str>,
}

impl GraphBridgeStore {
    pub fn open<P: AsRef<Path>>(dir: P) -> Result<Self, GraphBridgeError> {
        let dir = dir.as_ref();
        std::fs::create_dir_all(dir)
            .map_err(|err| GraphBridgeError::Storage(format!("create dir failed: {err}")))?;

        let env = unsafe {
            EnvOpenOptions::new()
                .read_txn_without_tls()
                .map_size(64 * 1024 * 1024)
                .max_dbs(8)
                .open(dir)?
        };

        let wtxn = env.write_txn()?;
        let CommitOrAbort::Commit((bridges, edges, idempotency, events, degraded)) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, heed::Error> {
                let bridges = dbo.create_database(wtxn, Some(DB_BRIDGES))?;
                let edges = dbo.create_database(wtxn, Some(DB_EDGES))?;
                let idempotency = dbo.create_database(wtxn, Some(DB_IDEMPOTENCY))?;
                let events = dbo.create_database(wtxn, Some(DB_EVENTS))?;
                let degraded = dbo.create_database(wtxn, Some(DB_DEGRADED))?;
                Ok(CommitOrAbort::<_, ()>::Commit((bridges, edges, idempotency, events, degraded)))
            })?
        else {
            return Err(GraphBridgeError::Storage("aborted db init".into()));
        };

        Ok(Self { env, bridges, edges, idempotency, events, degraded })
    }

    pub fn list_bridges(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<GraphBridgeConfig>, GraphBridgeError> {
        validate_non_empty("tenant_id", tenant_id)?;
        let prefix = tenant_prefix(tenant_id);
        let rtxn = self.env.read_txn()?;
        let mut out = Vec::new();
        for item in self.bridges.prefix_iter(&rtxn, &prefix)? {
            let (_key, val) = item?;
            let cfg: GraphBridgeConfig = serde_json::from_str(val)?;
            out.push(cfg);
        }
        out.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(out)
    }

    pub fn get_bridge(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<GraphBridgeConfig, GraphBridgeError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("id", id)?;
        let key = composite_key(tenant_id, id);
        let rtxn = self.env.read_txn()?;
        let Some(raw) = self.bridges.get(&rtxn, &key)? else {
            return Err(GraphBridgeError::NotFound(format!(
                "graph bridge '{id}' not found for tenant '{tenant_id}'"
            )));
        };
        Ok(serde_json::from_str(raw)?)
    }

    pub fn create_bridge(
        &self,
        tenant_id: &str,
        actor: &str,
        idempotency_key: Option<&str>,
        req: CreateGraphBridgeRequest,
    ) -> Result<GraphBridgeConfig, GraphBridgeError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("actor", actor)?;
        validate_non_empty("name", &req.name)?;
        validate_non_empty("source_index_uid", &req.source_index_uid)?;

        let max_hops = req.max_hops.unwrap_or(DEFAULT_MAX_HOPS);
        validate_max_hops(max_hops)?;

        let top_k_prefilter = req.top_k_prefilter.unwrap_or(DEFAULT_TOP_K_PREFILTER);
        validate_top_k(top_k_prefilter)?;

        let fusion_alpha = req.fusion_alpha.unwrap_or(DEFAULT_FUSION_ALPHA);
        validate_fusion_alpha(fusion_alpha)?;

        let mut wtxn = self.env.write_txn()?;

        if let Some(idem_key) = idempotency_key {
            validate_non_empty("idempotency_key", idem_key)?;
            let idem_composite = composite_key(tenant_id, idem_key);
            if let Some(existing_id) = self.idempotency.get(&wtxn, &idem_composite)? {
                let bridge_key = composite_key(tenant_id, existing_id);
                if let Some(raw) = self.bridges.get(&wtxn, &bridge_key)? {
                    return Ok(serde_json::from_str(raw)?);
                }
            }
        }

        let now = now_ms();
        let id = Uuid::new_v4().to_string();
        let cfg = GraphBridgeConfig {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            name: req.name,
            source_index_uid: req.source_index_uid,
            max_hops,
            top_k_prefilter,
            fusion_alpha,
            enforce_r22_acl: req.enforce_r22_acl.unwrap_or(DEFAULT_ENFORCE_R22_ACL),
            active: req.active.unwrap_or(DEFAULT_ACTIVE),
            version: 1,
            created_at_ms: now,
            updated_at_ms: now,
        };

        let bridge_key = composite_key(tenant_id, &id);
        let serialized = serde_json::to_string(&cfg)?;
        self.bridges.put(&mut wtxn, &bridge_key, &serialized)?;

        if let Some(idem_key) = idempotency_key {
            let idem_composite = composite_key(tenant_id, idem_key);
            self.idempotency.put(&mut wtxn, &idem_composite, &id)?;
        }

        self.put_event(
            &mut wtxn,
            tenant_id,
            "granola.graph_bridge.created",
            &id,
            now,
            serde_json::json!({
                "actor": actor,
                "bridge_id": id,
                "source_index_uid": cfg.source_index_uid,
                "version": cfg.version,
            }),
        )?;

        wtxn.commit()?;
        Ok(cfg)
    }

    pub fn update_bridge(
        &self,
        tenant_id: &str,
        actor: &str,
        id: &str,
        req: UpdateGraphBridgeRequest,
    ) -> Result<GraphBridgeConfig, GraphBridgeError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("actor", actor)?;
        validate_non_empty("id", id)?;

        if let Some(ref name) = req.name {
            validate_non_empty("name", name)?;
        }
        if let Some(max_hops) = req.max_hops {
            validate_max_hops(max_hops)?;
        }
        if let Some(top_k) = req.top_k_prefilter {
            validate_top_k(top_k)?;
        }
        if let Some(alpha) = req.fusion_alpha {
            validate_fusion_alpha(alpha)?;
        }

        let key = composite_key(tenant_id, id);
        let mut wtxn = self.env.write_txn()?;

        let Some(raw) = self.bridges.get(&wtxn, &key)? else {
            return Err(GraphBridgeError::NotFound(format!(
                "graph bridge '{id}' not found for tenant '{tenant_id}'"
            )));
        };

        let mut cfg: GraphBridgeConfig = serde_json::from_str(raw)?;
        if cfg.version != req.expected_version {
            return Err(GraphBridgeError::VersionConflict {
                expected: req.expected_version,
                actual: cfg.version,
            });
        }

        if let Some(name) = req.name {
            cfg.name = name;
        }
        if let Some(max_hops) = req.max_hops {
            cfg.max_hops = max_hops;
        }
        if let Some(top_k_prefilter) = req.top_k_prefilter {
            cfg.top_k_prefilter = top_k_prefilter;
        }
        if let Some(fusion_alpha) = req.fusion_alpha {
            cfg.fusion_alpha = fusion_alpha;
        }
        if let Some(active) = req.active {
            cfg.active = active;
        }

        let now = now_ms();
        cfg.version += 1;
        cfg.updated_at_ms = now;

        let serialized = serde_json::to_string(&cfg)?;
        self.bridges.put(&mut wtxn, &key, &serialized)?;

        self.put_event(
            &mut wtxn,
            tenant_id,
            "granola.graph_bridge.updated",
            id,
            now,
            serde_json::json!({
                "actor": actor,
                "bridge_id": id,
                "version": cfg.version,
            }),
        )?;

        wtxn.commit()?;
        Ok(cfg)
    }

    pub fn delete_bridge(
        &self,
        tenant_id: &str,
        actor: &str,
        id: &str,
    ) -> Result<(), GraphBridgeError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("actor", actor)?;
        validate_non_empty("id", id)?;

        let key = composite_key(tenant_id, id);
        let mut wtxn = self.env.write_txn()?;

        if self.bridges.get(&wtxn, &key)?.is_none() {
            return Err(GraphBridgeError::NotFound(format!(
                "graph bridge '{id}' not found for tenant '{tenant_id}'"
            )));
        }

        self.bridges.delete(&mut wtxn, &key)?;
        self.edges.delete(&mut wtxn, &key)?;

        let prefix = tenant_prefix(tenant_id);
        let mut idem_keys_to_delete = Vec::new();
        for item in self.idempotency.prefix_iter(&wtxn, &prefix)? {
            let (k, v) = item?;
            if v == id {
                idem_keys_to_delete.push(k.to_string());
            }
        }
        for k in idem_keys_to_delete {
            self.idempotency.delete(&mut wtxn, &k)?;
        }

        let now = now_ms();
        self.put_event(
            &mut wtxn,
            tenant_id,
            "granola.graph_bridge.deleted",
            id,
            now,
            serde_json::json!({
                "actor": actor,
                "bridge_id": id,
            }),
        )?;

        wtxn.commit()?;
        Ok(())
    }

    pub fn upsert_edges(
        &self,
        tenant_id: &str,
        actor: &str,
        id: &str,
        req: UpsertEdgesRequest,
    ) -> Result<UpsertEdgesResponse, GraphBridgeError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("actor", actor)?;
        validate_non_empty("id", id)?;

        for edge in &req.edges {
            validate_non_empty("edge.from_entity", &edge.from_entity)?;
            validate_non_empty("edge.relation", &edge.relation)?;
            validate_non_empty("edge.to_entity", &edge.to_entity)?;
            if !edge.weight.is_finite() || edge.weight < 0.0 {
                return Err(GraphBridgeError::InvalidInput(
                    "edge.weight must be a finite non-negative number".into(),
                ));
            }
        }

        let key = composite_key(tenant_id, id);
        let mut wtxn = self.env.write_txn()?;

        if self.bridges.get(&wtxn, &key)?.is_none() {
            return Err(GraphBridgeError::NotFound(format!(
                "graph bridge '{id}' not found for tenant '{tenant_id}'"
            )));
        }

        let serialized = serde_json::to_string(&req.edges)?;
        let graph_sha256 = compute_sha256_hex(serialized.as_bytes());
        let stored_edges = req.edges.len();

        self.edges.put(&mut wtxn, &key, &serialized)?;

        let now = now_ms();
        self.put_event(
            &mut wtxn,
            tenant_id,
            "granola.graph_bridge.edges_upserted",
            id,
            now,
            serde_json::json!({
                "actor": actor,
                "bridge_id": id,
                "stored_edges": stored_edges,
                "graph_sha256": graph_sha256,
            }),
        )?;

        wtxn.commit()?;
        Ok(UpsertEdgesResponse { bridge_id: id.to_string(), stored_edges, graph_sha256 })
    }

    pub fn expand_hybrid(
        &self,
        tenant_id: &str,
        actor: &str,
        id: &str,
        req: ExpandHybridRequest,
    ) -> Result<ExpandHybridResponse, GraphBridgeError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("actor", actor)?;
        validate_non_empty("id", id)?;
        validate_non_empty("principal", &req.principal)?;

        if let Some(hops) = req.max_hops_override {
            validate_max_hops(hops)?;
        }

        let rtxn = self.env.read_txn()?;

        if is_degraded_in_txn(&self.degraded, &rtxn, tenant_id)? {
            return Err(GraphBridgeError::Degraded(format!(
                "graph bridge is in degraded mode for tenant '{tenant_id}'"
            )));
        }

        let key = composite_key(tenant_id, id);
        let Some(raw_cfg) = self.bridges.get(&rtxn, &key)? else {
            return Err(GraphBridgeError::NotFound(format!(
                "graph bridge '{id}' not found for tenant '{tenant_id}'"
            )));
        };
        let cfg: GraphBridgeConfig = serde_json::from_str(raw_cfg)?;

        let stored_edges: Vec<GraphEdgeInput> = match self.edges.get(&rtxn, &key)? {
            Some(raw_edges) => serde_json::from_str(raw_edges)?,
            None => Vec::new(),
        };

        let max_hops = req.max_hops_override.unwrap_or(cfg.max_hops);
        let alpha = cfg.fusion_alpha;

        let mut acl_filtered_edges = 0usize;
        let mut adjacency: HashMap<&str, Vec<&GraphEdgeInput>> = HashMap::new();

        for edge in &stored_edges {
            if cfg.enforce_r22_acl
                && !is_principal_allowed(&edge.allowed_principals, &req.principal)
            {
                acl_filtered_edges += 1;
                continue;
            }
            adjacency.entry(edge.from_entity.as_str()).or_default().push(edge);
        }

        let mut seeds = req.seed_hits;
        seeds.sort_by(|a, b| {
            b.lexical_score
                .partial_cmp(&a.lexical_score)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.entity_id.cmp(&b.entity_id))
        });
        if cfg.top_k_prefilter > 0 && seeds.len() > cfg.top_k_prefilter {
            seeds.truncate(cfg.top_k_prefilter);
        }

        let mut lexical_scores: HashMap<String, f64> = HashMap::new();
        let mut graph_scores: HashMap<String, f64> = HashMap::new();
        let mut best_path: HashMap<String, (u8, f64, Vec<String>)> = HashMap::new();
        let mut queue: VecDeque<(String, u8, f64, Vec<String>)> = VecDeque::new();

        for seed in seeds {
            let score = if seed.lexical_score.is_finite() { seed.lexical_score } else { 0.0 };
            let entry = lexical_scores.entry(seed.entity_id.clone()).or_insert(score);
            if score > *entry {
                *entry = score;
            }
            let path = vec![seed.entity_id.clone()];
            best_path
                .entry(seed.entity_id.clone())
                .and_modify(|existing| {
                    if existing.0 > 0 || score > existing.1 {
                        *existing = (0, score, path.clone());
                    }
                })
                .or_insert_with(|| (0, score, path.clone()));
            queue.push_back((seed.entity_id, 0, score, path));
        }

        while let Some((current, hop, propagated_score, path)) = queue.pop_front() {
            if hop >= max_hops {
                continue;
            }
            let Some(neighbors) = adjacency.get(current.as_str()) else {
                continue;
            };
            let next_hop = hop + 1;
            let hop_decay = 1.0 / (f64::from(next_hop) + 1.0);

            for edge in neighbors {
                if path.iter().any(|p| p == &edge.to_entity) {
                    continue;
                }
                let next_score = propagated_score * edge.weight * hop_decay;
                let mut next_path = path.clone();
                next_path.push(edge.to_entity.clone());

                let g_entry = graph_scores.entry(edge.to_entity.clone()).or_insert(0.0);
                if next_score > *g_entry {
                    *g_entry = next_score;
                }

                let should_update = match best_path.get(&edge.to_entity) {
                    None => true,
                    Some((best_hop, best_score, _)) => {
                        next_score > *best_score
                            || ((next_score - *best_score).abs() < f64::EPSILON
                                && next_hop < *best_hop)
                    }
                };
                if should_update {
                    best_path
                        .insert(edge.to_entity.clone(), (next_hop, next_score, next_path.clone()));
                }

                queue.push_back((edge.to_entity.clone(), next_hop, next_score, next_path));
            }
        }

        let mut results: Vec<ExpandedEntity> = best_path
            .into_iter()
            .map(|(entity_id, (hop, _best_raw, path))| {
                let lex = lexical_scores.get(&entity_id).copied().unwrap_or(0.0);
                let graph = graph_scores.get(&entity_id).copied().unwrap_or(0.0);
                let fused_score = alpha * lex + (1.0 - alpha) * graph;
                ExpandedEntity { entity_id, hop, fused_score, path }
            })
            .collect();

        results.sort_by(|a, b| {
            b.fused_score
                .partial_cmp(&a.fused_score)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.hop.cmp(&b.hop))
                .then_with(|| a.entity_id.cmp(&b.entity_id))
        });

        Ok(ExpandHybridResponse {
            bridge_id: id.to_string(),
            principal: req.principal,
            acl_filtered_edges,
            results,
        })
    }

    pub fn list_events(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<GraphBridgeCloudEvent>, GraphBridgeError> {
        validate_non_empty("tenant_id", tenant_id)?;
        let prefix = tenant_prefix(tenant_id);
        let rtxn = self.env.read_txn()?;
        let mut out = Vec::new();
        for item in self.events.prefix_iter(&rtxn, &prefix)? {
            let (_key, val) = item?;
            let event: GraphBridgeCloudEvent = serde_json::from_str(val)?;
            out.push(event);
        }
        Ok(out)
    }

    pub fn set_degraded(
        &self,
        tenant_id: &str,
        actor: &str,
        degraded: bool,
    ) -> Result<GraphBridgeDegradedState, GraphBridgeError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("actor", actor)?;

        let now = now_ms();
        let state = GraphBridgeDegradedState {
            tenant_id: tenant_id.to_string(),
            degraded,
            updated_at_ms: now,
        };

        let mut wtxn = self.env.write_txn()?;
        let serialized = serde_json::to_string(&state)?;
        self.degraded.put(&mut wtxn, tenant_id, &serialized)?;

        self.put_event(
            &mut wtxn,
            tenant_id,
            "granola.graph_bridge.degraded_changed",
            tenant_id,
            now,
            serde_json::json!({
                "actor": actor,
                "degraded": degraded,
            }),
        )?;

        wtxn.commit()?;
        Ok(state)
    }

    pub fn is_degraded(&self, tenant_id: &str) -> Result<bool, GraphBridgeError> {
        validate_non_empty("tenant_id", tenant_id)?;
        let rtxn = self.env.read_txn()?;
        is_degraded_in_txn(&self.degraded, &rtxn, tenant_id)
    }

    fn put_event(
        &self,
        wtxn: &mut heed::RwTxn<'_>,
        tenant_id: &str,
        event_type: &str,
        subject: &str,
        time_ms: i64,
        data: serde_json::Value,
    ) -> Result<(), GraphBridgeError> {
        let id = Uuid::new_v4().to_string();
        let event = GraphBridgeCloudEvent {
            specversion: "1.0".to_string(),
            id: id.clone(),
            source: "granola-graph-bridge".to_string(),
            event_type: event_type.to_string(),
            tenant_id: tenant_id.to_string(),
            subject: subject.to_string(),
            time_ms,
            data,
        };
        let key = format!("{tenant_id}::{time_ms:020}::{id}");
        let serialized = serde_json::to_string(&event)?;
        self.events.put(wtxn, &key, &serialized)?;
        Ok(())
    }
}

fn is_degraded_in_txn(
    db: &Database<'static, Str, Str>,
    rtxn: &heed::RoTxn<'_>,
    tenant_id: &str,
) -> Result<bool, GraphBridgeError> {
    let Some(raw) = db.get(rtxn, tenant_id)? else {
        return Ok(false);
    };
    let state: GraphBridgeDegradedState = serde_json::from_str(raw)?;
    Ok(state.degraded)
}

fn is_principal_allowed(allowed_principals: &[String], principal: &str) -> bool {
    allowed_principals.is_empty() || allowed_principals.iter().any(|p| p == "*" || p == principal)
}

fn composite_key(tenant_id: &str, id: &str) -> String {
    format!("{tenant_id}::{id}")
}

fn tenant_prefix(tenant_id: &str) -> String {
    format!("{tenant_id}::")
}

fn validate_non_empty(field: &str, value: &str) -> Result<(), GraphBridgeError> {
    if value.trim().is_empty() {
        return Err(GraphBridgeError::InvalidInput(format!("{field} must not be empty")));
    }
    Ok(())
}

fn validate_max_hops(max_hops: u8) -> Result<(), GraphBridgeError> {
    if !(1..=3).contains(&max_hops) {
        return Err(GraphBridgeError::InvalidInput("max_hops must be in range 1..=3".into()));
    }
    Ok(())
}

fn validate_top_k(top_k_prefilter: usize) -> Result<(), GraphBridgeError> {
    if top_k_prefilter == 0 {
        return Err(GraphBridgeError::InvalidInput(
            "top_k_prefilter must be greater than 0".into(),
        ));
    }
    Ok(())
}

fn validate_fusion_alpha(fusion_alpha: f64) -> Result<(), GraphBridgeError> {
    if !fusion_alpha.is_finite() || !(0.0..=1.0).contains(&fusion_alpha) {
        return Err(GraphBridgeError::InvalidInput(
            "fusion_alpha must be finite and in range 0.0..=1.0".into(),
        ));
    }
    Ok(())
}

fn compute_sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn now_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn open_store() -> (TempDir, GraphBridgeStore) {
        let dir = TempDir::new().expect("temp dir");
        let store = GraphBridgeStore::open(dir.path()).expect("open store");
        (dir, store)
    }

    fn base_create_req(name: &str) -> CreateGraphBridgeRequest {
        CreateGraphBridgeRequest {
            name: name.to_string(),
            source_index_uid: "docs".to_string(),
            max_hops: Some(2),
            top_k_prefilter: Some(10),
            fusion_alpha: Some(0.6),
            enforce_r22_acl: Some(true),
            active: Some(true),
        }
    }

    #[test]
    fn crud_lifecycle_and_events() {
        let (_dir, store) = open_store();

        let created =
            store.create_bridge("t1", "alice", None, base_create_req("primary")).expect("create");
        assert_eq!(created.version, 1);
        assert_eq!(created.tenant_id, "t1");
        assert_eq!(created.name, "primary");

        let fetched = store.get_bridge("t1", &created.id).expect("get");
        assert_eq!(fetched.id, created.id);

        let list = store.list_bridges("t1").expect("list");
        assert_eq!(list.len(), 1);

        let updated = store
            .update_bridge(
                "t1",
                "alice",
                &created.id,
                UpdateGraphBridgeRequest {
                    expected_version: 1,
                    name: Some("renamed".to_string()),
                    max_hops: Some(3),
                    top_k_prefilter: Some(20),
                    fusion_alpha: Some(0.8),
                    active: Some(false),
                },
            )
            .expect("update");
        assert_eq!(updated.version, 2);
        assert_eq!(updated.name, "renamed");
        assert_eq!(updated.max_hops, 3);
        assert!(!updated.active);

        store.delete_bridge("t1", "alice", &created.id).expect("delete");
        assert!(matches!(store.get_bridge("t1", &created.id), Err(GraphBridgeError::NotFound(_))));

        let events = store.list_events("t1").expect("events");
        assert_eq!(events.len(), 3);
        let event_types: Vec<&str> = events.iter().map(|e| e.event_type.as_str()).collect();
        assert!(event_types.contains(&"granola.graph_bridge.created"));
        assert!(event_types.contains(&"granola.graph_bridge.updated"));
        assert!(event_types.contains(&"granola.graph_bridge.deleted"));
    }

    #[test]
    fn idempotency_returns_same_bridge() {
        let (_dir, store) = open_store();

        let first = store
            .create_bridge("t1", "alice", Some("idem-1"), base_create_req("bridge-a"))
            .expect("first create");
        let second = store
            .create_bridge("t1", "alice", Some("idem-1"), base_create_req("bridge-b"))
            .expect("second create");

        assert_eq!(first.id, second.id);
        assert_eq!(second.name, "bridge-a");
        assert_eq!(store.list_bridges("t1").expect("list").len(), 1);
    }

    #[test]
    fn optimistic_lock_version_conflict() {
        let (_dir, store) = open_store();

        let created =
            store.create_bridge("t1", "alice", None, base_create_req("locked")).expect("create");

        let err = store
            .update_bridge(
                "t1",
                "bob",
                &created.id,
                UpdateGraphBridgeRequest {
                    expected_version: 99,
                    name: Some("stale".to_string()),
                    max_hops: None,
                    top_k_prefilter: None,
                    fusion_alpha: None,
                    active: None,
                },
            )
            .expect_err("should conflict");

        assert!(matches!(err, GraphBridgeError::VersionConflict { expected: 99, actual: 1 }));
    }

    #[test]
    fn validation_rejects_out_of_range_params() {
        let (_dir, store) = open_store();

        let mut bad_hops = base_create_req("bad-hops");
        bad_hops.max_hops = Some(4);
        assert!(matches!(
            store.create_bridge("t1", "alice", None, bad_hops),
            Err(GraphBridgeError::InvalidInput(_))
        ));

        let mut bad_alpha = base_create_req("bad-alpha");
        bad_alpha.fusion_alpha = Some(1.5);
        assert!(matches!(
            store.create_bridge("t1", "alice", None, bad_alpha),
            Err(GraphBridgeError::InvalidInput(_))
        ));
    }

    #[test]
    fn two_hop_bfs_expansion_and_score_fusion() {
        let (_dir, store) = open_store();

        let bridge =
            store.create_bridge("t1", "alice", None, base_create_req("hybrid")).expect("create");

        let upsert = store
            .upsert_edges(
                "t1",
                "alice",
                &bridge.id,
                UpsertEdgesRequest {
                    edges: vec![
                        GraphEdgeInput {
                            from_entity: "doc-a".into(),
                            relation: "cites".into(),
                            to_entity: "doc-b".into(),
                            weight: 0.9,
                            allowed_principals: vec![],
                        },
                        GraphEdgeInput {
                            from_entity: "doc-b".into(),
                            relation: "cites".into(),
                            to_entity: "doc-c".into(),
                            weight: 0.8,
                            allowed_principals: vec!["*".into()],
                        },
                        GraphEdgeInput {
                            from_entity: "doc-c".into(),
                            relation: "cites".into(),
                            to_entity: "doc-d".into(),
                            weight: 1.0,
                            allowed_principals: vec![],
                        },
                    ],
                },
            )
            .expect("upsert");
        assert_eq!(upsert.stored_edges, 3);
        assert_eq!(upsert.graph_sha256.len(), 64);

        let expanded = store
            .expand_hybrid(
                "t1",
                "alice",
                &bridge.id,
                ExpandHybridRequest {
                    principal: "user:alice".into(),
                    seed_hits: vec![SeedHit { entity_id: "doc-a".into(), lexical_score: 1.0 }],
                    max_hops_override: None,
                },
            )
            .expect("expand");

        assert_eq!(expanded.acl_filtered_edges, 0);
        let ids: Vec<&str> = expanded.results.iter().map(|r| r.entity_id.as_str()).collect();
        assert_eq!(ids, vec!["doc-a", "doc-b", "doc-c"]);
        assert_eq!(expanded.results[0].hop, 0);
        assert_eq!(expanded.results[1].hop, 1);
        assert_eq!(expanded.results[2].hop, 2);
        assert_eq!(expanded.results[2].path, vec!["doc-a", "doc-b", "doc-c"]);
        assert!(expanded.results[0].fused_score > expanded.results[1].fused_score);
        assert!(expanded.results[1].fused_score > expanded.results[2].fused_score);
    }

    #[test]
    fn r22_acl_filters_unauthorized_edges() {
        let (_dir, store) = open_store();

        let bridge = store
            .create_bridge("t1", "alice", None, base_create_req("acl-bridge"))
            .expect("create");

        store
            .upsert_edges(
                "t1",
                "alice",
                &bridge.id,
                UpsertEdgesRequest {
                    edges: vec![
                        GraphEdgeInput {
                            from_entity: "seed".into(),
                            relation: "links".into(),
                            to_entity: "public".into(),
                            weight: 1.0,
                            allowed_principals: vec![],
                        },
                        GraphEdgeInput {
                            from_entity: "seed".into(),
                            relation: "links".into(),
                            to_entity: "secret".into(),
                            weight: 1.0,
                            allowed_principals: vec!["user:alice".into()],
                        },
                        GraphEdgeInput {
                            from_entity: "seed".into(),
                            relation: "links".into(),
                            to_entity: "wildcard".into(),
                            weight: 1.0,
                            allowed_principals: vec!["*".into()],
                        },
                    ],
                },
            )
            .expect("upsert");

        let bob = store
            .expand_hybrid(
                "t1",
                "bob",
                &bridge.id,
                ExpandHybridRequest {
                    principal: "user:bob".into(),
                    seed_hits: vec![SeedHit { entity_id: "seed".into(), lexical_score: 1.0 }],
                    max_hops_override: None,
                },
            )
            .expect("bob expand");
        assert_eq!(bob.acl_filtered_edges, 1);
        let bob_ids: Vec<&str> = bob.results.iter().map(|r| r.entity_id.as_str()).collect();
        assert!(bob_ids.contains(&"public"));
        assert!(bob_ids.contains(&"wildcard"));
        assert!(!bob_ids.contains(&"secret"));

        let alice = store
            .expand_hybrid(
                "t1",
                "alice",
                &bridge.id,
                ExpandHybridRequest {
                    principal: "user:alice".into(),
                    seed_hits: vec![SeedHit { entity_id: "seed".into(), lexical_score: 1.0 }],
                    max_hops_override: None,
                },
            )
            .expect("alice expand");
        assert_eq!(alice.acl_filtered_edges, 0);
        let alice_ids: Vec<&str> = alice.results.iter().map(|r| r.entity_id.as_str()).collect();
        assert!(alice_ids.contains(&"secret"));
    }

    #[test]
    fn degraded_mode_blocks_expansion_until_cleared() {
        let (_dir, store) = open_store();

        let bridge =
            store.create_bridge("t1", "alice", None, base_create_req("deg")).expect("create");
        assert!(!store.is_degraded("t1").expect("is_degraded"));

        let state = store.set_degraded("t1", "ops", true).expect("set degraded");
        assert!(state.degraded);
        assert!(store.is_degraded("t1").expect("is_degraded true"));

        let err = store
            .expand_hybrid(
                "t1",
                "alice",
                &bridge.id,
                ExpandHybridRequest {
                    principal: "user:alice".into(),
                    seed_hits: vec![SeedHit { entity_id: "a".into(), lexical_score: 1.0 }],
                    max_hops_override: None,
                },
            )
            .expect_err("should fail degraded");
        assert!(matches!(err, GraphBridgeError::Degraded(_)));

        store.set_degraded("t1", "ops", false).expect("clear degraded");
        assert!(!store.is_degraded("t1").expect("is_degraded false"));
        let ok = store
            .expand_hybrid(
                "t1",
                "alice",
                &bridge.id,
                ExpandHybridRequest {
                    principal: "user:alice".into(),
                    seed_hits: vec![SeedHit { entity_id: "a".into(), lexical_score: 1.0 }],
                    max_hops_override: None,
                },
            )
            .expect("should succeed after recovery");
        assert_eq!(ok.results.len(), 1);
    }

    #[test]
    fn cascading_delete_removes_edges_and_idempotency() {
        let (_dir, store) = open_store();

        let first = store
            .create_bridge("t1", "alice", Some("idem-del"), base_create_req("b1"))
            .expect("create");
        store
            .upsert_edges(
                "t1",
                "alice",
                &first.id,
                UpsertEdgesRequest {
                    edges: vec![GraphEdgeInput {
                        from_entity: "a".into(),
                        relation: "rel".into(),
                        to_entity: "b".into(),
                        weight: 1.0,
                        allowed_principals: vec![],
                    }],
                },
            )
            .expect("upsert");

        store.delete_bridge("t1", "alice", &first.id).expect("delete");

        // Re-creating with the same idempotency key produces a brand new bridge.
        let recreated = store
            .create_bridge("t1", "alice", Some("idem-del"), base_create_req("b2"))
            .expect("recreate");
        assert_ne!(recreated.id, first.id);
        assert_eq!(recreated.name, "b2");
    }

    #[test]
    fn tenant_isolation_across_bridges_events_and_degraded_state() {
        let (_dir, store) = open_store();

        let b1 = store
            .create_bridge("tenant-a", "alice", None, base_create_req("a-bridge"))
            .expect("create a");
        let b2 = store
            .create_bridge("tenant-b", "bob", None, base_create_req("b-bridge"))
            .expect("create b");

        assert_eq!(store.list_bridges("tenant-a").expect("list a").len(), 1);
        assert_eq!(store.list_bridges("tenant-b").expect("list b").len(), 1);
        assert!(matches!(store.get_bridge("tenant-a", &b2.id), Err(GraphBridgeError::NotFound(_))));
        assert!(matches!(store.get_bridge("tenant-b", &b1.id), Err(GraphBridgeError::NotFound(_))));

        store.set_degraded("tenant-a", "ops", true).expect("degrade a");
        assert!(store.is_degraded("tenant-a").expect("a degraded"));
        assert!(!store.is_degraded("tenant-b").expect("b healthy"));

        assert_eq!(store.list_events("tenant-a").expect("events a").len(), 2);
        assert_eq!(store.list_events("tenant-b").expect("events b").len(), 1);
    }
}
