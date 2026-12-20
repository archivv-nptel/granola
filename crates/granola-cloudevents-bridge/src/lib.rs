//! Granola R24-F13: R03 CloudEvents & Durable Workflow Bridge (`OWN-05`).
//!
//! Provides a tenant-isolated, ACID LMDB-backed CloudEvents 1.0 durable workflow bridge:
//! - Kahn's algorithm DAG cycle validation with deterministic topological ordering
//! - Transactional outbox (`outbox_events` LMDB database) with delivery polling and 3-attempt DLQ
//! - Per-tenant isolation, `Idempotency-Key` deduplication, optimistic locking (`expected_version`)
//! - Cascading delete without resurrection, CloudEvents 1.0 envelopes, canonical SHA-256 checksums,
//!   and per-tenant `[SES-2]` degraded-mode fallback.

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

pub const EVENT_TYPE_F13: &str = "com.strataiq.r24.r03_cloudevents_durable_workflow_bridge.v1";
pub const CLOUDEVENT_SOURCE: &str = "urn:granola:cloudevents-bridge:f13";
pub const CONTRACT_SCHEMA_VERSION: &str = "contracts.workflow.cloudevents.v1";
pub const MAX_OUTBOX_ATTEMPTS: u32 = 3;

#[derive(Debug, Error)]
pub enum CloudEventsBridgeError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("cloudevents bridge not found: {0}")]
    NotFound(String),
    #[error("optimistic lock conflict: expected version {expected}, actual version {actual}")]
    VersionConflict { expected: u64, actual: u64 },
    #[error("storage error: {0}")]
    Storage(String),
}

impl From<heed::Error> for CloudEventsBridgeError {
    fn from(err: heed::Error) -> Self {
        Self::Storage(err.to_string())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CloudEventEnvelope {
    pub specversion: String,
    pub id: String,
    pub source: String,
    pub event_type: String,
    pub subject: String,
    pub dataschema: String,
    pub time_epoch_ms: u64,
    pub datacontenttype: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorkflowEdge {
    pub from: String,
    pub to: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CloudEventsOutboxRecord {
    pub id: String,
    pub tenant_id: String,
    pub idempotency_key: String,
    pub version: u64,
    pub status: String,
    pub workflow_name: String,
    pub target_topic: String,
    pub nodes: Vec<String>,
    pub edges: Vec<WorkflowEdge>,
    pub topological_order: Vec<String>,
    pub enqueued_count: u64,
    pub delivered_count: u64,
    pub degraded_mode: bool,
    pub payload_json: serde_json::Value,
    pub cloudevent: CloudEventEnvelope,
    pub audit_checksum: String,
    pub created_at_epoch_ms: u64,
    pub updated_at_epoch_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct OutboxEventEntry {
    pub event_id: String,
    pub tenant_id: String,
    pub bridge_id: String,
    pub event_type: String,
    pub payload: serde_json::Value,
    pub status: String,
    pub attempts: u32,
    pub checksum_sha256: String,
    pub enqueued_at_epoch_ms: u64,
    pub delivered_at_epoch_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateBridgeRequest {
    pub workflow_name: String,
    pub target_topic: String,
    pub nodes: Vec<String>,
    pub edges: Vec<WorkflowEdge>,
    pub payload_json: serde_json::Value,
    #[serde(default)]
    pub simulate_degraded: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateBridgeRequest {
    pub expected_version: u64,
    pub status: Option<String>,
    pub target_topic: Option<String>,
    pub nodes: Option<Vec<String>>,
    pub edges: Option<Vec<WorkflowEdge>>,
    pub payload_json: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnqueueEventRequest {
    pub event_type: String,
    pub payload: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PollOutboxRequest {
    pub limit: Option<usize>,
    pub simulate_failure: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PollOutboxResult {
    pub processed_count: usize,
    pub delivered_count: usize,
    pub failed_count: usize,
    pub dead_letter_count: usize,
    pub degraded_fallback: bool,
    pub entries: Vec<OutboxEventEntry>,
}

/// Validates a workflow graph using Kahn's algorithm and returns a deterministic
/// lexicographical topological ordering, or `CloudEventsBridgeError::Validation`
/// if the graph is empty, malformed, or contains a cycle.
pub fn validate_dag(
    nodes: &[String],
    edges: &[WorkflowEdge],
) -> Result<Vec<String>, CloudEventsBridgeError> {
    if nodes.is_empty() {
        return Err(CloudEventsBridgeError::Validation(
            "workflow DAG must contain at least one node".to_string(),
        ));
    }

    let mut node_set = BTreeSet::new();
    for node in nodes {
        let trimmed = node.trim();
        if trimmed.is_empty() {
            return Err(CloudEventsBridgeError::Validation(
                "workflow node name must not be empty".to_string(),
            ));
        }
        if !node_set.insert(node.clone()) {
            return Err(CloudEventsBridgeError::Validation(format!(
                "duplicate workflow node: '{node}'"
            )));
        }
    }

    let mut adjacency: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut in_degree: BTreeMap<String, usize> = BTreeMap::new();
    for node in &node_set {
        adjacency.insert(node.clone(), BTreeSet::new());
        in_degree.insert(node.clone(), 0);
    }

    for edge in edges {
        if !node_set.contains(&edge.from) {
            return Err(CloudEventsBridgeError::Validation(format!(
                "edge source node '{}' does not exist in workflow nodes",
                edge.from
            )));
        }
        if !node_set.contains(&edge.to) {
            return Err(CloudEventsBridgeError::Validation(format!(
                "edge target node '{}' does not exist in workflow nodes",
                edge.to
            )));
        }
        if edge.from == edge.to {
            return Err(CloudEventsBridgeError::Validation(format!(
                "cycle detected: self-loop on node '{}'",
                edge.from
            )));
        }
        if let Some(neighbors) = adjacency.get_mut(&edge.from) {
            if neighbors.insert(edge.to.clone()) {
                if let Some(deg) = in_degree.get_mut(&edge.to) {
                    *deg += 1;
                }
            }
        }
    }

    let mut ready: BinaryHeap<Reverse<String>> = BinaryHeap::new();
    for (node, &deg) in &in_degree {
        if deg == 0 {
            ready.push(Reverse(node.clone()));
        }
    }

    let mut topo_order = Vec::with_capacity(node_set.len());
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

    if topo_order.len() != node_set.len() {
        let cycle_nodes: Vec<String> = in_degree
            .into_iter()
            .filter_map(|(node, deg)| if deg > 0 { Some(node) } else { None })
            .collect();
        return Err(CloudEventsBridgeError::Validation(format!(
            "cycle detected in workflow DAG involving nodes: {}",
            cycle_nodes.join(", ")
        )));
    }

    Ok(topo_order)
}

#[derive(Clone)]
pub struct CloudEventsBridgeStore {
    env: Env<WithoutTls>,
    bridges: Database<'static, Str, SerdeJson<CloudEventsOutboxRecord>>,
    outbox_events: Database<'static, Str, SerdeJson<OutboxEventEntry>>,
    idempotency: Database<'static, Str, Str>,
    degraded_tenants: Database<'static, Str, SerdeJson<bool>>,
}

impl CloudEventsBridgeStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, CloudEventsBridgeError> {
        let dir = path.as_ref();
        fs::create_dir_all(dir)
            .map_err(|e| CloudEventsBridgeError::Storage(format!("create_dir_all failed: {e}")))?;

        let options = EnvOpenOptions::new();
        let mut options = options.read_txn_without_tls();
        options.map_size(64 * 1024 * 1024);
        options.max_dbs(8);

        // SAFETY: `EnvOpenOptions::open` requires that no other process opens the same LMDB
        // environment with incompatible flags. Each store directory is owned exclusively by this
        // process with fixed WithoutTls flags, map size, and max_dbs.
        let env = unsafe {
            options
                .open(dir)
                .map_err(|e| CloudEventsBridgeError::Storage(format!("lmdb open failed: {e}")))?
        };

        let wtxn = env
            .write_txn()
            .map_err(|e| CloudEventsBridgeError::Storage(format!("write_txn failed: {e}")))?;
        let (bridges, outbox_events, idempotency, degraded_tenants) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, CloudEventsBridgeError> {
                let bridges = dbo
                    .create_database(wtxn, Some("granola_cloudevents_outbox_f13"))
                    .map_err(|e| {
                        CloudEventsBridgeError::Storage(format!("create bridges db failed: {e}"))
                    })?;
                let outbox_events =
                    dbo.create_database(wtxn, Some("outbox_events")).map_err(|e| {
                        CloudEventsBridgeError::Storage(format!(
                            "create outbox_events db failed: {e}"
                        ))
                    })?;
                let idempotency =
                    dbo.create_database(wtxn, Some("granola_f13_idempotency")).map_err(|e| {
                        CloudEventsBridgeError::Storage(format!("create idem db failed: {e}"))
                    })?;
                let degraded_tenants =
                    dbo.create_database(wtxn, Some("granola_f13_degraded")).map_err(|e| {
                        CloudEventsBridgeError::Storage(format!("create degraded db failed: {e}"))
                    })?;
                Ok(CommitOrAbort::<_, ()>::Commit((
                    bridges,
                    outbox_events,
                    idempotency,
                    degraded_tenants,
                )))
            })
            .map_err(|e| CloudEventsBridgeError::Storage(format!("create dbs failed: {e}")))?
            .unwrap_commit();

        Ok(Self { env, bridges, outbox_events, idempotency, degraded_tenants })
    }

    pub fn set_tenant_degraded(
        &self,
        tenant_id: &str,
        degraded: bool,
    ) -> Result<(), CloudEventsBridgeError> {
        validate_identifier("tenant_id", tenant_id)?;
        let mut wtxn = self
            .env
            .write_txn()
            .map_err(|e| CloudEventsBridgeError::Storage(format!("write_txn failed: {e}")))?;
        self.degraded_tenants
            .put(&mut wtxn, tenant_id, &degraded)
            .map_err(|e| CloudEventsBridgeError::Storage(format!("put degraded failed: {e}")))?;
        wtxn.commit()
            .map_err(|e| CloudEventsBridgeError::Storage(format!("commit degraded failed: {e}")))?;
        Ok(())
    }

    pub fn is_tenant_degraded(&self, tenant_id: &str) -> Result<bool, CloudEventsBridgeError> {
        validate_identifier("tenant_id", tenant_id)?;
        let rtxn = self
            .env
            .read_txn()
            .map_err(|e| CloudEventsBridgeError::Storage(format!("read_txn failed: {e}")))?;
        let degraded = self
            .degraded_tenants
            .get(&rtxn, tenant_id)
            .map_err(|e| CloudEventsBridgeError::Storage(format!("get degraded failed: {e}")))?
            .unwrap_or(false);
        Ok(degraded)
    }

    pub fn create_bridge(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
        req: CreateBridgeRequest,
    ) -> Result<(CloudEventsOutboxRecord, bool), CloudEventsBridgeError> {
        validate_identifier("tenant_id", tenant_id)?;
        validate_identifier("idempotency_key", idempotency_key)?;
        validate_non_empty("workflow_name", &req.workflow_name)?;
        validate_non_empty("target_topic", &req.target_topic)?;

        let topological_order = validate_dag(&req.nodes, &req.edges)?;

        let idem_key = composite_key(tenant_id, idempotency_key);
        let mut wtxn = self
            .env
            .write_txn()
            .map_err(|e| CloudEventsBridgeError::Storage(format!("write_txn failed: {e}")))?;

        if let Some(existing_id) = self
            .idempotency
            .get(&wtxn, &idem_key)
            .map_err(|e| CloudEventsBridgeError::Storage(format!("idem get failed: {e}")))?
        {
            let existing_key = composite_key(tenant_id, existing_id);
            if let Some(existing) = self
                .bridges
                .get(&wtxn, &existing_key)
                .map_err(|e| CloudEventsBridgeError::Storage(format!("bridge get failed: {e}")))?
            {
                return Ok((existing, false));
            }
        }

        let tenant_degraded = self
            .degraded_tenants
            .get(&wtxn, tenant_id)
            .map_err(|e| CloudEventsBridgeError::Storage(format!("degraded get failed: {e}")))?
            .unwrap_or(false);
        let degraded = req.simulate_degraded || tenant_degraded;

        let id = format!("ceb-{}", Uuid::new_v4());
        let now = now_epoch_ms();
        let cloudevent = build_cloudevent(tenant_id, &id, now);
        let status = if degraded { "degraded".to_string() } else { "active".to_string() };

        let mut record = CloudEventsOutboxRecord {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            idempotency_key: idempotency_key.to_string(),
            version: 1,
            status,
            workflow_name: req.workflow_name,
            target_topic: req.target_topic,
            nodes: req.nodes,
            edges: req.edges,
            topological_order,
            enqueued_count: 0,
            delivered_count: 0,
            degraded_mode: degraded,
            payload_json: req.payload_json,
            cloudevent,
            audit_checksum: String::new(),
            created_at_epoch_ms: now,
            updated_at_epoch_ms: now,
        };
        record.audit_checksum = compute_record_checksum(&record);

        let key = composite_key(tenant_id, &id);
        self.bridges
            .put(&mut wtxn, &key, &record)
            .map_err(|e| CloudEventsBridgeError::Storage(format!("put bridge failed: {e}")))?;
        self.idempotency
            .put(&mut wtxn, &idem_key, &id)
            .map_err(|e| CloudEventsBridgeError::Storage(format!("put idem failed: {e}")))?;
        wtxn.commit()
            .map_err(|e| CloudEventsBridgeError::Storage(format!("commit create failed: {e}")))?;

        Ok((record, true))
    }

    pub fn list_bridges(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<CloudEventsOutboxRecord>, CloudEventsBridgeError> {
        validate_identifier("tenant_id", tenant_id)?;
        let rtxn = self
            .env
            .read_txn()
            .map_err(|e| CloudEventsBridgeError::Storage(format!("read_txn failed: {e}")))?;
        let prefix = tenant_prefix(tenant_id);
        let mut results = Vec::new();
        let iter = self
            .bridges
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| CloudEventsBridgeError::Storage(format!("prefix_iter failed: {e}")))?;
        for entry in iter {
            let (_, val) = entry
                .map_err(|e| CloudEventsBridgeError::Storage(format!("iter entry failed: {e}")))?;
            results.push(val);
        }
        results.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(results)
    }

    pub fn get_bridge(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<CloudEventsOutboxRecord, CloudEventsBridgeError> {
        validate_identifier("tenant_id", tenant_id)?;
        validate_identifier("id", id)?;
        let rtxn = self
            .env
            .read_txn()
            .map_err(|e| CloudEventsBridgeError::Storage(format!("read_txn failed: {e}")))?;
        let key = composite_key(tenant_id, id);
        self.bridges
            .get(&rtxn, &key)
            .map_err(|e| CloudEventsBridgeError::Storage(format!("get bridge failed: {e}")))?
            .ok_or_else(|| CloudEventsBridgeError::NotFound(id.to_string()))
    }

    pub fn update_bridge(
        &self,
        tenant_id: &str,
        id: &str,
        req: UpdateBridgeRequest,
    ) -> Result<CloudEventsOutboxRecord, CloudEventsBridgeError> {
        validate_identifier("tenant_id", tenant_id)?;
        validate_identifier("id", id)?;

        if let Some(ref status) = req.status {
            validate_bridge_status(status)?;
        }
        if let Some(ref topic) = req.target_topic {
            validate_non_empty("target_topic", topic)?;
        }

        let key = composite_key(tenant_id, id);
        let mut wtxn = self
            .env
            .write_txn()
            .map_err(|e| CloudEventsBridgeError::Storage(format!("write_txn failed: {e}")))?;
        let mut record = self
            .bridges
            .get(&wtxn, &key)
            .map_err(|e| CloudEventsBridgeError::Storage(format!("get bridge failed: {e}")))?
            .ok_or_else(|| CloudEventsBridgeError::NotFound(id.to_string()))?;

        if record.version != req.expected_version {
            return Err(CloudEventsBridgeError::VersionConflict {
                expected: req.expected_version,
                actual: record.version,
            });
        }

        if req.nodes.is_some() || req.edges.is_some() {
            let next_nodes = req.nodes.unwrap_or_else(|| record.nodes.clone());
            let next_edges = req.edges.unwrap_or_else(|| record.edges.clone());
            let topo = validate_dag(&next_nodes, &next_edges)?;
            record.nodes = next_nodes;
            record.edges = next_edges;
            record.topological_order = topo;
        }

        if let Some(status) = req.status {
            record.degraded_mode = status == "degraded";
            record.status = status;
        }
        if let Some(target_topic) = req.target_topic {
            record.target_topic = target_topic;
        }
        if let Some(payload_json) = req.payload_json {
            record.payload_json = payload_json;
        }

        let now = now_epoch_ms();
        record.version += 1;
        record.updated_at_epoch_ms = now;
        record.cloudevent = build_cloudevent(tenant_id, id, now);
        record.audit_checksum = compute_record_checksum(&record);

        self.bridges
            .put(&mut wtxn, &key, &record)
            .map_err(|e| CloudEventsBridgeError::Storage(format!("put update failed: {e}")))?;
        wtxn.commit()
            .map_err(|e| CloudEventsBridgeError::Storage(format!("commit update failed: {e}")))?;

        Ok(record)
    }

    pub fn delete_bridge(&self, tenant_id: &str, id: &str) -> Result<(), CloudEventsBridgeError> {
        validate_identifier("tenant_id", tenant_id)?;
        validate_identifier("id", id)?;

        let key = composite_key(tenant_id, id);
        let mut wtxn = self
            .env
            .write_txn()
            .map_err(|e| CloudEventsBridgeError::Storage(format!("write_txn failed: {e}")))?;
        let record = self
            .bridges
            .get(&wtxn, &key)
            .map_err(|e| CloudEventsBridgeError::Storage(format!("get bridge failed: {e}")))?
            .ok_or_else(|| CloudEventsBridgeError::NotFound(id.to_string()))?;

        let idem_key = composite_key(tenant_id, &record.idempotency_key);
        let prefix = tenant_prefix(tenant_id);
        let pending_keys_to_delete: Vec<String> = {
            let iter = self.outbox_events.prefix_iter(&wtxn, &prefix).map_err(|e| {
                CloudEventsBridgeError::Storage(format!("outbox prefix_iter failed: {e}"))
            })?;
            let mut keys = Vec::new();
            for item in iter {
                let (entry_key, entry) = item.map_err(|e| {
                    CloudEventsBridgeError::Storage(format!("outbox iter failed: {e}"))
                })?;
                if entry.bridge_id == id && entry.status == "pending" {
                    keys.push(entry_key.to_string());
                }
            }
            keys
        };

        self.bridges
            .delete(&mut wtxn, &key)
            .map_err(|e| CloudEventsBridgeError::Storage(format!("delete bridge failed: {e}")))?;
        self.idempotency
            .delete(&mut wtxn, &idem_key)
            .map_err(|e| CloudEventsBridgeError::Storage(format!("delete idem failed: {e}")))?;
        for outbox_key in pending_keys_to_delete {
            self.outbox_events.delete(&mut wtxn, &outbox_key).map_err(|e| {
                CloudEventsBridgeError::Storage(format!("delete outbox entry failed: {e}"))
            })?;
        }

        wtxn.commit()
            .map_err(|e| CloudEventsBridgeError::Storage(format!("commit delete failed: {e}")))?;
        Ok(())
    }

    pub fn enqueue_event(
        &self,
        tenant_id: &str,
        id: &str,
        req: EnqueueEventRequest,
    ) -> Result<OutboxEventEntry, CloudEventsBridgeError> {
        validate_identifier("tenant_id", tenant_id)?;
        validate_identifier("id", id)?;
        validate_non_empty("event_type", &req.event_type)?;

        let bridge_key = composite_key(tenant_id, id);
        let mut wtxn = self
            .env
            .write_txn()
            .map_err(|e| CloudEventsBridgeError::Storage(format!("write_txn failed: {e}")))?;
        let mut record = self
            .bridges
            .get(&wtxn, &bridge_key)
            .map_err(|e| CloudEventsBridgeError::Storage(format!("get bridge failed: {e}")))?
            .ok_or_else(|| CloudEventsBridgeError::NotFound(id.to_string()))?;

        let now = now_epoch_ms();
        let event_id = format!("outbox-{}", Uuid::new_v4());
        let mut entry = OutboxEventEntry {
            event_id: event_id.clone(),
            tenant_id: tenant_id.to_string(),
            bridge_id: id.to_string(),
            event_type: req.event_type,
            payload: req.payload,
            status: "pending".to_string(),
            attempts: 0,
            checksum_sha256: String::new(),
            enqueued_at_epoch_ms: now,
            delivered_at_epoch_ms: None,
        };
        entry.checksum_sha256 = compute_outbox_checksum(&entry);

        let outbox_key = composite_key(tenant_id, &event_id);
        self.outbox_events
            .put(&mut wtxn, &outbox_key, &entry)
            .map_err(|e| CloudEventsBridgeError::Storage(format!("put outbox failed: {e}")))?;

        record.enqueued_count += 1;
        record.version += 1;
        record.updated_at_epoch_ms = now;
        record.cloudevent = build_cloudevent(tenant_id, id, now);
        record.audit_checksum = compute_record_checksum(&record);

        self.bridges
            .put(&mut wtxn, &bridge_key, &record)
            .map_err(|e| CloudEventsBridgeError::Storage(format!("put bridge failed: {e}")))?;
        wtxn.commit()
            .map_err(|e| CloudEventsBridgeError::Storage(format!("commit enqueue failed: {e}")))?;

        Ok(entry)
    }

    pub fn poll_outbox(
        &self,
        tenant_id: &str,
        req: PollOutboxRequest,
    ) -> Result<PollOutboxResult, CloudEventsBridgeError> {
        validate_identifier("tenant_id", tenant_id)?;
        let limit = req.limit.unwrap_or(50);
        if limit == 0 || limit > 1000 {
            return Err(CloudEventsBridgeError::Validation(
                "poll limit must be between 1 and 1000".to_string(),
            ));
        }
        let simulate_failure = req.simulate_failure.unwrap_or(false);

        let mut wtxn = self
            .env
            .write_txn()
            .map_err(|e| CloudEventsBridgeError::Storage(format!("write_txn failed: {e}")))?;
        let tenant_degraded = self
            .degraded_tenants
            .get(&wtxn, tenant_id)
            .map_err(|e| CloudEventsBridgeError::Storage(format!("degraded get failed: {e}")))?
            .unwrap_or(false);

        if tenant_degraded && !simulate_failure {
            return Ok(PollOutboxResult {
                processed_count: 0,
                delivered_count: 0,
                failed_count: 0,
                dead_letter_count: 0,
                degraded_fallback: true,
                entries: Vec::new(),
            });
        }

        let prefix = tenant_prefix(tenant_id);
        let mut pending: Vec<(String, OutboxEventEntry)> = {
            let iter = self.outbox_events.prefix_iter(&wtxn, &prefix).map_err(|e| {
                CloudEventsBridgeError::Storage(format!("outbox prefix_iter failed: {e}"))
            })?;
            let mut items = Vec::new();
            for item in iter {
                let (k, v) = item.map_err(|e| {
                    CloudEventsBridgeError::Storage(format!("outbox iter failed: {e}"))
                })?;
                if v.status == "pending" {
                    items.push((k.to_string(), v));
                }
            }
            items
        };

        pending.sort_by(|a, b| {
            a.1.enqueued_at_epoch_ms
                .cmp(&b.1.enqueued_at_epoch_ms)
                .then_with(|| a.1.event_id.cmp(&b.1.event_id))
        });
        pending.truncate(limit);

        let now = now_epoch_ms();
        let mut delivered_count = 0usize;
        let mut failed_count = 0usize;
        let mut dead_letter_count = 0usize;
        let mut delivered_by_bridge: BTreeMap<String, u64> = BTreeMap::new();
        let mut processed_entries = Vec::with_capacity(pending.len());

        for (outbox_key, mut entry) in pending {
            entry.attempts += 1;
            if simulate_failure {
                if entry.attempts >= MAX_OUTBOX_ATTEMPTS {
                    entry.status = "dead_letter".to_string();
                    dead_letter_count += 1;
                } else {
                    failed_count += 1;
                }
            } else {
                entry.status = "delivered".to_string();
                entry.delivered_at_epoch_ms = Some(now);
                delivered_count += 1;
                *delivered_by_bridge.entry(entry.bridge_id.clone()).or_insert(0) += 1;
            }
            entry.checksum_sha256 = compute_outbox_checksum(&entry);
            self.outbox_events
                .put(&mut wtxn, &outbox_key, &entry)
                .map_err(|e| CloudEventsBridgeError::Storage(format!("put outbox failed: {e}")))?;
            processed_entries.push(entry);
        }

        for (bridge_id, delta) in delivered_by_bridge {
            let bridge_key = composite_key(tenant_id, &bridge_id);
            if let Some(mut record) = self
                .bridges
                .get(&wtxn, &bridge_key)
                .map_err(|e| CloudEventsBridgeError::Storage(format!("get bridge failed: {e}")))?
            {
                record.delivered_count += delta;
                record.version += 1;
                record.updated_at_epoch_ms = now;
                record.cloudevent = build_cloudevent(tenant_id, &bridge_id, now);
                record.audit_checksum = compute_record_checksum(&record);
                self.bridges.put(&mut wtxn, &bridge_key, &record).map_err(|e| {
                    CloudEventsBridgeError::Storage(format!("put bridge failed: {e}"))
                })?;
            }
        }

        wtxn.commit()
            .map_err(|e| CloudEventsBridgeError::Storage(format!("commit poll failed: {e}")))?;

        Ok(PollOutboxResult {
            processed_count: processed_entries.len(),
            delivered_count,
            failed_count,
            dead_letter_count,
            degraded_fallback: tenant_degraded,
            entries: processed_entries,
        })
    }

    pub fn list_outbox(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<OutboxEventEntry>, CloudEventsBridgeError> {
        validate_identifier("tenant_id", tenant_id)?;
        let rtxn = self
            .env
            .read_txn()
            .map_err(|e| CloudEventsBridgeError::Storage(format!("read_txn failed: {e}")))?;
        let prefix = tenant_prefix(tenant_id);
        let mut results = Vec::new();
        let iter = self.outbox_events.prefix_iter(&rtxn, &prefix).map_err(|e| {
            CloudEventsBridgeError::Storage(format!("outbox prefix_iter failed: {e}"))
        })?;
        for item in iter {
            let (_, val) = item
                .map_err(|e| CloudEventsBridgeError::Storage(format!("outbox iter failed: {e}")))?;
            results.push(val);
        }
        results.sort_by(|a, b| {
            a.enqueued_at_epoch_ms
                .cmp(&b.enqueued_at_epoch_ms)
                .then_with(|| a.event_id.cmp(&b.event_id))
        });
        Ok(results)
    }
}

fn composite_key(tenant_id: &str, suffix: &str) -> String {
    format!("{tenant_id}\0{suffix}")
}

fn tenant_prefix(tenant_id: &str) -> String {
    format!("{tenant_id}\0")
}

fn validate_non_empty(field: &str, value: &str) -> Result<(), CloudEventsBridgeError> {
    if value.trim().is_empty() {
        return Err(CloudEventsBridgeError::Validation(format!("{field} must not be empty")));
    }
    Ok(())
}

fn validate_identifier(field: &str, value: &str) -> Result<(), CloudEventsBridgeError> {
    validate_non_empty(field, value)?;
    if value.contains('\0') {
        return Err(CloudEventsBridgeError::Validation(format!(
            "{field} must not contain NUL bytes"
        )));
    }
    Ok(())
}

fn validate_bridge_status(status: &str) -> Result<(), CloudEventsBridgeError> {
    match status {
        "active" | "paused" | "degraded" => Ok(()),
        _ => Err(CloudEventsBridgeError::Validation(format!(
            "invalid bridge status '{status}': expected one of active, paused, degraded"
        ))),
    }
}

fn build_cloudevent(tenant_id: &str, bridge_id: &str, now: u64) -> CloudEventEnvelope {
    CloudEventEnvelope {
        specversion: "1.0".to_string(),
        id: format!("evt-{}", Uuid::new_v4()),
        source: CLOUDEVENT_SOURCE.to_string(),
        event_type: EVENT_TYPE_F13.to_string(),
        subject: format!("{tenant_id}/{bridge_id}"),
        dataschema: CONTRACT_SCHEMA_VERSION.to_string(),
        time_epoch_ms: now,
        datacontenttype: "application/json".to_string(),
    }
}

fn now_epoch_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

fn sha256_hex(input: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input);
    hex::encode(hasher.finalize())
}

fn compute_record_checksum(record: &CloudEventsOutboxRecord) -> String {
    let canonical = serde_json::json!({
        "schema": CONTRACT_SCHEMA_VERSION,
        "id": record.id,
        "tenant_id": record.tenant_id,
        "idempotency_key": record.idempotency_key,
        "version": record.version,
        "status": record.status,
        "workflow_name": record.workflow_name,
        "target_topic": record.target_topic,
        "nodes": record.nodes,
        "edges": record.edges,
        "topological_order": record.topological_order,
        "enqueued_count": record.enqueued_count,
        "delivered_count": record.delivered_count,
        "degraded_mode": record.degraded_mode,
        "payload_json": record.payload_json,
        "cloudevent_id": record.cloudevent.id,
        "updated_at_epoch_ms": record.updated_at_epoch_ms,
    });
    let bytes = serde_json::to_vec(&canonical).unwrap_or_default();
    sha256_hex(&bytes)
}

fn compute_outbox_checksum(entry: &OutboxEventEntry) -> String {
    let canonical = serde_json::json!({
        "schema": CONTRACT_SCHEMA_VERSION,
        "event_id": entry.event_id,
        "tenant_id": entry.tenant_id,
        "bridge_id": entry.bridge_id,
        "event_type": entry.event_type,
        "payload": entry.payload,
        "status": entry.status,
        "attempts": entry.attempts,
        "enqueued_at_epoch_ms": entry.enqueued_at_epoch_ms,
        "delivered_at_epoch_ms": entry.delivered_at_epoch_ms,
    });
    let bytes = serde_json::to_vec(&canonical).unwrap_or_default();
    sha256_hex(&bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tempfile::tempdir;

    fn sample_create_request(simulate_degraded: bool) -> CreateBridgeRequest {
        CreateBridgeRequest {
            workflow_name: "meeting-notes-pipeline".to_string(),
            target_topic: "granola.workflows.events".to_string(),
            nodes: vec![
                "ingest".to_string(),
                "summarize".to_string(),
                "index".to_string(),
                "notify".to_string(),
            ],
            edges: vec![
                WorkflowEdge { from: "ingest".to_string(), to: "summarize".to_string() },
                WorkflowEdge { from: "ingest".to_string(), to: "index".to_string() },
                WorkflowEdge { from: "summarize".to_string(), to: "notify".to_string() },
                WorkflowEdge { from: "index".to_string(), to: "notify".to_string() },
            ],
            payload_json: json!({ "priority": "high" }),
            simulate_degraded,
        }
    }

    #[test]
    fn test_crud_lifecycle_and_cloudevent_envelope() {
        let dir = tempdir().expect("tempdir");
        let store = CloudEventsBridgeStore::open(dir.path()).expect("open store");

        let (created, is_new) = store
            .create_bridge("tenant-a", "idem-crud-1", sample_create_request(false))
            .expect("create");
        assert!(is_new);
        assert_eq!(created.version, 1);
        assert_eq!(created.status, "active");
        assert!(!created.degraded_mode);
        assert_eq!(created.cloudevent.specversion, "1.0");
        assert_eq!(created.cloudevent.source, CLOUDEVENT_SOURCE);
        assert_eq!(created.cloudevent.event_type, EVENT_TYPE_F13);
        assert_eq!(created.cloudevent.dataschema, CONTRACT_SCHEMA_VERSION);
        assert_eq!(created.audit_checksum.len(), 64);

        let fetched = store.get_bridge("tenant-a", &created.id).expect("get");
        assert_eq!(fetched, created);

        let listed = store.list_bridges("tenant-a").expect("list");
        assert_eq!(listed.len(), 1);

        let updated = store
            .update_bridge(
                "tenant-a",
                &created.id,
                UpdateBridgeRequest {
                    expected_version: 1,
                    status: Some("paused".to_string()),
                    target_topic: Some("granola.workflows.paused".to_string()),
                    nodes: None,
                    edges: None,
                    payload_json: Some(json!({ "priority": "low" })),
                },
            )
            .expect("update");
        assert_eq!(updated.version, 2);
        assert_eq!(updated.status, "paused");
        assert_eq!(updated.target_topic, "granola.workflows.paused");
        assert_ne!(updated.audit_checksum, created.audit_checksum);

        store.delete_bridge("tenant-a", &created.id).expect("delete");
        assert!(matches!(
            store.get_bridge("tenant-a", &created.id),
            Err(CloudEventsBridgeError::NotFound(_))
        ));
    }

    #[test]
    fn test_idempotency_replay_deduplication() {
        let dir = tempdir().expect("tempdir");
        let store = CloudEventsBridgeStore::open(dir.path()).expect("open store");

        let (first, created_first) = store
            .create_bridge("tenant-a", "idem-dup-1", sample_create_request(false))
            .expect("first create");
        let (second, created_second) = store
            .create_bridge("tenant-a", "idem-dup-1", sample_create_request(false))
            .expect("second create");

        assert!(created_first);
        assert!(!created_second);
        assert_eq!(first.id, second.id);
        assert_eq!(first.audit_checksum, second.audit_checksum);
        assert_eq!(store.list_bridges("tenant-a").expect("list").len(), 1);
    }

    #[test]
    fn test_tenant_idor_isolation() {
        let dir = tempdir().expect("tempdir");
        let store = CloudEventsBridgeStore::open(dir.path()).expect("open store");

        let (bridge_a, _) = store
            .create_bridge("tenant-a", "idem-iso-1", sample_create_request(false))
            .expect("create a");
        store
            .enqueue_event(
                "tenant-a",
                &bridge_a.id,
                EnqueueEventRequest {
                    event_type: EVENT_TYPE_F13.to_string(),
                    payload: json!({ "doc": 42 }),
                },
            )
            .expect("enqueue a");

        assert!(matches!(
            store.get_bridge("tenant-b", &bridge_a.id),
            Err(CloudEventsBridgeError::NotFound(_))
        ));
        assert!(store.list_bridges("tenant-b").expect("list b").is_empty());
        assert!(store.list_outbox("tenant-b").expect("list outbox b").is_empty());
        assert!(matches!(
            store.update_bridge(
                "tenant-b",
                &bridge_a.id,
                UpdateBridgeRequest {
                    expected_version: 2,
                    status: Some("paused".to_string()),
                    target_topic: None,
                    nodes: None,
                    edges: None,
                    payload_json: None,
                },
            ),
            Err(CloudEventsBridgeError::NotFound(_))
        ));
        assert!(matches!(
            store.delete_bridge("tenant-b", &bridge_a.id),
            Err(CloudEventsBridgeError::NotFound(_))
        ));
        assert!(matches!(
            store.enqueue_event(
                "tenant-b",
                &bridge_a.id,
                EnqueueEventRequest { event_type: EVENT_TYPE_F13.to_string(), payload: json!({}) },
            ),
            Err(CloudEventsBridgeError::NotFound(_))
        ));

        let poll_b = store.poll_outbox("tenant-b", PollOutboxRequest::default()).expect("poll b");
        assert_eq!(poll_b.processed_count, 0);
        assert_eq!(store.list_outbox("tenant-a").expect("list outbox a").len(), 1);
    }

    #[test]
    fn test_optimistic_lock_version_conflict() {
        let dir = tempdir().expect("tempdir");
        let store = CloudEventsBridgeStore::open(dir.path()).expect("open store");

        let (bridge, _) = store
            .create_bridge("tenant-a", "idem-lock-1", sample_create_request(false))
            .expect("create");
        let err = store
            .update_bridge(
                "tenant-a",
                &bridge.id,
                UpdateBridgeRequest {
                    expected_version: 99,
                    status: Some("paused".to_string()),
                    target_topic: None,
                    nodes: None,
                    edges: None,
                    payload_json: None,
                },
            )
            .expect_err("expected version conflict");

        assert!(matches!(err, CloudEventsBridgeError::VersionConflict { expected: 99, actual: 1 }));
    }

    #[test]
    fn test_kahn_dag_valid_topological_order() {
        let nodes = vec![
            "ingest".to_string(),
            "summarize".to_string(),
            "index".to_string(),
            "notify".to_string(),
        ];
        let edges = vec![
            WorkflowEdge { from: "ingest".to_string(), to: "summarize".to_string() },
            WorkflowEdge { from: "ingest".to_string(), to: "index".to_string() },
            WorkflowEdge { from: "summarize".to_string(), to: "notify".to_string() },
            WorkflowEdge { from: "index".to_string(), to: "notify".to_string() },
        ];

        let order = validate_dag(&nodes, &edges).expect("valid dag");
        assert_eq!(
            order,
            vec![
                "ingest".to_string(),
                "index".to_string(),
                "summarize".to_string(),
                "notify".to_string(),
            ]
        );
    }

    #[test]
    fn test_kahn_dag_cycle_detection_rejected() {
        let nodes = vec!["a".to_string(), "b".to_string(), "c".to_string()];
        let edges = vec![
            WorkflowEdge { from: "a".to_string(), to: "b".to_string() },
            WorkflowEdge { from: "b".to_string(), to: "c".to_string() },
            WorkflowEdge { from: "c".to_string(), to: "a".to_string() },
        ];

        let err = validate_dag(&nodes, &edges).expect_err("cycle must fail");
        match err {
            CloudEventsBridgeError::Validation(msg) => {
                assert!(msg.contains("cycle detected"), "unexpected msg: {msg}");
            }
            other => panic!("expected Validation error, got {other:?}"),
        }

        let self_loop = validate_dag(
            &["solo".to_string()],
            &[WorkflowEdge { from: "solo".to_string(), to: "solo".to_string() }],
        )
        .expect_err("self-loop must fail");
        assert!(
            matches!(self_loop, CloudEventsBridgeError::Validation(m) if m.contains("cycle detected"))
        );

        let dir = tempdir().expect("tempdir");
        let store = CloudEventsBridgeStore::open(dir.path()).expect("open store");
        let cyclic_req = CreateBridgeRequest {
            workflow_name: "cyclic-wf".to_string(),
            target_topic: "granola.cyclic".to_string(),
            nodes,
            edges,
            payload_json: json!({}),
            simulate_degraded: false,
        };
        let create_err = store
            .create_bridge("tenant-a", "idem-cycle", cyclic_req)
            .expect_err("cyclic bridge creation must fail");
        assert!(
            matches!(create_err, CloudEventsBridgeError::Validation(m) if m.contains("cycle detected"))
        );
    }

    #[test]
    fn test_dag_validation_negative_cases() {
        assert!(matches!(validate_dag(&[], &[]), Err(CloudEventsBridgeError::Validation(_))));
        assert!(matches!(
            validate_dag(&["a".to_string(), "a".to_string()], &[]),
            Err(CloudEventsBridgeError::Validation(_))
        ));
        assert!(matches!(
            validate_dag(
                &["a".to_string()],
                &[WorkflowEdge { from: "a".to_string(), to: "missing".to_string() }],
            ),
            Err(CloudEventsBridgeError::Validation(_))
        ));
    }

    #[test]
    fn test_enqueue_and_poll_outbox_delivery() {
        let dir = tempdir().expect("tempdir");
        let store = CloudEventsBridgeStore::open(dir.path()).expect("open store");

        let (bridge, _) = store
            .create_bridge("tenant-a", "idem-outbox-1", sample_create_request(false))
            .expect("create");

        let e1 = store
            .enqueue_event(
                "tenant-a",
                &bridge.id,
                EnqueueEventRequest {
                    event_type: EVENT_TYPE_F13.to_string(),
                    payload: json!({ "seq": 1 }),
                },
            )
            .expect("enqueue 1");
        let e2 = store
            .enqueue_event(
                "tenant-a",
                &bridge.id,
                EnqueueEventRequest {
                    event_type: EVENT_TYPE_F13.to_string(),
                    payload: json!({ "seq": 2 }),
                },
            )
            .expect("enqueue 2");

        assert_eq!(e1.status, "pending");
        assert_eq!(e1.attempts, 0);
        assert_eq!(e1.checksum_sha256.len(), 64);
        assert!(e1.delivered_at_epoch_ms.is_none());
        assert_ne!(e1.event_id, e2.event_id);

        let before_poll = store.get_bridge("tenant-a", &bridge.id).expect("get before poll");
        assert_eq!(before_poll.enqueued_count, 2);
        assert_eq!(before_poll.delivered_count, 0);

        let poll_res = store
            .poll_outbox(
                "tenant-a",
                PollOutboxRequest { limit: Some(10), simulate_failure: Some(false) },
            )
            .expect("poll");
        assert_eq!(poll_res.processed_count, 2);
        assert_eq!(poll_res.delivered_count, 2);
        assert_eq!(poll_res.failed_count, 0);
        assert_eq!(poll_res.dead_letter_count, 0);
        assert!(!poll_res.degraded_fallback);
        assert!(poll_res
            .entries
            .iter()
            .all(|e| e.status == "delivered" && e.delivered_at_epoch_ms.is_some()));

        let after_poll = store.get_bridge("tenant-a", &bridge.id).expect("get after poll");
        assert_eq!(after_poll.delivered_count, 2);
    }

    #[test]
    fn test_poll_outbox_dlq_after_three_failures() {
        let dir = tempdir().expect("tempdir");
        let store = CloudEventsBridgeStore::open(dir.path()).expect("open store");

        let (bridge, _) = store
            .create_bridge("tenant-a", "idem-dlq-1", sample_create_request(false))
            .expect("create");
        let entry = store
            .enqueue_event(
                "tenant-a",
                &bridge.id,
                EnqueueEventRequest {
                    event_type: EVENT_TYPE_F13.to_string(),
                    payload: json!({ "poison": true }),
                },
            )
            .expect("enqueue");

        let fail_req = PollOutboxRequest { limit: Some(10), simulate_failure: Some(true) };

        let r1 = store.poll_outbox("tenant-a", fail_req.clone()).expect("attempt 1");
        assert_eq!(r1.failed_count, 1);
        assert_eq!(r1.dead_letter_count, 0);
        assert_eq!(r1.entries[0].status, "pending");
        assert_eq!(r1.entries[0].attempts, 1);

        let r2 = store.poll_outbox("tenant-a", fail_req.clone()).expect("attempt 2");
        assert_eq!(r2.failed_count, 1);
        assert_eq!(r2.dead_letter_count, 0);
        assert_eq!(r2.entries[0].status, "pending");
        assert_eq!(r2.entries[0].attempts, 2);

        let r3 = store.poll_outbox("tenant-a", fail_req.clone()).expect("attempt 3");
        assert_eq!(r3.failed_count, 0);
        assert_eq!(r3.dead_letter_count, 1);
        assert_eq!(r3.entries[0].event_id, entry.event_id);
        assert_eq!(r3.entries[0].status, "dead_letter");
        assert_eq!(r3.entries[0].attempts, MAX_OUTBOX_ATTEMPTS);

        let r4 = store.poll_outbox("tenant-a", PollOutboxRequest::default()).expect("attempt 4");
        assert_eq!(r4.processed_count, 0);

        let all = store.list_outbox("tenant-a").expect("list outbox");
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].status, "dead_letter");
    }

    #[test]
    fn test_cascading_delete_without_resurrection() {
        let dir = tempdir().expect("tempdir");
        let store = CloudEventsBridgeStore::open(dir.path()).expect("open store");

        let (bridge, _) = store
            .create_bridge("tenant-a", "idem-del-1", sample_create_request(false))
            .expect("create");
        store
            .enqueue_event(
                "tenant-a",
                &bridge.id,
                EnqueueEventRequest {
                    event_type: EVENT_TYPE_F13.to_string(),
                    payload: json!({ "n": 1 }),
                },
            )
            .expect("enqueue 1");
        store
            .enqueue_event(
                "tenant-a",
                &bridge.id,
                EnqueueEventRequest {
                    event_type: EVENT_TYPE_F13.to_string(),
                    payload: json!({ "n": 2 }),
                },
            )
            .expect("enqueue 2");
        assert_eq!(store.list_outbox("tenant-a").expect("outbox before delete").len(), 2);

        store.delete_bridge("tenant-a", &bridge.id).expect("delete");
        assert!(matches!(
            store.get_bridge("tenant-a", &bridge.id),
            Err(CloudEventsBridgeError::NotFound(_))
        ));
        assert!(store.list_outbox("tenant-a").expect("outbox after delete").is_empty());

        let (recreated, is_new) = store
            .create_bridge("tenant-a", "idem-del-1", sample_create_request(false))
            .expect("recreate with same idempotency key");
        assert!(is_new);
        assert_ne!(recreated.id, bridge.id);
    }

    #[test]
    fn test_degraded_mode_ses2_fallback() {
        let dir = tempdir().expect("tempdir");
        let store = CloudEventsBridgeStore::open(dir.path()).expect("open store");

        let (sim_bridge, _) = store
            .create_bridge("tenant-a", "idem-deg-1", sample_create_request(true))
            .expect("create degraded");
        assert!(sim_bridge.degraded_mode);
        assert_eq!(sim_bridge.status, "degraded");

        store.set_tenant_degraded("tenant-b", true).expect("enable tenant degraded");
        assert!(store.is_tenant_degraded("tenant-b").expect("check degraded"));

        let (tenant_deg_bridge, _) = store
            .create_bridge("tenant-b", "idem-deg-2", sample_create_request(false))
            .expect("create under tenant degraded");
        assert!(tenant_deg_bridge.degraded_mode);
        assert_eq!(tenant_deg_bridge.status, "degraded");

        store
            .enqueue_event(
                "tenant-b",
                &tenant_deg_bridge.id,
                EnqueueEventRequest {
                    event_type: EVENT_TYPE_F13.to_string(),
                    payload: json!({ "buffered": true }),
                },
            )
            .expect("enqueue while degraded");

        let deferred = store
            .poll_outbox("tenant-b", PollOutboxRequest::default())
            .expect("poll while degraded");
        assert!(deferred.degraded_fallback);
        assert_eq!(deferred.processed_count, 0);
        assert_eq!(
            store.list_outbox("tenant-b").expect("outbox still pending")[0].status,
            "pending"
        );

        store.set_tenant_degraded("tenant-b", false).expect("disable tenant degraded");
        let recovered = store
            .poll_outbox("tenant-b", PollOutboxRequest::default())
            .expect("poll after recovery");
        assert!(!recovered.degraded_fallback);
        assert_eq!(recovered.delivered_count, 1);
    }

    #[test]
    fn test_update_bridge_dag_and_status_validation() {
        let dir = tempdir().expect("tempdir");
        let store = CloudEventsBridgeStore::open(dir.path()).expect("open store");

        let (bridge, _) = store
            .create_bridge("tenant-a", "idem-upd-dag", sample_create_request(false))
            .expect("create");

        let bad_status = store.update_bridge(
            "tenant-a",
            &bridge.id,
            UpdateBridgeRequest {
                expected_version: 1,
                status: Some("unknown".to_string()),
                target_topic: None,
                nodes: None,
                edges: None,
                payload_json: None,
            },
        );
        assert!(matches!(bad_status, Err(CloudEventsBridgeError::Validation(_))));

        let cyclic_update = store.update_bridge(
            "tenant-a",
            &bridge.id,
            UpdateBridgeRequest {
                expected_version: 1,
                status: None,
                target_topic: None,
                nodes: Some(vec!["x".to_string(), "y".to_string()]),
                edges: Some(vec![
                    WorkflowEdge { from: "x".to_string(), to: "y".to_string() },
                    WorkflowEdge { from: "y".to_string(), to: "x".to_string() },
                ]),
                payload_json: None,
            },
        );
        assert!(matches!(cyclic_update, Err(CloudEventsBridgeError::Validation(_))));

        let valid_update = store
            .update_bridge(
                "tenant-a",
                &bridge.id,
                UpdateBridgeRequest {
                    expected_version: 1,
                    status: Some("degraded".to_string()),
                    target_topic: None,
                    nodes: Some(vec!["step1".to_string(), "step2".to_string()]),
                    edges: Some(vec![WorkflowEdge {
                        from: "step1".to_string(),
                        to: "step2".to_string(),
                    }]),
                    payload_json: None,
                },
            )
            .expect("valid dag update");
        assert_eq!(valid_update.version, 2);
        assert!(valid_update.degraded_mode);
        assert_eq!(valid_update.topological_order, vec!["step1".to_string(), "step2".to_string()]);
    }
}
