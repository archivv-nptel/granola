//! R24-F01: Distributed Raft Sharding & Replicas (`OWN-07`, `contracts.search.hybrid.http.v1`).
//!
//! Provides:
//! - Deterministic Raft shard placement, replica quorum validation, and monotonic term/commit
//!   state-machine transitions persisted in ACID LMDB (`heed 0.23.0`).
//! - Bounded-complexity DAG validation for shard rebalancing steps (rejects cycles and excess depth).
//! - Tenant-isolated `(tenant_id, idempotency_key)` deduplication and SHA-256 `audit_checksum`.
//! - `[SES-2]` deterministic offline fallback envelope when internal node pools degrade.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use heed::types::{SerdeJson, Str};
use heed::{CommitOrAbort, Database, Env, EnvOpenOptions, WithoutTls};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub const MAX_SHARDS_PER_CLUSTER: u32 = 256;
pub const MAX_REBALANCE_DAG_STEPS: usize = 64;

#[derive(Debug, Error)]
pub enum RaftShardingError {
    #[error("storage error: {0}")]
    Storage(String),
    #[error("validation error: {0}")]
    Validation(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("quorum error: {0}")]
    Quorum(String),
}

impl From<heed::Error> for RaftShardingError {
    fn from(err: heed::Error) -> Self {
        Self::Storage(err.to_string())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RebalanceStep {
    pub step_id: String,
    pub shard_id: u32,
    pub from_node: String,
    pub to_node: String,
    #[serde(default)]
    pub depends_on: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ShardAssignment {
    pub shard_id: u32,
    pub leader_node: String,
    pub replica_nodes: Vec<String>,
    pub term: u64,
    pub commit_index: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RaftClusterRequest {
    pub cluster_name: String,
    pub shard_count: u32,
    pub replication_factor: u32,
    pub nodes: Vec<String>,
    #[serde(default)]
    pub rebalance_dag: Vec<RebalanceStep>,
    #[serde(default)]
    pub simulate_pool_degraded: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RaftStateRecord {
    pub id: String,
    pub tenant_id: String,
    pub idempotency_key: Option<String>,
    pub status: String,
    pub term: u64,
    pub commit_index: u64,
    pub quorum_size: u32,
    pub assignments: Vec<ShardAssignment>,
    pub payload_json: serde_json::Value,
    pub audit_checksum: String,
    pub degraded_fallback_used: bool,
    pub correlation_id: String,
    pub created_at_epoch: u64,
    pub updated_at_epoch: u64,
}

/// ACID LMDB-backed repository for `granola_core_f01_state_f01`.
#[derive(Clone)]
pub struct RaftShardingStore {
    env: Env<WithoutTls>,
    states: Database<'static, Str, SerdeJson<RaftStateRecord>>,
    idempotency: Database<'static, Str, SerdeJson<String>>,
}

impl RaftShardingStore {
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self, RaftShardingError> {
        std::fs::create_dir_all(path.as_ref())
            .map_err(|e| RaftShardingError::Storage(e.to_string()))?;
        let options = EnvOpenOptions::new();
        let mut options = options.read_txn_without_tls();
        options.map_size(64 * 1024 * 1024);
        options.max_dbs(8);
        let env = unsafe {
            options.open(path.as_ref()).map_err(|e| RaftShardingError::Storage(e.to_string()))?
        };
        let wtxn = env.write_txn()?;
        let (states, idempotency) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, RaftShardingError> {
                let states = dbo.create_database(wtxn, Some("granola_core_f01_state_f01"))?;
                let idempotency =
                    dbo.create_database(wtxn, Some("granola_core_f01_idempotency"))?;
                Ok(CommitOrAbort::<_, ()>::Commit((states, idempotency)))
            })?
            .unwrap_commit();

        Ok(Self { env, states, idempotency })
    }

    fn state_key(tenant_id: &str, id: &str) -> String {
        format!("{tenant_id}\0{id}")
    }

    fn idemp_key(tenant_id: &str, key: &str) -> String {
        format!("{tenant_id}\0{key}")
    }

    fn compute_checksum(
        tenant_id: &str,
        id: &str,
        status: &str,
        term: u64,
        commit_index: u64,
        payload_json: &serde_json::Value,
    ) -> String {
        let canonical = serde_json::to_string(payload_json).unwrap_or_default();
        let mut hasher = Sha256::new();
        hasher.update(b"granola:f01:v1:");
        hasher.update(tenant_id.as_bytes());
        hasher.update(b":");
        hasher.update(id.as_bytes());
        hasher.update(b":");
        hasher.update(status.as_bytes());
        hasher.update(b":");
        hasher.update(term.to_be_bytes());
        hasher.update(commit_index.to_be_bytes());
        hasher.update(canonical.as_bytes());
        hex::encode(hasher.finalize())
    }

    /// Validates that a shard rebalance DAG is bounded, references valid nodes/shards, and is acyclic.
    pub fn validate_rebalance_dag(
        steps: &[RebalanceStep],
        shard_count: u32,
        nodes: &BTreeSet<String>,
    ) -> Result<Vec<String>, RaftShardingError> {
        if steps.len() > MAX_REBALANCE_DAG_STEPS {
            return Err(RaftShardingError::Validation(format!(
                "rebalance_dag exceeds max bounded steps ({MAX_REBALANCE_DAG_STEPS})"
            )));
        }
        let mut by_id: BTreeMap<&str, &RebalanceStep> = BTreeMap::new();
        for step in steps {
            if step.step_id.trim().is_empty() {
                return Err(RaftShardingError::Validation(
                    "rebalance step_id must be non-empty".to_string(),
                ));
            }
            if step.shard_id >= shard_count {
                return Err(RaftShardingError::Validation(format!(
                    "rebalance step {} references out-of-range shard {}",
                    step.step_id, step.shard_id
                )));
            }
            if !nodes.contains(&step.from_node) || !nodes.contains(&step.to_node) {
                return Err(RaftShardingError::Validation(format!(
                    "rebalance step {} references unknown cluster node",
                    step.step_id
                )));
            }
            if by_id.insert(step.step_id.as_str(), step).is_some() {
                return Err(RaftShardingError::Validation(format!(
                    "duplicate rebalance step_id: {}",
                    step.step_id
                )));
            }
        }

        // Kahn topological sort to reject any cycle deterministically
        let mut indegree: BTreeMap<&str, usize> = BTreeMap::new();
        let mut dependents: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for (&id, step) in &by_id {
            indegree.entry(id).or_insert(0);
            for dep in &step.depends_on {
                if !by_id.contains_key(dep.as_str()) {
                    return Err(RaftShardingError::Validation(format!(
                        "rebalance step {id} depends on unknown step {dep}"
                    )));
                }
                *indegree.entry(id).or_insert(0) += 1;
                dependents.entry(dep.as_str()).or_default().push(id);
            }
        }

        let mut ready: BTreeSet<&str> = indegree
            .iter()
            .filter_map(|(&id, &deg)| if deg == 0 { Some(id) } else { None })
            .collect();
        let mut order = Vec::with_capacity(steps.len());
        while let Some(next) = ready.pop_first() {
            order.push(next.to_string());
            if let Some(children) = dependents.get(next) {
                for &child in children {
                    if let Some(deg) = indegree.get_mut(child) {
                        *deg -= 1;
                        if *deg == 0 {
                            ready.insert(child);
                        }
                    }
                }
            }
        }

        if order.len() != steps.len() {
            return Err(RaftShardingError::Validation(
                "rebalance_dag contains a dependency cycle".to_string(),
            ));
        }
        Ok(order)
    }

    /// Plans and commits a tenant-isolated Raft sharding & replica placement state transition.
    pub fn execute_plan(
        &self,
        tenant_id: &str,
        req: &RaftClusterRequest,
        idempotency_key: Option<&str>,
    ) -> Result<(RaftStateRecord, bool), RaftShardingError> {
        if tenant_id.trim().is_empty() {
            return Err(RaftShardingError::Validation("tenant_id must be non-empty".to_string()));
        }
        if req.cluster_name.trim().is_empty() {
            return Err(RaftShardingError::Validation(
                "cluster_name must be non-empty".to_string(),
            ));
        }
        if req.shard_count == 0 || req.shard_count > MAX_SHARDS_PER_CLUSTER {
            return Err(RaftShardingError::Validation(format!(
                "shard_count must be between 1 and {MAX_SHARDS_PER_CLUSTER}"
            )));
        }
        if req.replication_factor == 0 {
            return Err(RaftShardingError::Validation(
                "replication_factor must be >= 1".to_string(),
            ));
        }

        let unique_nodes: Vec<String> = {
            let set: BTreeSet<String> =
                req.nodes.iter().map(|n| n.trim().to_string()).filter(|n| !n.is_empty()).collect();
            set.into_iter().collect()
        };
        if unique_nodes.is_empty() {
            return Err(RaftShardingError::Validation(
                "at least one cluster node is required".to_string(),
            ));
        }
        if (unique_nodes.len() as u32) < req.replication_factor && !req.simulate_pool_degraded {
            return Err(RaftShardingError::Quorum(format!(
                "replication_factor {} exceeds available nodes {}",
                req.replication_factor,
                unique_nodes.len()
            )));
        }

        let node_set: BTreeSet<String> = unique_nodes.iter().cloned().collect();
        let topo_order =
            Self::validate_rebalance_dag(&req.rebalance_dag, req.shard_count, &node_set)?;

        // Idempotency deduplication check
        if let Some(key) = idempotency_key.filter(|k| !k.trim().is_empty()) {
            let rtxn = self.env.read_txn()?;
            if let Some(existing_id) =
                self.idempotency.get(&rtxn, &Self::idemp_key(tenant_id, key))?
            {
                if let Some(existing) =
                    self.states.get(&rtxn, &Self::state_key(tenant_id, &existing_id))?
                {
                    return Ok((existing, true));
                }
            }
        }

        let effective_rf = if req.simulate_pool_degraded { 1 } else { req.replication_factor };
        let quorum_size = (effective_rf / 2) + 1;
        let term = 1u64;
        let commit_index = (req.shard_count as u64) + (req.rebalance_dag.len() as u64);

        let mut assignments = Vec::with_capacity(req.shard_count as usize);
        let node_count = unique_nodes.len();
        for shard_id in 0..req.shard_count {
            let leader_idx = (shard_id as usize) % node_count;
            let leader_node = unique_nodes[leader_idx].clone();
            let mut replica_nodes = Vec::with_capacity(effective_rf as usize);
            for offset in 0..(effective_rf as usize) {
                replica_nodes.push(unique_nodes[(leader_idx + offset) % node_count].clone());
            }
            assignments.push(ShardAssignment {
                shard_id,
                leader_node,
                replica_nodes,
                term,
                commit_index,
            });
        }

        let id = Uuid::new_v4().to_string();
        let correlation_id = Uuid::new_v4().to_string();
        let now = now_epoch_secs();
        let status = if req.simulate_pool_degraded {
            "degraded_fallback_committed".to_string()
        } else {
            "committed".to_string()
        };

        let payload_json = serde_json::json!({
            "cluster_name": req.cluster_name,
            "shard_count": req.shard_count,
            "requested_replication_factor": req.replication_factor,
            "effective_replication_factor": effective_rf,
            "nodes": unique_nodes,
            "rebalance_execution_order": topo_order,
            "event": "com.strataiq.r24.distributed_raft_sharding_replicas.v1",
            "fallback_envelope": if req.simulate_pool_degraded {
                serde_json::json!({
                    "code": "OWN07_PROVIDER_UNAVAILABLE",
                    "retryable": true,
                    "degraded_fallback_used": true,
                    "correlation_id": correlation_id,
                })
            } else {
                serde_json::Value::Null
            }
        });

        let audit_checksum =
            Self::compute_checksum(tenant_id, &id, &status, term, commit_index, &payload_json);

        let record = RaftStateRecord {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            idempotency_key: idempotency_key
                .filter(|k| !k.trim().is_empty())
                .map(|k| k.to_string()),
            status,
            term,
            commit_index,
            quorum_size,
            assignments,
            payload_json,
            audit_checksum,
            degraded_fallback_used: req.simulate_pool_degraded,
            correlation_id,
            created_at_epoch: now,
            updated_at_epoch: now,
        };

        let mut wtxn = self.env.write_txn()?;
        self.states.put(&mut wtxn, &Self::state_key(tenant_id, &id), &record)?;
        if let Some(key) = &record.idempotency_key {
            self.idempotency.put(&mut wtxn, &Self::idemp_key(tenant_id, key), &id)?;
        }
        wtxn.commit()?;

        Ok((record, false))
    }

    pub fn list_states(&self, tenant_id: &str) -> Result<Vec<RaftStateRecord>, RaftShardingError> {
        let prefix = format!("{tenant_id}\0");
        let rtxn = self.env.read_txn()?;
        let mut out = Vec::new();
        for item in self.states.prefix_iter(&rtxn, &prefix)? {
            let (_k, v) = item?;
            if v.tenant_id == tenant_id {
                out.push(v);
            }
        }
        out.sort_by(|a, b| b.created_at_epoch.cmp(&a.created_at_epoch).then(a.id.cmp(&b.id)));
        Ok(out)
    }

    pub fn get_state(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<Option<RaftStateRecord>, RaftShardingError> {
        let rtxn = self.env.read_txn()?;
        let rec = self.states.get(&rtxn, &Self::state_key(tenant_id, id))?;
        Ok(rec.filter(|r| r.tenant_id == tenant_id))
    }

    pub fn update_state(
        &self,
        tenant_id: &str,
        id: &str,
        new_status: Option<String>,
        advance_term: bool,
        patch_payload: Option<serde_json::Value>,
    ) -> Result<RaftStateRecord, RaftShardingError> {
        let mut wtxn = self.env.write_txn()?;
        let key = Self::state_key(tenant_id, id);
        let mut rec = self
            .states
            .get(&wtxn, &key)?
            .filter(|r| r.tenant_id == tenant_id)
            .ok_or_else(|| RaftShardingError::NotFound(format!("raft state {id} not found")))?;

        if let Some(status) = new_status {
            if status.trim().is_empty() {
                return Err(RaftShardingError::Validation("status cannot be empty".to_string()));
            }
            rec.status = status;
        }
        if advance_term {
            rec.term = rec.term.saturating_add(1);
            rec.commit_index = rec.commit_index.saturating_add(1);
            for a in &mut rec.assignments {
                a.term = rec.term;
                a.commit_index = rec.commit_index;
            }
        }
        if let Some(patch) = patch_payload {
            rec.payload_json = patch;
        }
        rec.updated_at_epoch = now_epoch_secs();
        rec.audit_checksum = Self::compute_checksum(
            &rec.tenant_id,
            &rec.id,
            &rec.status,
            rec.term,
            rec.commit_index,
            &rec.payload_json,
        );
        self.states.put(&mut wtxn, &key, &rec)?;
        wtxn.commit()?;
        Ok(rec)
    }

    pub fn delete_state(&self, tenant_id: &str, id: &str) -> Result<bool, RaftShardingError> {
        let mut wtxn = self.env.write_txn()?;
        let key = Self::state_key(tenant_id, id);
        let Some(existing) = self.states.get(&wtxn, &key)?.filter(|r| r.tenant_id == tenant_id)
        else {
            return Ok(false);
        };
        self.states.delete(&mut wtxn, &key)?;
        if let Some(idem) = existing.idempotency_key {
            self.idempotency.delete(&mut wtxn, &Self::idemp_key(tenant_id, &idem))?;
        }
        wtxn.commit()?;
        Ok(true)
    }
}

fn now_epoch_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn sample_req() -> RaftClusterRequest {
        RaftClusterRequest {
            cluster_name: "prod-us-east".to_string(),
            shard_count: 6,
            replication_factor: 3,
            nodes: vec!["node-a".to_string(), "node-b".to_string(), "node-c".to_string()],
            rebalance_dag: vec![
                RebalanceStep {
                    step_id: "s1".to_string(),
                    shard_id: 0,
                    from_node: "node-a".to_string(),
                    to_node: "node-b".to_string(),
                    depends_on: vec![],
                },
                RebalanceStep {
                    step_id: "s2".to_string(),
                    shard_id: 1,
                    from_node: "node-b".to_string(),
                    to_node: "node-c".to_string(),
                    depends_on: vec!["s1".to_string()],
                },
            ],
            simulate_pool_degraded: false,
        }
    }

    #[test]
    fn executes_plan_and_persists_across_lmdb_reopen() {
        let dir = TempDir::new().expect("tempdir");
        let id = {
            let store = RaftShardingStore::open(dir.path()).expect("open");
            let (rec, replayed) =
                store.execute_plan("tenant-1", &sample_req(), Some("idem-1")).expect("execute");
            assert!(!replayed);
            assert_eq!(rec.assignments.len(), 6);
            assert_eq!(rec.quorum_size, 2);
            assert_eq!(rec.audit_checksum.len(), 64);
            rec.id
        };

        let reopened = RaftShardingStore::open(dir.path()).expect("reopen");
        let fetched = reopened.get_state("tenant-1", &id).expect("get").expect("exists");
        assert_eq!(fetched.id, id);
        assert_eq!(fetched.status, "committed");
    }

    #[test]
    fn idempotency_key_deduplicates_within_tenant() {
        let dir = TempDir::new().expect("tempdir");
        let store = RaftShardingStore::open(dir.path()).expect("open");
        let (r1, replayed1) =
            store.execute_plan("tenant-1", &sample_req(), Some("key-abc")).expect("first");
        let (r2, replayed2) =
            store.execute_plan("tenant-1", &sample_req(), Some("key-abc")).expect("second");
        assert!(!replayed1);
        assert!(replayed2);
        assert_eq!(r1.id, r2.id);
        assert_eq!(r1.audit_checksum, r2.audit_checksum);
    }

    #[test]
    fn cross_tenant_idor_isolation_blocks_read_update_delete() {
        let dir = TempDir::new().expect("tempdir");
        let store = RaftShardingStore::open(dir.path()).expect("open");
        let (rec, _) = store.execute_plan("tenant-alpha", &sample_req(), None).expect("create");

        assert!(store.get_state("tenant-beta", &rec.id).expect("get").is_none());
        assert!(store.list_states("tenant-beta").expect("list").is_empty());
        assert!(store
            .update_state("tenant-beta", &rec.id, Some("hijacked".to_string()), false, None)
            .is_err());
        assert!(!store.delete_state("tenant-beta", &rec.id).expect("delete"));
    }

    #[test]
    fn rejects_cyclic_rebalance_dag() {
        let dir = TempDir::new().expect("tempdir");
        let store = RaftShardingStore::open(dir.path()).expect("open");
        let mut req = sample_req();
        req.rebalance_dag = vec![
            RebalanceStep {
                step_id: "a".to_string(),
                shard_id: 0,
                from_node: "node-a".to_string(),
                to_node: "node-b".to_string(),
                depends_on: vec!["b".to_string()],
            },
            RebalanceStep {
                step_id: "b".to_string(),
                shard_id: 1,
                from_node: "node-b".to_string(),
                to_node: "node-c".to_string(),
                depends_on: vec!["a".to_string()],
            },
        ];
        assert!(store.execute_plan("tenant-1", &req, None).is_err());
    }

    #[test]
    fn rejects_insufficient_quorum_nodes_when_not_degraded() {
        let dir = TempDir::new().expect("tempdir");
        let store = RaftShardingStore::open(dir.path()).expect("open");
        let mut req = sample_req();
        req.replication_factor = 5;
        assert!(store.execute_plan("tenant-1", &req, None).is_err());
    }

    #[test]
    fn degraded_pool_uses_deterministic_ses2_fallback() {
        let dir = TempDir::new().expect("tempdir");
        let store = RaftShardingStore::open(dir.path()).expect("open");
        let mut req = sample_req();
        req.nodes = vec!["node-solo".to_string()];
        req.rebalance_dag.clear();
        req.simulate_pool_degraded = true;
        let (rec, _) = store.execute_plan("tenant-1", &req, None).expect("fallback");
        assert!(rec.degraded_fallback_used);
        assert_eq!(rec.status, "degraded_fallback_committed");
        assert_eq!(rec.quorum_size, 1);
        assert_eq!(rec.payload_json["fallback_envelope"]["code"], "OWN07_PROVIDER_UNAVAILABLE");
    }

    #[test]
    fn update_advances_term_recomputes_checksum_and_delete_removes_state() {
        let dir = TempDir::new().expect("tempdir");
        let store = RaftShardingStore::open(dir.path()).expect("open");
        let (rec, _) =
            store.execute_plan("tenant-1", &sample_req(), Some("idem-crud")).expect("create");
        let updated = store
            .update_state("tenant-1", &rec.id, Some("rebalanced".to_string()), true, None)
            .expect("update");
        assert_eq!(updated.term, rec.term + 1);
        assert_eq!(updated.commit_index, rec.commit_index + 1);
        assert_ne!(updated.audit_checksum, rec.audit_checksum);

        assert!(store.delete_state("tenant-1", &rec.id).expect("delete"));
        assert!(store.get_state("tenant-1", &rec.id).expect("get").is_none());
    }

    #[test]
    fn rejects_invalid_shard_counts_and_empty_cluster_name() {
        let dir = TempDir::new().expect("tempdir");
        let store = RaftShardingStore::open(dir.path()).expect("open");
        let mut req = sample_req();
        req.shard_count = 0;
        assert!(store.execute_plan("tenant-1", &req, None).is_err());

        req.shard_count = MAX_SHARDS_PER_CLUSTER + 1;
        assert!(store.execute_plan("tenant-1", &req, None).is_err());

        req.shard_count = 3;
        req.cluster_name = "   ".to_string();
        assert!(store.execute_plan("tenant-1", &req, None).is_err());
    }
}
