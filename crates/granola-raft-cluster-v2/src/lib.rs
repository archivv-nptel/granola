use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use heed::types::{SerdeJson, Str};
use heed::{Database, Env, EnvOpenOptions, WithoutTls};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub const SCHEMA_VERSION: &str = "20261219_batch9_f41_v1";
pub const EVENT_TYPE: &str = "com.strataiq.r24.distributed_raft_sharding_multi_node_cluster.v1";
pub const EVENT_SOURCE: &str = "granola-raft-cluster-v2";

const DB_MAP_SIZE: usize = 64 * 1024 * 1024;
const DB_MAX_DBS: u32 = 12;
const META_SCHEMA_VERSION_KEY: &str = "schema_version";

const MIN_REPLICAS: usize = 3;
const MIN_AZS: usize = 2;
const MIN_LEASE_TTL_MS: u64 = 500;
const MAX_LEASE_TTL_MS: u64 = 60_000;
const SLA_MAX_P99_LATENCY_MS: f64 = 35.0;

#[derive(Debug, Error)]
pub enum RaftClusterError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("storage error: {0}")]
    Storage(String),
}

impl RaftClusterError {
    pub fn status_code(&self) -> u16 {
        match self {
            Self::Validation(_) => 400,
            Self::NotFound(_) => 404,
            Self::Conflict(_) => 409,
            Self::Storage(_) => 500,
        }
    }
}

impl From<heed::Error> for RaftClusterError {
    fn from(err: heed::Error) -> Self {
        Self::Storage(err.to_string())
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct RaftNodeReplica {
    pub node_id: String,
    pub az: String,
    pub role: String,
    pub last_heartbeat_ms: u64,
    pub log_index: u64,
    pub healthy: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct RaftShardRecord {
    pub id: String,
    pub tenant_id: String,
    pub shard_name: String,
    pub cluster_id: String,
    pub term: u64,
    pub quorum_lease_ttl_ms: u64,
    pub leader_node_id: String,
    pub replicas: Vec<RaftNodeReplica>,
    pub hash_ring_vnodes: u32,
    pub doc_count: u64,
    pub p99_latency_ms: f64,
    pub sla_compliant: bool,
    pub split_brain_protected: bool,
    pub config_digest_sha256: String,
    pub version: u64,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct CreateRaftShardInput {
    pub id: Option<String>,
    pub shard_name: String,
    pub cluster_id: String,
    pub quorum_lease_ttl_ms: u64,
    pub replicas: Vec<RaftNodeReplica>,
    pub hash_ring_vnodes: u32,
    pub doc_count: u64,
    pub p99_latency_ms: f64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct UpdateRaftShardInput {
    pub expected_version: u64,
    pub shard_name: Option<String>,
    pub quorum_lease_ttl_ms: Option<u64>,
    pub replicas: Option<Vec<RaftNodeReplica>>,
    pub doc_count: Option<u64>,
    pub p99_latency_ms: Option<f64>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct RouteDocInput {
    pub doc_key: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct RouteDocResult {
    pub shard_id: String,
    pub doc_key: String,
    pub target_node_id: String,
    pub target_az: String,
    pub ring_hash_hex: String,
    pub quorum_active: bool,
    pub degraded_mode: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct DegradedModeState {
    pub tenant_id: String,
    pub degraded: bool,
    pub reason: Option<String>,
    pub updated_at_ms: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct CloudEventEnvelope {
    pub specversion: String,
    pub id: String,
    pub source: String,
    pub r#type: String,
    pub subject: String,
    pub time_ms: u64,
    pub tenant_id: String,
    pub actor_id: String,
    pub data: serde_json::Value,
}

pub struct RaftClusterStore {
    env: Env<WithoutTls>,
    shards: Database<'static, Str, SerdeJson<RaftShardRecord>>,
    idempotency: Database<'static, Str, Str>,
    events: Database<'static, Str, SerdeJson<CloudEventEnvelope>>,
    degraded: Database<'static, Str, SerdeJson<DegradedModeState>>,
    meta: Database<'static, Str, Str>,
}

impl RaftClusterStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, RaftClusterError> {
        let dir = path.as_ref();
        fs::create_dir_all(dir)
            .map_err(|err| RaftClusterError::Storage(format!("failed to create db dir: {err}")))?;

        let mut opts = EnvOpenOptions::new().read_txn_without_tls();
        opts.map_size(DB_MAP_SIZE).max_dbs(DB_MAX_DBS);
        let env: Env<WithoutTls> = unsafe { opts.open(dir)? };

        let wtxn = env.write_txn()?;
        let heed::CommitOrAbort::Commit((shards, idempotency, events, degraded, meta)) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, heed::Error> {
                let shards = dbo.create_database(wtxn, Some("shards"))?;
                let idempotency = dbo.create_database(wtxn, Some("idempotency"))?;
                let events = dbo.create_database(wtxn, Some("events"))?;
                let degraded = dbo.create_database(wtxn, Some("degraded"))?;
                let meta = dbo.create_database(wtxn, Some("meta"))?;
                meta.put(wtxn, META_SCHEMA_VERSION_KEY, SCHEMA_VERSION)?;
                Ok(heed::CommitOrAbort::<_, ()>::Commit((
                    shards,
                    idempotency,
                    events,
                    degraded,
                    meta,
                )))
            })
            .map_err(|e| RaftClusterError::Storage(format!("lmdb init failed: {e:?}")))?
        else {
            return Err(RaftClusterError::Storage("lmdb init aborted".to_string()));
        };

        Ok(Self { env, shards, idempotency, events, degraded, meta })
    }

    pub fn schema_version(&self) -> Result<Option<String>, RaftClusterError> {
        let rtxn = self.env.read_txn()?;
        Ok(self.meta.get(&rtxn, META_SCHEMA_VERSION_KEY)?.map(ToOwned::to_owned))
    }

    pub fn create_shard(
        &self,
        tenant_id: &str,
        actor_id: &str,
        idempotency_key: Option<&str>,
        input: CreateRaftShardInput,
    ) -> Result<(RaftShardRecord, bool), RaftClusterError> {
        let tenant = validate_non_empty("tenant_id", tenant_id)?;
        let actor = validate_non_empty("actor_id", actor_id)?;
        let shard_name = validate_non_empty("shard_name", &input.shard_name)?;
        let cluster_id = validate_non_empty("cluster_id", &input.cluster_id)?;
        validate_lease_ttl(input.quorum_lease_ttl_ms)?;
        validate_replicas(&input.replicas)?;
        validate_vnodes(input.hash_ring_vnodes)?;
        validate_latency(input.p99_latency_ms)?;

        let normalized_idem = match idempotency_key {
            Some(k) => Some(validate_non_empty("idempotency_key", k)?),
            None => None,
        };

        let mut wtxn = self.env.write_txn()?;

        if let Some(ref idem) = normalized_idem {
            let idem_composite = tenant_key(&tenant, idem);
            if let Some(existing_id) = self.idempotency.get(&wtxn, &idem_composite)? {
                let existing_key = tenant_key(&tenant, existing_id);
                if let Some(existing_record) = self.shards.get(&wtxn, &existing_key)? {
                    return Ok((existing_record, false));
                }
            }
        }

        let id = match input.id {
            Some(raw_id) => validate_non_empty("id", &raw_id)?,
            None => Uuid::new_v4().to_string(),
        };

        let record_key = tenant_key(&tenant, &id);
        if self.shards.get(&wtxn, &record_key)?.is_some() {
            return Err(RaftClusterError::Conflict(format!(
                "shard '{id}' already exists for tenant '{tenant}'"
            )));
        }

        let leader_node_id = select_leader_node_id(&input.replicas);
        let split_brain_protected = has_quorum(&input.replicas) && has_multi_az(&input.replicas);
        let config_digest_sha256 = compute_config_digest(
            &shard_name,
            &cluster_id,
            input.quorum_lease_ttl_ms,
            input.hash_ring_vnodes,
            &input.replicas,
        );
        let now = now_ms();

        let record = RaftShardRecord {
            id: id.clone(),
            tenant_id: tenant.clone(),
            shard_name,
            cluster_id,
            term: 1,
            quorum_lease_ttl_ms: input.quorum_lease_ttl_ms,
            leader_node_id,
            replicas: input.replicas,
            hash_ring_vnodes: input.hash_ring_vnodes,
            doc_count: input.doc_count,
            p99_latency_ms: input.p99_latency_ms,
            sla_compliant: input.p99_latency_ms < SLA_MAX_P99_LATENCY_MS,
            split_brain_protected,
            config_digest_sha256,
            version: 1,
            created_at_ms: now,
            updated_at_ms: now,
        };

        self.shards.put(&mut wtxn, &record_key, &record)?;
        if let Some(ref idem) = normalized_idem {
            let idem_composite = tenant_key(&tenant, idem);
            self.idempotency.put(&mut wtxn, &idem_composite, &id)?;
        }

        self.append_event(
            &mut wtxn,
            &tenant,
            &actor,
            &id,
            serde_json::json!({
                "action": "shard_created",
                "shard_id": record.id,
                "cluster_id": record.cluster_id,
                "term": record.term,
                "version": record.version,
                "leader_node_id": record.leader_node_id,
                "config_digest_sha256": record.config_digest_sha256,
                "split_brain_protected": record.split_brain_protected,
                "sla_compliant": record.sla_compliant,
            }),
        )?;

        wtxn.commit()?;
        Ok((record, true))
    }

    pub fn get_shard(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<RaftShardRecord, RaftClusterError> {
        let tenant = validate_non_empty("tenant_id", tenant_id)?;
        let shard_id = validate_non_empty("id", id)?;
        let rtxn = self.env.read_txn()?;
        let key = tenant_key(&tenant, &shard_id);
        self.shards.get(&rtxn, &key)?.ok_or_else(|| {
            RaftClusterError::NotFound(format!(
                "shard '{shard_id}' not found for tenant '{tenant}'"
            ))
        })
    }

    pub fn list_shards(&self, tenant_id: &str) -> Result<Vec<RaftShardRecord>, RaftClusterError> {
        let tenant = validate_non_empty("tenant_id", tenant_id)?;
        let prefix = tenant_prefix(&tenant);
        let rtxn = self.env.read_txn()?;
        let mut results = Vec::new();
        for item in self.shards.prefix_iter(&rtxn, &prefix)? {
            let (_, record) = item?;
            results.push(record);
        }
        Ok(results)
    }

    pub fn update_shard(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        input: UpdateRaftShardInput,
    ) -> Result<RaftShardRecord, RaftClusterError> {
        let tenant = validate_non_empty("tenant_id", tenant_id)?;
        let actor = validate_non_empty("actor_id", actor_id)?;
        let shard_id = validate_non_empty("id", id)?;
        let key = tenant_key(&tenant, &shard_id);

        let mut wtxn = self.env.write_txn()?;
        let mut record = self.shards.get(&wtxn, &key)?.ok_or_else(|| {
            RaftClusterError::NotFound(format!(
                "shard '{shard_id}' not found for tenant '{tenant}'"
            ))
        })?;

        if record.version != input.expected_version {
            return Err(RaftClusterError::Conflict(format!(
                "version mismatch for shard '{shard_id}': expected {}, actual {}",
                input.expected_version, record.version
            )));
        }

        if let Some(name) = input.shard_name {
            record.shard_name = validate_non_empty("shard_name", &name)?;
        }
        if let Some(ttl_ms) = input.quorum_lease_ttl_ms {
            validate_lease_ttl(ttl_ms)?;
            record.quorum_lease_ttl_ms = ttl_ms;
        }
        if let Some(replicas) = input.replicas {
            validate_replicas(&replicas)?;
            let new_leader = select_leader_node_id(&replicas);
            if new_leader != record.leader_node_id {
                record.term = record.term.saturating_add(1);
                record.leader_node_id = new_leader;
            }
            record.replicas = replicas;
        }
        if let Some(doc_count) = input.doc_count {
            record.doc_count = doc_count;
        }
        if let Some(p99_latency_ms) = input.p99_latency_ms {
            validate_latency(p99_latency_ms)?;
            record.p99_latency_ms = p99_latency_ms;
        }

        record.sla_compliant = record.p99_latency_ms < SLA_MAX_P99_LATENCY_MS;
        record.split_brain_protected =
            has_quorum(&record.replicas) && has_multi_az(&record.replicas);
        record.config_digest_sha256 = compute_config_digest(
            &record.shard_name,
            &record.cluster_id,
            record.quorum_lease_ttl_ms,
            record.hash_ring_vnodes,
            &record.replicas,
        );
        record.version = record.version.saturating_add(1);
        record.updated_at_ms = now_ms();

        self.shards.put(&mut wtxn, &key, &record)?;

        self.append_event(
            &mut wtxn,
            &tenant,
            &actor,
            &shard_id,
            serde_json::json!({
                "action": "shard_updated",
                "shard_id": record.id,
                "term": record.term,
                "version": record.version,
                "leader_node_id": record.leader_node_id,
                "config_digest_sha256": record.config_digest_sha256,
                "split_brain_protected": record.split_brain_protected,
                "sla_compliant": record.sla_compliant,
            }),
        )?;

        wtxn.commit()?;
        Ok(record)
    }

    pub fn delete_shard(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
    ) -> Result<(), RaftClusterError> {
        let tenant = validate_non_empty("tenant_id", tenant_id)?;
        let actor = validate_non_empty("actor_id", actor_id)?;
        let shard_id = validate_non_empty("id", id)?;
        let key = tenant_key(&tenant, &shard_id);

        let mut wtxn = self.env.write_txn()?;
        let existing = self.shards.get(&wtxn, &key)?.ok_or_else(|| {
            RaftClusterError::NotFound(format!(
                "shard '{shard_id}' not found for tenant '{tenant}'"
            ))
        })?;

        self.shards.delete(&mut wtxn, &key)?;

        let prefix = tenant_prefix(&tenant);
        let mut idem_keys_to_delete = Vec::new();
        for item in self.idempotency.prefix_iter(&wtxn, &prefix)? {
            let (k, v) = item?;
            if v == shard_id {
                idem_keys_to_delete.push(k.to_owned());
            }
        }
        for idem_key in idem_keys_to_delete {
            self.idempotency.delete(&mut wtxn, &idem_key)?;
        }

        self.append_event(
            &mut wtxn,
            &tenant,
            &actor,
            &shard_id,
            serde_json::json!({
                "action": "shard_deleted",
                "shard_id": existing.id,
                "cluster_id": existing.cluster_id,
                "final_version": existing.version,
                "final_term": existing.term,
            }),
        )?;

        wtxn.commit()?;
        Ok(())
    }

    pub fn route_document(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        input: RouteDocInput,
    ) -> Result<RouteDocResult, RaftClusterError> {
        let tenant = validate_non_empty("tenant_id", tenant_id)?;
        let actor = validate_non_empty("actor_id", actor_id)?;
        let shard_id = validate_non_empty("id", id)?;
        let doc_key = validate_non_empty("doc_key", &input.doc_key)?;
        let key = tenant_key(&tenant, &shard_id);

        let mut wtxn = self.env.write_txn()?;
        let record = self.shards.get(&wtxn, &key)?.ok_or_else(|| {
            RaftClusterError::NotFound(format!(
                "shard '{shard_id}' not found for tenant '{tenant}'"
            ))
        })?;

        let quorum_active = has_quorum(&record.replicas);
        if !quorum_active {
            return Err(RaftClusterError::Conflict(format!(
                "raft quorum unavailable for shard '{shard_id}': healthy replicas do not form a majority"
            )));
        }

        let degraded_mode =
            self.degraded.get(&wtxn, &tenant)?.map(|state| state.degraded).unwrap_or(false);

        let (target, ring_hash_hex) =
            select_ring_target(&record.id, &doc_key, record.hash_ring_vnodes, &record.replicas)?;

        let result = RouteDocResult {
            shard_id: record.id.clone(),
            doc_key: doc_key.clone(),
            target_node_id: target.node_id.clone(),
            target_az: target.az.clone(),
            ring_hash_hex,
            quorum_active,
            degraded_mode,
        };

        self.append_event(
            &mut wtxn,
            &tenant,
            &actor,
            &record.id,
            serde_json::json!({
                "action": "document_routed",
                "shard_id": result.shard_id,
                "doc_key": result.doc_key,
                "target_node_id": result.target_node_id,
                "target_az": result.target_az,
                "ring_hash_hex": result.ring_hash_hex,
                "quorum_active": result.quorum_active,
                "degraded_mode": result.degraded_mode,
            }),
        )?;

        wtxn.commit()?;
        Ok(result)
    }

    pub fn set_degraded_mode(
        &self,
        tenant_id: &str,
        actor_id: &str,
        degraded: bool,
        reason: Option<String>,
    ) -> Result<DegradedModeState, RaftClusterError> {
        let tenant = validate_non_empty("tenant_id", tenant_id)?;
        let actor = validate_non_empty("actor_id", actor_id)?;

        let state = DegradedModeState {
            tenant_id: tenant.clone(),
            degraded,
            reason,
            updated_at_ms: now_ms(),
        };

        let mut wtxn = self.env.write_txn()?;
        self.degraded.put(&mut wtxn, &tenant, &state)?;

        self.append_event(
            &mut wtxn,
            &tenant,
            &actor,
            &tenant,
            serde_json::json!({
                "action": "degraded_mode_changed",
                "degraded": state.degraded,
                "reason": state.reason,
            }),
        )?;

        wtxn.commit()?;
        Ok(state)
    }

    pub fn is_degraded(&self, tenant_id: &str) -> Result<bool, RaftClusterError> {
        let tenant = validate_non_empty("tenant_id", tenant_id)?;
        let rtxn = self.env.read_txn()?;
        Ok(self.degraded.get(&rtxn, &tenant)?.map(|state| state.degraded).unwrap_or(false))
    }

    pub fn list_events(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<CloudEventEnvelope>, RaftClusterError> {
        let tenant = validate_non_empty("tenant_id", tenant_id)?;
        let prefix = tenant_prefix(&tenant);
        let rtxn = self.env.read_txn()?;
        let mut results = Vec::new();
        for item in self.events.prefix_iter(&rtxn, &prefix)? {
            let (_, event) = item?;
            results.push(event);
        }
        Ok(results)
    }

    fn append_event(
        &self,
        wtxn: &mut heed::RwTxn<'_>,
        tenant_id: &str,
        actor_id: &str,
        subject: &str,
        data: serde_json::Value,
    ) -> Result<(), RaftClusterError> {
        let prefix = tenant_prefix(tenant_id);
        let mut last_seq: u64 = 0;
        for item in self.events.prefix_iter(wtxn, &prefix)? {
            let (k, _) = item?;
            if let Some(seq_str) = k.strip_prefix(&prefix) {
                if let Ok(parsed) = seq_str.parse::<u64>() {
                    last_seq = parsed;
                }
            }
        }
        let next_seq = last_seq.saturating_add(1);
        let key = format!("{tenant_id}\0{next_seq:020}");

        let envelope = CloudEventEnvelope {
            specversion: "1.0".to_owned(),
            id: Uuid::new_v4().to_string(),
            source: EVENT_SOURCE.to_owned(),
            r#type: EVENT_TYPE.to_owned(),
            subject: subject.to_owned(),
            time_ms: now_ms(),
            tenant_id: tenant_id.to_owned(),
            actor_id: actor_id.to_owned(),
            data,
        };

        self.events.put(wtxn, &key, &envelope)?;
        Ok(())
    }
}

fn tenant_key(tenant_id: &str, id: &str) -> String {
    format!("{tenant_id}\0{id}")
}

fn tenant_prefix(tenant_id: &str) -> String {
    format!("{tenant_id}\0")
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64
}

fn validate_non_empty(field: &str, value: &str) -> Result<String, RaftClusterError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(RaftClusterError::Validation(format!("{field} must not be empty")));
    }
    Ok(trimmed.to_owned())
}

fn validate_lease_ttl(ttl_ms: u64) -> Result<(), RaftClusterError> {
    if !(MIN_LEASE_TTL_MS..=MAX_LEASE_TTL_MS).contains(&ttl_ms) {
        return Err(RaftClusterError::Validation(format!(
            "quorum_lease_ttl_ms must be within {MIN_LEASE_TTL_MS}..={MAX_LEASE_TTL_MS}, got {ttl_ms}"
        )));
    }
    Ok(())
}

fn validate_vnodes(vnodes: u32) -> Result<(), RaftClusterError> {
    if vnodes == 0 {
        return Err(RaftClusterError::Validation("hash_ring_vnodes must be >= 1".to_owned()));
    }
    Ok(())
}

fn validate_latency(p99_latency_ms: f64) -> Result<(), RaftClusterError> {
    if !p99_latency_ms.is_finite() || p99_latency_ms < 0.0 {
        return Err(RaftClusterError::Validation(
            "p99_latency_ms must be a finite non-negative number".to_owned(),
        ));
    }
    Ok(())
}

fn validate_replicas(replicas: &[RaftNodeReplica]) -> Result<(), RaftClusterError> {
    if replicas.len() < MIN_REPLICAS {
        return Err(RaftClusterError::Validation(format!(
            "at least {MIN_REPLICAS} replicas are required for Raft consensus"
        )));
    }

    let mut seen_nodes = BTreeSet::new();
    let mut seen_azs = BTreeSet::new();

    for replica in replicas {
        let node_id = replica.node_id.trim();
        let az = replica.az.trim();
        let role = replica.role.trim();

        if node_id.is_empty() {
            return Err(RaftClusterError::Validation(
                "replica node_id must not be empty".to_owned(),
            ));
        }
        if az.is_empty() {
            return Err(RaftClusterError::Validation("replica az must not be empty".to_owned()));
        }
        if role.is_empty() {
            return Err(RaftClusterError::Validation("replica role must not be empty".to_owned()));
        }
        if !seen_nodes.insert(node_id) {
            return Err(RaftClusterError::Validation(format!(
                "duplicate replica node_id '{node_id}'"
            )));
        }
        seen_azs.insert(az);
    }

    if seen_azs.len() < MIN_AZS {
        return Err(RaftClusterError::Validation(format!(
            "replicas must span at least {MIN_AZS} distinct availability zones for multi-AZ HA"
        )));
    }

    Ok(())
}

fn has_quorum(replicas: &[RaftNodeReplica]) -> bool {
    let total = replicas.len();
    let healthy = replicas.iter().filter(|r| r.healthy).count();
    healthy * 2 > total
}

fn has_multi_az(replicas: &[RaftNodeReplica]) -> bool {
    let azs: BTreeSet<&str> = replicas.iter().map(|r| r.az.trim()).collect();
    azs.len() >= MIN_AZS
}

fn select_leader_node_id(replicas: &[RaftNodeReplica]) -> String {
    if let Some(leader) =
        replicas.iter().find(|r| r.healthy && r.role.eq_ignore_ascii_case("leader"))
    {
        return leader.node_id.clone();
    }

    if let Some(best) = replicas
        .iter()
        .filter(|r| r.healthy)
        .max_by(|a, b| a.log_index.cmp(&b.log_index).then_with(|| b.node_id.cmp(&a.node_id)))
    {
        return best.node_id.clone();
    }

    replicas.first().map(|r| r.node_id.clone()).unwrap_or_default()
}

fn compute_config_digest(
    shard_name: &str,
    cluster_id: &str,
    quorum_lease_ttl_ms: u64,
    hash_ring_vnodes: u32,
    replicas: &[RaftNodeReplica],
) -> String {
    let mut sorted: Vec<&RaftNodeReplica> = replicas.iter().collect();
    sorted.sort_by(|a, b| a.node_id.cmp(&b.node_id));

    let mut hasher = Sha256::new();
    hasher.update(shard_name.as_bytes());
    hasher.update(b"\0");
    hasher.update(cluster_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(quorum_lease_ttl_ms.to_be_bytes());
    hasher.update(b"\0");
    hasher.update(hash_ring_vnodes.to_be_bytes());
    hasher.update(b"\0");

    for r in sorted {
        hasher.update(r.node_id.as_bytes());
        hasher.update(b"|");
        hasher.update(r.az.as_bytes());
        hasher.update(b"|");
        hasher.update(r.role.as_bytes());
        hasher.update(b"|");
        hasher.update(r.log_index.to_be_bytes());
        hasher.update(b"|");
        hasher.update([u8::from(r.healthy)]);
        hasher.update(b"\n");
    }

    hex::encode(hasher.finalize())
}

fn hash_ring_position(bytes: &[u8]) -> (u64, String) {
    let digest = Sha256::digest(bytes);
    let pos = u64::from_be_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ]);
    (pos, hex::encode(digest))
}

fn select_ring_target<'a>(
    shard_id: &str,
    doc_key: &str,
    vnodes: u32,
    replicas: &'a [RaftNodeReplica],
) -> Result<(&'a RaftNodeReplica, String), RaftClusterError> {
    let healthy: Vec<&RaftNodeReplica> = replicas.iter().filter(|r| r.healthy).collect();
    if healthy.is_empty() {
        return Err(RaftClusterError::Conflict(
            "no healthy replicas available for consistent-hash routing".to_owned(),
        ));
    }

    let mut ring: Vec<(u64, &RaftNodeReplica)> =
        Vec::with_capacity(healthy.len().saturating_mul(vnodes as usize));

    for replica in &healthy {
        for vnode in 0..vnodes {
            let token = format!("{}#{vnode}", replica.node_id);
            let (pos, _) = hash_ring_position(token.as_bytes());
            ring.push((pos, *replica));
        }
    }

    ring.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.node_id.cmp(&b.1.node_id)));

    let route_token = format!("{shard_id}\0{doc_key}");
    let (doc_pos, ring_hash_hex) = hash_ring_position(route_token.as_bytes());

    let idx = ring.partition_point(|(pos, _)| *pos < doc_pos);
    let chosen = ring
        .get(idx)
        .or_else(|| ring.first())
        .ok_or_else(|| RaftClusterError::Conflict("consistent-hash ring is empty".to_owned()))?;

    Ok((chosen.1, ring_hash_hex))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn sample_replicas() -> Vec<RaftNodeReplica> {
        vec![
            RaftNodeReplica {
                node_id: "node-a".to_owned(),
                az: "us-east-1a".to_owned(),
                role: "leader".to_owned(),
                last_heartbeat_ms: 1_700_000_000_000,
                log_index: 42,
                healthy: true,
            },
            RaftNodeReplica {
                node_id: "node-b".to_owned(),
                az: "us-east-1b".to_owned(),
                role: "follower".to_owned(),
                last_heartbeat_ms: 1_700_000_000_001,
                log_index: 42,
                healthy: true,
            },
            RaftNodeReplica {
                node_id: "node-c".to_owned(),
                az: "us-east-1c".to_owned(),
                role: "follower".to_owned(),
                last_heartbeat_ms: 1_700_000_000_002,
                log_index: 41,
                healthy: true,
            },
        ]
    }

    fn sample_create_input(id: Option<&str>) -> CreateRaftShardInput {
        CreateRaftShardInput {
            id: id.map(ToOwned::to_owned),
            shard_name: "orders-shard-01".to_owned(),
            cluster_id: "cluster-prod-east".to_owned(),
            quorum_lease_ttl_ms: 5_000,
            replicas: sample_replicas(),
            hash_ring_vnodes: 64,
            doc_count: 10_000,
            p99_latency_ms: 18.4,
        }
    }

    #[test]
    fn test_crud_and_persistence_across_reopen() {
        let dir = tempdir().expect("tempdir");
        let db_path = dir.path().join("raft_db");

        let created = {
            let store = RaftClusterStore::open(&db_path).expect("open store");
            assert_eq!(store.schema_version().expect("schema"), Some(SCHEMA_VERSION.to_owned()));

            let (rec, is_new) = store
                .create_shard("tenant-1", "actor-1", None, sample_create_input(Some("s1")))
                .expect("create shard");
            assert!(is_new);
            assert_eq!(rec.id, "s1");
            assert_eq!(rec.version, 1);
            assert_eq!(rec.term, 1);
            assert_eq!(rec.leader_node_id, "node-a");
            assert_eq!(rec.config_digest_sha256.len(), 64);
            assert!(rec.split_brain_protected);
            assert!(rec.sla_compliant);
            rec
        };

        let store = RaftClusterStore::open(&db_path).expect("reopen store");
        let fetched = store.get_shard("tenant-1", "s1").expect("get shard");
        assert_eq!(fetched, created);

        let listed = store.list_shards("tenant-1").expect("list shards");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, "s1");

        let updated = store
            .update_shard(
                "tenant-1",
                "actor-2",
                "s1",
                UpdateRaftShardInput {
                    expected_version: 1,
                    shard_name: Some("orders-shard-01-renamed".to_owned()),
                    quorum_lease_ttl_ms: Some(10_000),
                    replicas: None,
                    doc_count: Some(12_500),
                    p99_latency_ms: Some(22.0),
                },
            )
            .expect("update shard");
        assert_eq!(updated.version, 2);
        assert_eq!(updated.shard_name, "orders-shard-01-renamed");
        assert_eq!(updated.quorum_lease_ttl_ms, 10_000);
        assert_eq!(updated.doc_count, 12_500);
        assert_ne!(updated.config_digest_sha256, created.config_digest_sha256);
    }

    #[test]
    fn test_idempotency_replay_returns_existing_record() {
        let dir = tempdir().expect("tempdir");
        let store = RaftClusterStore::open(dir.path()).expect("open store");

        let (first, created_first) = store
            .create_shard("tenant-a", "actor-a", Some("idem-123"), sample_create_input(None))
            .expect("first create");
        assert!(created_first);

        let (second, created_second) = store
            .create_shard("tenant-a", "actor-a", Some("idem-123"), sample_create_input(None))
            .expect("replay create");
        assert!(!created_second);
        assert_eq!(first, second);
        assert_eq!(store.list_shards("tenant-a").expect("list").len(), 1);
    }

    #[test]
    fn test_optimistic_lock_conflict() {
        let dir = tempdir().expect("tempdir");
        let store = RaftClusterStore::open(dir.path()).expect("open store");

        store
            .create_shard("tenant-1", "actor-1", None, sample_create_input(Some("s1")))
            .expect("create");

        let err = store
            .update_shard(
                "tenant-1",
                "actor-1",
                "s1",
                UpdateRaftShardInput {
                    expected_version: 99,
                    shard_name: Some("stale-update".to_owned()),
                    quorum_lease_ttl_ms: None,
                    replicas: None,
                    doc_count: None,
                    p99_latency_ms: None,
                },
            )
            .expect_err("expected conflict");

        assert!(matches!(err, RaftClusterError::Conflict(_)));
        assert_eq!(err.status_code(), 409);
    }

    #[test]
    fn test_cross_tenant_isolation() {
        let dir = tempdir().expect("tempdir");
        let store = RaftClusterStore::open(dir.path()).expect("open store");

        store
            .create_shard("tenant-alpha", "u1", None, sample_create_input(Some("shared-id")))
            .expect("create alpha");
        store
            .create_shard("tenant-beta", "u2", None, sample_create_input(Some("shared-id")))
            .expect("create beta");

        let alpha_list = store.list_shards("tenant-alpha").expect("list alpha");
        let beta_list = store.list_shards("tenant-beta").expect("list beta");
        assert_eq!(alpha_list.len(), 1);
        assert_eq!(beta_list.len(), 1);
        assert_eq!(alpha_list[0].tenant_id, "tenant-alpha");
        assert_eq!(beta_list[0].tenant_id, "tenant-beta");

        let missing = store.get_shard("tenant-gamma", "shared-id");
        assert!(matches!(missing, Err(RaftClusterError::NotFound(_))));
    }

    #[test]
    fn test_validation_multi_az_and_quorum_lease() {
        let dir = tempdir().expect("tempdir");
        let store = RaftClusterStore::open(dir.path()).expect("open store");

        let mut too_few = sample_create_input(Some("s-few"));
        too_few.replicas.truncate(2);
        let err = store
            .create_shard("t1", "a1", None, too_few)
            .expect_err("expected validation error for < 3 replicas");
        assert_eq!(err.status_code(), 400);

        let mut single_az = sample_create_input(Some("s-az"));
        for r in &mut single_az.replicas {
            r.az = "us-east-1a".to_owned();
        }
        let err = store
            .create_shard("t1", "a1", None, single_az)
            .expect_err("expected validation error for single AZ");
        assert_eq!(err.status_code(), 400);

        let mut low_lease = sample_create_input(Some("s-low-lease"));
        low_lease.quorum_lease_ttl_ms = 499;
        let err = store
            .create_shard("t1", "a1", None, low_lease)
            .expect_err("expected validation error for low lease");
        assert_eq!(err.status_code(), 400);

        let mut high_lease = sample_create_input(Some("s-high-lease"));
        high_lease.quorum_lease_ttl_ms = 60_001;
        let err = store
            .create_shard("t1", "a1", None, high_lease)
            .expect_err("expected validation error for high lease");
        assert_eq!(err.status_code(), 400);
    }

    #[test]
    fn test_consistent_hash_deterministic_routing() {
        let dir = tempdir().expect("tempdir");
        let store = RaftClusterStore::open(dir.path()).expect("open store");

        store
            .create_shard("t1", "a1", None, sample_create_input(Some("shard-route")))
            .expect("create");

        let r1 = store
            .route_document(
                "t1",
                "a1",
                "shard-route",
                RouteDocInput { doc_key: "invoice-998877".to_owned() },
            )
            .expect("route 1");
        let r2 = store
            .route_document(
                "t1",
                "a1",
                "shard-route",
                RouteDocInput { doc_key: "invoice-998877".to_owned() },
            )
            .expect("route 2");

        assert_eq!(r1, r2);
        assert!(r1.quorum_active);
        assert!(!r1.degraded_mode);
        assert_eq!(r1.ring_hash_hex.len(), 64);
    }

    #[test]
    fn test_split_brain_quorum_protection_returns_conflict() {
        let dir = tempdir().expect("tempdir");
        let store = RaftClusterStore::open(dir.path()).expect("open store");

        store.create_shard("t1", "a1", None, sample_create_input(Some("shard-q"))).expect("create");

        let mut degraded_replicas = sample_replicas();
        degraded_replicas[0].healthy = false;
        degraded_replicas[1].healthy = false;

        let updated = store
            .update_shard(
                "t1",
                "a1",
                "shard-q",
                UpdateRaftShardInput {
                    expected_version: 1,
                    shard_name: None,
                    quorum_lease_ttl_ms: None,
                    replicas: Some(degraded_replicas),
                    doc_count: None,
                    p99_latency_ms: None,
                },
            )
            .expect("update replicas");
        assert!(!updated.split_brain_protected);
        assert_eq!(updated.term, 2);

        let err = store
            .route_document("t1", "a1", "shard-q", RouteDocInput { doc_key: "doc-1".to_owned() })
            .expect_err("expected quorum conflict");
        assert!(matches!(err, RaftClusterError::Conflict(_)));
        assert_eq!(err.status_code(), 409);
    }

    #[test]
    fn test_delete_without_resurrection_and_cloudevents_survival() {
        let dir = tempdir().expect("tempdir");
        let store = RaftClusterStore::open(dir.path()).expect("open store");

        let (created, is_new) = store
            .create_shard("t1", "a1", Some("idem-del-key"), sample_create_input(Some("shard-del")))
            .expect("create");
        assert!(is_new);

        store.delete_shard("t1", "a1", "shard-del").expect("delete");
        assert!(matches!(store.get_shard("t1", "shard-del"), Err(RaftClusterError::NotFound(_))));

        // Replaying the same idempotency key after delete creates a brand-new shard instead of resurrecting.
        let (recreated, created_again) = store
            .create_shard("t1", "a1", Some("idem-del-key"), sample_create_input(None))
            .expect("recreate");
        assert!(created_again);
        assert_ne!(recreated.id, created.id);

        let events = store.list_events("t1").expect("list events");
        assert_eq!(events.len(), 3);
        assert!(events.iter().all(|e| e.specversion == "1.0" && e.r#type == EVENT_TYPE));
        assert_eq!(events[0].data["action"], "shard_created");
        assert_eq!(events[1].data["action"], "shard_deleted");
        assert_eq!(events[2].data["action"], "shard_created");
    }

    #[test]
    fn test_degraded_mode_per_tenant_isolation() {
        let dir = tempdir().expect("tempdir");
        let store = RaftClusterStore::open(dir.path()).expect("open store");

        store
            .create_shard("tenant-1", "a1", None, sample_create_input(Some("s1")))
            .expect("create t1");
        store
            .create_shard("tenant-2", "a2", None, sample_create_input(Some("s2")))
            .expect("create t2");

        let state = store
            .set_degraded_mode("tenant-1", "ops", true, Some("az-evacuation".to_owned()))
            .expect("set degraded");
        assert!(state.degraded);
        assert_eq!(state.reason.as_deref(), Some("az-evacuation"));

        assert!(store.is_degraded("tenant-1").expect("is_degraded t1"));
        assert!(!store.is_degraded("tenant-2").expect("is_degraded t2"));

        let routed_t1 = store
            .route_document("tenant-1", "ops", "s1", RouteDocInput { doc_key: "k1".to_owned() })
            .expect("route t1");
        let routed_t2 = store
            .route_document("tenant-2", "ops", "s2", RouteDocInput { doc_key: "k1".to_owned() })
            .expect("route t2");
        assert!(routed_t1.degraded_mode);
        assert!(!routed_t2.degraded_mode);
    }

    #[test]
    fn test_sla_compliance_threshold_35ms() {
        let dir = tempdir().expect("tempdir");
        let store = RaftClusterStore::open(dir.path()).expect("open store");

        let mut compliant = sample_create_input(Some("s-fast"));
        compliant.p99_latency_ms = 34.99;
        let (fast, _) = store.create_shard("t1", "a1", None, compliant).expect("create fast");
        assert!(fast.sla_compliant);

        let mut at_limit = sample_create_input(Some("s-slow"));
        at_limit.p99_latency_ms = 35.0;
        let (slow, _) = store.create_shard("t1", "a1", None, at_limit).expect("create slow");
        assert!(!slow.sla_compliant);
    }
}
