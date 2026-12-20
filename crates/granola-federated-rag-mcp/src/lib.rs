use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use heed::types::{SerdeJson, Str};
use heed::{Database, Env, EnvOpenOptions, WithoutTls};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub const SCHEMA_VERSION: &str = "20261219_batch10_f46_v1";
pub const EVENT_TYPE: &str = "com.strataiq.r24.ecosystem_federated_43_repo_rag_mcp_server.v1";

const MAX_REPOS_LIMIT: usize = 43;
const MIN_HEDGED_TIMEOUT_MS: u64 = 5;
const MAX_HEDGED_TIMEOUT_MS: u64 = 5000;
const SLA_LATENCY_MS_THRESHOLD: u64 = 45;
const LMDB_MAP_SIZE_BYTES: usize = 64 * 1024 * 1024;
const LMDB_MAX_DBS: u32 = 12;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum FederatedRagError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("storage error: {0}")]
    Storage(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RepoShardTarget {
    pub repo_id: String,
    pub index_uid: String,
    pub allowed_principals: Vec<String>,
    pub p95_latency_ms: f64,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FederatedMeshRecord {
    pub id: String,
    pub tenant_id: String,
    pub mesh_name: String,
    pub mcp_firewall_enabled: bool,
    pub hedged_timeout_ms: u64,
    pub max_fanout_repos: usize,
    pub repos: Vec<RepoShardTarget>,
    pub mesh_digest_sha256: String,
    pub version: u64,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CreateFederatedMeshInput {
    pub id: Option<String>,
    pub mesh_name: String,
    pub mcp_firewall_enabled: bool,
    pub hedged_timeout_ms: u64,
    pub max_fanout_repos: usize,
    pub repos: Vec<RepoShardTarget>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct UpdateFederatedMeshInput {
    pub expected_version: u64,
    pub mesh_name: Option<String>,
    pub mcp_firewall_enabled: Option<bool>,
    pub hedged_timeout_ms: Option<u64>,
    pub repos: Option<Vec<RepoShardTarget>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FederatedQueryHit {
    pub repo_id: String,
    pub doc_id: String,
    pub score: f64,
    pub latency_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FederatedQueryInput {
    pub principal_id: String,
    pub query: String,
    pub candidate_hits: Vec<FederatedQueryHit>,
    pub top_k: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FederatedQueryResult {
    pub mesh_id: String,
    pub authorized_hits: Vec<FederatedQueryHit>,
    pub dropped_unauthorized_count: usize,
    pub hedged_timeout_cut_count: usize,
    pub sla_under_45ms: bool,
    pub degraded_mode: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DegradedModeState {
    pub tenant_id: String,
    pub degraded: bool,
    pub reason: String,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CloudEventEnvelope {
    pub specversion: String,
    pub id: String,
    pub source: String,
    #[serde(rename = "type")]
    pub event_type: String,
    pub tenant_id: String,
    pub subject: String,
    pub time_ms: u64,
    pub data: serde_json::Value,
}

pub struct FederatedRagStore {
    env: Env<WithoutTls>,
    meshes: Database<'static, Str, SerdeJson<FederatedMeshRecord>>,
    idempotency: Database<'static, Str, Str>,
    events: Database<'static, Str, SerdeJson<CloudEventEnvelope>>,
    degraded: Database<'static, Str, SerdeJson<DegradedModeState>>,
    meta: Database<'static, Str, Str>,
}

impl FederatedRagStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, FederatedRagError> {
        fs::create_dir_all(path.as_ref())
            .map_err(|e| FederatedRagError::Storage(format!("create dir failed: {e}")))?;

        let mut opts = EnvOpenOptions::new().read_txn_without_tls();
        opts.map_size(LMDB_MAP_SIZE_BYTES).max_dbs(LMDB_MAX_DBS);
        let env: Env<WithoutTls> = unsafe { opts.open(path.as_ref()) }
            .map_err(|e| FederatedRagError::Storage(format!("lmdb open failed: {e:?}")))?;
        let wtxn = env
            .write_txn()
            .map_err(|e| FederatedRagError::Storage(format!("write txn failed: {e:?}")))?;

        let heed::CommitOrAbort::Commit((meshes, idempotency, events, degraded, meta)) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, heed::Error> {
                let meshes = dbo.create_database(wtxn, Some("granola_federated_rag_meshes_f46"))?;
                let idempotency = dbo.create_database(wtxn, Some("granola_f46_idempotency"))?;
                let events = dbo.create_database(wtxn, Some("granola_f46_events"))?;
                let degraded = dbo.create_database(wtxn, Some("granola_f46_degraded"))?;
                let meta = dbo.create_database(wtxn, Some("granola_f46_meta"))?;
                meta.put(wtxn, "schema_version", SCHEMA_VERSION)?;
                Ok(heed::CommitOrAbort::<_, ()>::Commit((
                    meshes,
                    idempotency,
                    events,
                    degraded,
                    meta,
                )))
            })
            .map_err(|e| FederatedRagError::Storage(format!("lmdb init failed: {e:?}")))?
        else {
            return Err(FederatedRagError::Storage("lmdb init aborted".to_string()));
        };

        Ok(Self { env, meshes, idempotency, events, degraded, meta })
    }

    pub fn schema_version(&self) -> Result<Option<String>, FederatedRagError> {
        let rtxn = self
            .env
            .read_txn()
            .map_err(|e| FederatedRagError::Storage(format!("read txn failed: {e:?}")))?;
        let version = self
            .meta
            .get(&rtxn, "schema_version")
            .map_err(|e| FederatedRagError::Storage(format!("meta read failed: {e:?}")))?;
        Ok(version.map(ToOwned::to_owned))
    }

    pub fn create_mesh(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
        input: CreateFederatedMeshInput,
    ) -> Result<(FederatedMeshRecord, bool), FederatedRagError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("idempotency_key", idempotency_key)?;

        let idem_key = tenant_scoped_key(tenant_id, idempotency_key);
        let mut wtxn = self
            .env
            .write_txn()
            .map_err(|e| FederatedRagError::Storage(format!("write txn failed: {e:?}")))?;

        if let Some(existing_id) = self
            .idempotency
            .get(&wtxn, &idem_key)
            .map_err(|e| FederatedRagError::Storage(format!("idempotency get failed: {e:?}")))?
        {
            let existing_key = tenant_scoped_key(tenant_id, existing_id);
            let existing = self
                .meshes
                .get(&wtxn, &existing_key)
                .map_err(|e| FederatedRagError::Storage(format!("mesh get failed: {e:?}")))?
                .ok_or_else(|| {
                    FederatedRagError::NotFound(format!(
                        "idempotency target mesh {existing_id} missing"
                    ))
                })?;
            return Ok((existing, false));
        }

        validate_non_empty("mesh_name", &input.mesh_name)?;
        validate_firewall_enabled(input.mcp_firewall_enabled)?;
        validate_max_fanout(input.max_fanout_repos)?;
        validate_hedged_timeout(input.hedged_timeout_ms)?;
        validate_repos(&input.repos, input.max_fanout_repos)?;

        let id = match input.id {
            Some(explicit_id) => {
                validate_non_empty("id", &explicit_id)?;
                explicit_id
            }
            None => Uuid::new_v4().to_string(),
        };

        let mesh_key = tenant_scoped_key(tenant_id, &id);
        if self
            .meshes
            .get(&wtxn, &mesh_key)
            .map_err(|e| FederatedRagError::Storage(format!("mesh check failed: {e:?}")))?
            .is_some()
        {
            return Err(FederatedRagError::Conflict(format!(
                "mesh '{id}' already exists for tenant '{tenant_id}'"
            )));
        }

        let now = now_ms();
        let digest = compute_mesh_digest(
            tenant_id,
            &id,
            &input.mesh_name,
            input.mcp_firewall_enabled,
            input.hedged_timeout_ms,
            input.max_fanout_repos,
            &input.repos,
        )?;

        let record = FederatedMeshRecord {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            mesh_name: input.mesh_name,
            mcp_firewall_enabled: input.mcp_firewall_enabled,
            hedged_timeout_ms: input.hedged_timeout_ms,
            max_fanout_repos: input.max_fanout_repos,
            repos: input.repos,
            mesh_digest_sha256: digest,
            version: 1,
            created_at_ms: now,
            updated_at_ms: now,
        };

        self.meshes
            .put(&mut wtxn, &mesh_key, &record)
            .map_err(|e| FederatedRagError::Storage(format!("mesh put failed: {e:?}")))?;
        self.idempotency
            .put(&mut wtxn, &idem_key, &id)
            .map_err(|e| FederatedRagError::Storage(format!("idempotency put failed: {e:?}")))?;

        self.append_event(
            &mut wtxn,
            tenant_id,
            &id,
            now,
            serde_json::json!({
                "action": "created",
                "mesh_id": record.id,
                "version": record.version,
                "mesh_digest_sha256": record.mesh_digest_sha256,
            }),
        )?;

        wtxn.commit().map_err(|e| FederatedRagError::Storage(format!("commit failed: {e:?}")))?;

        Ok((record, true))
    }

    pub fn get_mesh(
        &self,
        tenant_id: &str,
        mesh_id: &str,
    ) -> Result<FederatedMeshRecord, FederatedRagError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("mesh_id", mesh_id)?;

        let rtxn = self
            .env
            .read_txn()
            .map_err(|e| FederatedRagError::Storage(format!("read txn failed: {e:?}")))?;
        let key = tenant_scoped_key(tenant_id, mesh_id);
        self.meshes
            .get(&rtxn, &key)
            .map_err(|e| FederatedRagError::Storage(format!("mesh get failed: {e:?}")))?
            .ok_or_else(|| {
                FederatedRagError::NotFound(format!(
                    "mesh '{mesh_id}' not found for tenant '{tenant_id}'"
                ))
            })
    }

    pub fn list_meshes(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<FederatedMeshRecord>, FederatedRagError> {
        validate_non_empty("tenant_id", tenant_id)?;

        let rtxn = self
            .env
            .read_txn()
            .map_err(|e| FederatedRagError::Storage(format!("read txn failed: {e:?}")))?;
        let prefix = tenant_prefix(tenant_id);
        let iter = self
            .meshes
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| FederatedRagError::Storage(format!("mesh prefix iter failed: {e:?}")))?;

        let mut results = Vec::new();
        for entry in iter {
            let (_, record) =
                entry.map_err(|e| FederatedRagError::Storage(format!("mesh iter error: {e:?}")))?;
            results.push(record);
        }
        Ok(results)
    }

    pub fn update_mesh(
        &self,
        tenant_id: &str,
        mesh_id: &str,
        input: UpdateFederatedMeshInput,
    ) -> Result<FederatedMeshRecord, FederatedRagError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("mesh_id", mesh_id)?;

        let mut wtxn = self
            .env
            .write_txn()
            .map_err(|e| FederatedRagError::Storage(format!("write txn failed: {e:?}")))?;
        let key = tenant_scoped_key(tenant_id, mesh_id);
        let mut record = self
            .meshes
            .get(&wtxn, &key)
            .map_err(|e| FederatedRagError::Storage(format!("mesh get failed: {e:?}")))?
            .ok_or_else(|| {
                FederatedRagError::NotFound(format!(
                    "mesh '{mesh_id}' not found for tenant '{tenant_id}'"
                ))
            })?;

        if record.version != input.expected_version {
            return Err(FederatedRagError::Conflict(format!(
                "version conflict for mesh '{mesh_id}': expected {}, actual {}",
                input.expected_version, record.version
            )));
        }

        if let Some(mesh_name) = input.mesh_name {
            validate_non_empty("mesh_name", &mesh_name)?;
            record.mesh_name = mesh_name;
        }
        if let Some(mcp_firewall_enabled) = input.mcp_firewall_enabled {
            validate_firewall_enabled(mcp_firewall_enabled)?;
            record.mcp_firewall_enabled = mcp_firewall_enabled;
        }
        if let Some(hedged_timeout_ms) = input.hedged_timeout_ms {
            validate_hedged_timeout(hedged_timeout_ms)?;
            record.hedged_timeout_ms = hedged_timeout_ms;
        }
        if let Some(repos) = input.repos {
            validate_repos(&repos, record.max_fanout_repos)?;
            record.repos = repos;
        }

        let now = now_ms();
        record.version += 1;
        record.updated_at_ms = now;
        record.mesh_digest_sha256 = compute_mesh_digest(
            &record.tenant_id,
            &record.id,
            &record.mesh_name,
            record.mcp_firewall_enabled,
            record.hedged_timeout_ms,
            record.max_fanout_repos,
            &record.repos,
        )?;

        self.meshes
            .put(&mut wtxn, &key, &record)
            .map_err(|e| FederatedRagError::Storage(format!("mesh put failed: {e:?}")))?;

        self.append_event(
            &mut wtxn,
            tenant_id,
            mesh_id,
            now,
            serde_json::json!({
                "action": "updated",
                "mesh_id": record.id,
                "version": record.version,
                "mesh_digest_sha256": record.mesh_digest_sha256,
            }),
        )?;

        wtxn.commit().map_err(|e| FederatedRagError::Storage(format!("commit failed: {e:?}")))?;

        Ok(record)
    }

    pub fn delete_mesh(&self, tenant_id: &str, mesh_id: &str) -> Result<(), FederatedRagError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("mesh_id", mesh_id)?;

        let mut wtxn = self
            .env
            .write_txn()
            .map_err(|e| FederatedRagError::Storage(format!("write txn failed: {e:?}")))?;
        let key = tenant_scoped_key(tenant_id, mesh_id);
        let deleted = self
            .meshes
            .delete(&mut wtxn, &key)
            .map_err(|e| FederatedRagError::Storage(format!("mesh delete failed: {e:?}")))?;

        if !deleted {
            return Err(FederatedRagError::NotFound(format!(
                "mesh '{mesh_id}' not found for tenant '{tenant_id}'"
            )));
        }

        let prefix = tenant_prefix(tenant_id);
        let keys_to_remove: Vec<String> = {
            let iter = self.idempotency.prefix_iter(&wtxn, &prefix).map_err(|e| {
                FederatedRagError::Storage(format!("idempotency prefix iter failed: {e:?}"))
            })?;
            let mut matched = Vec::new();
            for entry in iter {
                let (k, v) = entry.map_err(|e| {
                    FederatedRagError::Storage(format!("idempotency iter error: {e:?}"))
                })?;
                if v == mesh_id {
                    matched.push(k.to_string());
                }
            }
            matched
        };

        for idem_key in keys_to_remove {
            self.idempotency.delete(&mut wtxn, &idem_key).map_err(|e| {
                FederatedRagError::Storage(format!("idempotency delete failed: {e:?}"))
            })?;
        }

        let now = now_ms();
        self.append_event(
            &mut wtxn,
            tenant_id,
            mesh_id,
            now,
            serde_json::json!({
                "action": "deleted",
                "mesh_id": mesh_id,
            }),
        )?;

        wtxn.commit().map_err(|e| FederatedRagError::Storage(format!("commit failed: {e:?}")))?;

        Ok(())
    }

    pub fn federated_query(
        &self,
        tenant_id: &str,
        mesh_id: &str,
        input: FederatedQueryInput,
    ) -> Result<FederatedQueryResult, FederatedRagError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("mesh_id", mesh_id)?;
        validate_non_empty("principal_id", &input.principal_id)?;
        validate_non_empty("query", &input.query)?;
        if input.top_k == 0 {
            return Err(FederatedRagError::Validation("top_k must be greater than 0".to_string()));
        }

        let rtxn = self
            .env
            .read_txn()
            .map_err(|e| FederatedRagError::Storage(format!("read txn failed: {e:?}")))?;
        let key = tenant_scoped_key(tenant_id, mesh_id);
        let mesh = self
            .meshes
            .get(&rtxn, &key)
            .map_err(|e| FederatedRagError::Storage(format!("mesh get failed: {e:?}")))?
            .ok_or_else(|| {
                FederatedRagError::NotFound(format!(
                    "mesh '{mesh_id}' not found for tenant '{tenant_id}'"
                ))
            })?;

        let degraded_mode = self
            .degraded
            .get(&rtxn, tenant_id)
            .map_err(|e| FederatedRagError::Storage(format!("degraded get failed: {e:?}")))?
            .is_some_and(|state| state.degraded);

        let enabled_repos: HashMap<&str, &RepoShardTarget> = mesh
            .repos
            .iter()
            .filter(|repo| repo.enabled)
            .map(|repo| (repo.repo_id.as_str(), repo))
            .collect();

        let mut authorized_hits = Vec::new();
        let mut dropped_unauthorized_count = 0usize;
        let mut hedged_timeout_cut_count = 0usize;

        for hit in input.candidate_hits {
            let is_authorized = enabled_repos.get(hit.repo_id.as_str()).is_some_and(|repo| {
                repo.allowed_principals.iter().any(|principal| principal == &input.principal_id)
            });

            if !is_authorized {
                dropped_unauthorized_count += 1;
                continue;
            }

            if hit.latency_ms > mesh.hedged_timeout_ms {
                hedged_timeout_cut_count += 1;
                continue;
            }

            authorized_hits.push(hit);
        }

        authorized_hits.sort_by(|a, b| b.score.total_cmp(&a.score));
        authorized_hits.truncate(input.top_k);

        let sla_under_45ms =
            authorized_hits.iter().all(|hit| hit.latency_ms < SLA_LATENCY_MS_THRESHOLD);

        Ok(FederatedQueryResult {
            mesh_id: mesh.id,
            authorized_hits,
            dropped_unauthorized_count,
            hedged_timeout_cut_count,
            sla_under_45ms,
            degraded_mode,
        })
    }

    pub fn set_degraded_mode(
        &self,
        tenant_id: &str,
        degraded: bool,
        reason: &str,
    ) -> Result<DegradedModeState, FederatedRagError> {
        validate_non_empty("tenant_id", tenant_id)?;

        let now = now_ms();
        let state = DegradedModeState {
            tenant_id: tenant_id.to_string(),
            degraded,
            reason: reason.to_string(),
            updated_at_ms: now,
        };

        let mut wtxn = self
            .env
            .write_txn()
            .map_err(|e| FederatedRagError::Storage(format!("write txn failed: {e:?}")))?;
        self.degraded
            .put(&mut wtxn, tenant_id, &state)
            .map_err(|e| FederatedRagError::Storage(format!("degraded put failed: {e:?}")))?;

        self.append_event(
            &mut wtxn,
            tenant_id,
            "degraded_mode",
            now,
            serde_json::json!({
                "action": "degraded_mode_changed",
                "degraded": state.degraded,
                "reason": state.reason,
            }),
        )?;

        wtxn.commit().map_err(|e| FederatedRagError::Storage(format!("commit failed: {e:?}")))?;

        Ok(state)
    }

    pub fn is_degraded(&self, tenant_id: &str) -> Result<bool, FederatedRagError> {
        validate_non_empty("tenant_id", tenant_id)?;

        let rtxn = self
            .env
            .read_txn()
            .map_err(|e| FederatedRagError::Storage(format!("read txn failed: {e:?}")))?;
        Ok(self
            .degraded
            .get(&rtxn, tenant_id)
            .map_err(|e| FederatedRagError::Storage(format!("degraded get failed: {e:?}")))?
            .is_some_and(|state| state.degraded))
    }

    pub fn list_events(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<CloudEventEnvelope>, FederatedRagError> {
        validate_non_empty("tenant_id", tenant_id)?;

        let rtxn = self
            .env
            .read_txn()
            .map_err(|e| FederatedRagError::Storage(format!("read txn failed: {e:?}")))?;
        let prefix = tenant_prefix(tenant_id);
        let iter = self
            .events
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| FederatedRagError::Storage(format!("event prefix iter failed: {e:?}")))?;

        let mut events = Vec::new();
        for entry in iter {
            let (_, envelope) = entry
                .map_err(|e| FederatedRagError::Storage(format!("event iter error: {e:?}")))?;
            events.push(envelope);
        }
        Ok(events)
    }

    fn append_event(
        &self,
        wtxn: &mut heed::RwTxn<'_>,
        tenant_id: &str,
        subject: &str,
        time_ms: u64,
        data: serde_json::Value,
    ) -> Result<(), FederatedRagError> {
        let event_id = Uuid::new_v4().to_string();
        let envelope = CloudEventEnvelope {
            specversion: "1.0".to_string(),
            id: event_id.clone(),
            source: "granola-federated-rag-mcp".to_string(),
            event_type: EVENT_TYPE.to_string(),
            tenant_id: tenant_id.to_string(),
            subject: subject.to_string(),
            time_ms,
            data,
        };
        let key = format!("{tenant_id}\0{time_ms:020}\0{event_id}");
        self.events
            .put(wtxn, &key, &envelope)
            .map_err(|e| FederatedRagError::Storage(format!("event put failed: {e:?}")))?;
        Ok(())
    }
}

fn tenant_prefix(tenant_id: &str) -> String {
    format!("{tenant_id}\0")
}

fn tenant_scoped_key(tenant_id: &str, item_id: &str) -> String {
    format!("{tenant_id}\0{item_id}")
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn validate_non_empty(field: &str, value: &str) -> Result<(), FederatedRagError> {
    if value.trim().is_empty() {
        return Err(FederatedRagError::Validation(format!("{field} must not be empty")));
    }
    Ok(())
}

fn validate_firewall_enabled(enabled: bool) -> Result<(), FederatedRagError> {
    if !enabled {
        return Err(FederatedRagError::Validation("mcp_firewall_enabled must be true".to_string()));
    }
    Ok(())
}

fn validate_max_fanout(max_fanout_repos: usize) -> Result<(), FederatedRagError> {
    if !(1..=MAX_REPOS_LIMIT).contains(&max_fanout_repos) {
        return Err(FederatedRagError::Validation(format!(
            "max_fanout_repos must be in 1..={MAX_REPOS_LIMIT}, got {max_fanout_repos}"
        )));
    }
    Ok(())
}

fn validate_hedged_timeout(hedged_timeout_ms: u64) -> Result<(), FederatedRagError> {
    if !(MIN_HEDGED_TIMEOUT_MS..=MAX_HEDGED_TIMEOUT_MS).contains(&hedged_timeout_ms) {
        return Err(FederatedRagError::Validation(format!(
            "hedged_timeout_ms must be in {MIN_HEDGED_TIMEOUT_MS}..={MAX_HEDGED_TIMEOUT_MS}, got {hedged_timeout_ms}"
        )));
    }
    Ok(())
}

fn validate_repos(
    repos: &[RepoShardTarget],
    max_fanout_repos: usize,
) -> Result<(), FederatedRagError> {
    if repos.len() > max_fanout_repos {
        return Err(FederatedRagError::Validation(format!(
            "repos count {} exceeds max_fanout_repos {}",
            repos.len(),
            max_fanout_repos
        )));
    }
    let mut seen_repo_ids = HashSet::with_capacity(repos.len());
    for repo in repos {
        validate_non_empty("repo_id", &repo.repo_id)?;
        validate_non_empty("index_uid", &repo.index_uid)?;
        if !repo.p95_latency_ms.is_finite() || repo.p95_latency_ms < 0.0 {
            return Err(FederatedRagError::Validation(format!(
                "invalid p95_latency_ms for repo '{}': {}",
                repo.repo_id, repo.p95_latency_ms
            )));
        }
        if !seen_repo_ids.insert(repo.repo_id.as_str()) {
            return Err(FederatedRagError::Validation(format!(
                "duplicate repo_id '{}'",
                repo.repo_id
            )));
        }
    }
    Ok(())
}

fn compute_mesh_digest(
    tenant_id: &str,
    id: &str,
    mesh_name: &str,
    mcp_firewall_enabled: bool,
    hedged_timeout_ms: u64,
    max_fanout_repos: usize,
    repos: &[RepoShardTarget],
) -> Result<String, FederatedRagError> {
    let payload = serde_json::json!({
        "tenant_id": tenant_id,
        "id": id,
        "mesh_name": mesh_name,
        "mcp_firewall_enabled": mcp_firewall_enabled,
        "hedged_timeout_ms": hedged_timeout_ms,
        "max_fanout_repos": max_fanout_repos,
        "repos": repos,
    });
    let bytes = serde_json::to_vec(&payload)
        .map_err(|e| FederatedRagError::Storage(format!("digest serialization failed: {e}")))?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    Ok(hex::encode(hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn sample_repo(id: &str, principals: &[&str], enabled: bool) -> RepoShardTarget {
        RepoShardTarget {
            repo_id: id.to_string(),
            index_uid: format!("idx-{id}"),
            allowed_principals: principals.iter().map(|p| (*p).to_string()).collect(),
            p95_latency_ms: 18.5,
            enabled,
        }
    }

    fn sample_create_input(
        max_fanout_repos: usize,
        repos: Vec<RepoShardTarget>,
    ) -> CreateFederatedMeshInput {
        CreateFederatedMeshInput {
            id: None,
            mesh_name: "prod-federated-mesh".to_string(),
            mcp_firewall_enabled: true,
            hedged_timeout_ms: 40,
            max_fanout_repos,
            repos,
        }
    }

    #[test]
    fn crud_and_reopen_persist_state() {
        let dir = tempdir().expect("tempdir");
        let created_id: String;
        let created_digest: String;

        {
            let store = FederatedRagStore::open(dir.path()).expect("open store");
            assert_eq!(
                store.schema_version().expect("schema version"),
                Some(SCHEMA_VERSION.to_string())
            );
            let input = sample_create_input(10, vec![sample_repo("repo-a", &["alice"], true)]);
            let (rec, created) =
                store.create_mesh("tenant-1", "idem-1", input).expect("create mesh");
            assert!(created);
            assert_eq!(rec.version, 1);
            assert_eq!(rec.tenant_id, "tenant-1");
            created_id = rec.id;
            created_digest = rec.mesh_digest_sha256;
        }

        let store = FederatedRagStore::open(dir.path()).expect("reopen store");
        let fetched = store.get_mesh("tenant-1", &created_id).expect("get after reopen");
        assert_eq!(fetched.id, created_id);
        assert_eq!(fetched.mesh_digest_sha256, created_digest);

        let list = store.list_meshes("tenant-1").expect("list meshes");
        assert_eq!(list.len(), 1);

        let updated = store
            .update_mesh(
                "tenant-1",
                &created_id,
                UpdateFederatedMeshInput {
                    expected_version: 1,
                    mesh_name: Some("prod-mesh-v2".to_string()),
                    mcp_firewall_enabled: Some(true),
                    hedged_timeout_ms: Some(35),
                    repos: None,
                },
            )
            .expect("update mesh");
        assert_eq!(updated.version, 2);
        assert_eq!(updated.mesh_name, "prod-mesh-v2");
        assert_eq!(updated.hedged_timeout_ms, 35);
        assert_ne!(updated.mesh_digest_sha256, created_digest);
    }

    #[test]
    fn enforces_43_repo_fanout_cap() {
        let dir = tempdir().expect("tempdir");
        let store = FederatedRagStore::open(dir.path()).expect("open store");

        let repos_43: Vec<RepoShardTarget> =
            (0..43).map(|i| sample_repo(&format!("repo-{i:02}"), &["alice"], true)).collect();
        let (rec, created) = store
            .create_mesh("tenant-1", "idem-43", sample_create_input(43, repos_43))
            .expect("43 repos should succeed");
        assert!(created);
        assert_eq!(rec.repos.len(), 43);

        let err_zero = store
            .create_mesh("tenant-1", "idem-0", sample_create_input(0, vec![]))
            .expect_err("0 max_fanout must fail");
        assert!(matches!(err_zero, FederatedRagError::Validation(_)));

        let err_44 = store
            .create_mesh("tenant-1", "idem-44", sample_create_input(44, vec![]))
            .expect_err("44 max_fanout must fail");
        assert!(matches!(err_44, FederatedRagError::Validation(_)));

        let repos_44: Vec<RepoShardTarget> =
            (0..44).map(|i| sample_repo(&format!("r-{i:02}"), &["alice"], true)).collect();
        let err_repos_exceed = store
            .create_mesh("tenant-1", "idem-repos-44", sample_create_input(43, repos_44))
            .expect_err("44 repos exceeding max_fanout 43 must fail");
        assert!(matches!(err_repos_exceed, FederatedRagError::Validation(_)));
    }

    #[test]
    fn rejects_disabled_mcp_firewall_and_bad_timeouts() {
        let dir = tempdir().expect("tempdir");
        let store = FederatedRagStore::open(dir.path()).expect("open store");

        let mut no_fw = sample_create_input(5, vec![]);
        no_fw.mcp_firewall_enabled = false;
        assert!(matches!(
            store.create_mesh("t1", "k1", no_fw),
            Err(FederatedRagError::Validation(_))
        ));

        let mut too_low = sample_create_input(5, vec![]);
        too_low.hedged_timeout_ms = 4;
        assert!(matches!(
            store.create_mesh("t1", "k2", too_low),
            Err(FederatedRagError::Validation(_))
        ));

        let mut too_high = sample_create_input(5, vec![]);
        too_high.hedged_timeout_ms = 5001;
        assert!(matches!(
            store.create_mesh("t1", "k3", too_high),
            Err(FederatedRagError::Validation(_))
        ));
    }

    #[test]
    fn r22_per_repo_acl_zero_leakage_filtering() {
        let dir = tempdir().expect("tempdir");
        let store = FederatedRagStore::open(dir.path()).expect("open store");

        let repos = vec![
            sample_repo("public-repo", &["alice", "bob"], true),
            sample_repo("secret-repo", &["alice"], true),
            sample_repo("disabled-repo", &["alice", "bob"], false),
        ];
        let (mesh, _) = store
            .create_mesh("tenant-1", "idem-acl", sample_create_input(5, repos))
            .expect("create mesh");

        let res = store
            .federated_query(
                "tenant-1",
                &mesh.id,
                FederatedQueryInput {
                    principal_id: "bob".to_string(),
                    query: "architecture".to_string(),
                    candidate_hits: vec![
                        FederatedQueryHit {
                            repo_id: "public-repo".to_string(),
                            doc_id: "d1".to_string(),
                            score: 0.72,
                            latency_ms: 12,
                        },
                        FederatedQueryHit {
                            repo_id: "secret-repo".to_string(),
                            doc_id: "d2".to_string(),
                            score: 0.99,
                            latency_ms: 8,
                        },
                        FederatedQueryHit {
                            repo_id: "disabled-repo".to_string(),
                            doc_id: "d3".to_string(),
                            score: 0.95,
                            latency_ms: 10,
                        },
                        FederatedQueryHit {
                            repo_id: "unknown-repo".to_string(),
                            doc_id: "d4".to_string(),
                            score: 0.91,
                            latency_ms: 5,
                        },
                    ],
                    top_k: 10,
                },
            )
            .expect("query");

        assert_eq!(res.authorized_hits.len(), 1);
        assert_eq!(res.authorized_hits[0].repo_id, "public-repo");
        assert_eq!(res.authorized_hits[0].doc_id, "d1");
        assert_eq!(res.dropped_unauthorized_count, 3);
        assert_eq!(res.hedged_timeout_cut_count, 0);
        assert!(res.sla_under_45ms);
        assert!(!res.degraded_mode);
    }

    #[test]
    fn hedged_tail_timeout_cuts_slow_hits_and_sorts_desc() {
        let dir = tempdir().expect("tempdir");
        let store = FederatedRagStore::open(dir.path()).expect("open store");

        let mut input = sample_create_input(
            5,
            vec![sample_repo("repo-1", &["alice"], true), sample_repo("repo-2", &["alice"], true)],
        );
        input.hedged_timeout_ms = 40;
        let (mesh, _) = store.create_mesh("tenant-1", "idem-hedge", input).expect("create mesh");

        let res = store
            .federated_query(
                "tenant-1",
                &mesh.id,
                FederatedQueryInput {
                    principal_id: "alice".to_string(),
                    query: "vector search".to_string(),
                    candidate_hits: vec![
                        FederatedQueryHit {
                            repo_id: "repo-1".to_string(),
                            doc_id: "low".to_string(),
                            score: 0.40,
                            latency_ms: 20,
                        },
                        FederatedQueryHit {
                            repo_id: "repo-2".to_string(),
                            doc_id: "tail-cut".to_string(),
                            score: 0.99,
                            latency_ms: 41,
                        },
                        FederatedQueryHit {
                            repo_id: "repo-2".to_string(),
                            doc_id: "high".to_string(),
                            score: 0.88,
                            latency_ms: 40,
                        },
                    ],
                    top_k: 5,
                },
            )
            .expect("query");

        assert_eq!(res.dropped_unauthorized_count, 0);
        assert_eq!(res.hedged_timeout_cut_count, 1);
        assert_eq!(res.authorized_hits.len(), 2);
        assert_eq!(res.authorized_hits[0].doc_id, "high");
        assert_eq!(res.authorized_hits[1].doc_id, "low");
        assert!(res.sla_under_45ms);
    }

    #[test]
    fn sla_flag_false_when_authorized_hit_reaches_45ms() {
        let dir = tempdir().expect("tempdir");
        let store = FederatedRagStore::open(dir.path()).expect("open store");

        let mut input = sample_create_input(5, vec![sample_repo("repo-1", &["alice"], true)]);
        input.hedged_timeout_ms = 100;
        let (mesh, _) = store.create_mesh("tenant-1", "idem-sla", input).expect("create mesh");

        let res = store
            .federated_query(
                "tenant-1",
                &mesh.id,
                FederatedQueryInput {
                    principal_id: "alice".to_string(),
                    query: "slow ok".to_string(),
                    candidate_hits: vec![FederatedQueryHit {
                        repo_id: "repo-1".to_string(),
                        doc_id: "d-45".to_string(),
                        score: 0.9,
                        latency_ms: 45,
                    }],
                    top_k: 5,
                },
            )
            .expect("query");

        assert_eq!(res.authorized_hits.len(), 1);
        assert!(!res.sla_under_45ms);
    }

    #[test]
    fn idempotency_replay_returns_existing_record() {
        let dir = tempdir().expect("tempdir");
        let store = FederatedRagStore::open(dir.path()).expect("open store");

        let input = sample_create_input(5, vec![sample_repo("repo-a", &["alice"], true)]);
        let (first, created_first) =
            store.create_mesh("tenant-1", "idem-same", input.clone()).expect("first create");
        let (second, created_second) =
            store.create_mesh("tenant-1", "idem-same", input).expect("replay create");

        assert!(created_first);
        assert!(!created_second);
        assert_eq!(first, second);
        assert_eq!(store.list_meshes("tenant-1").expect("list").len(), 1);
        assert_eq!(store.list_events("tenant-1").expect("events").len(), 1);
    }

    #[test]
    fn optimistic_locking_conflict_on_stale_version() {
        let dir = tempdir().expect("tempdir");
        let store = FederatedRagStore::open(dir.path()).expect("open store");

        let (mesh, _) = store
            .create_mesh("tenant-1", "idem-lock", sample_create_input(5, vec![]))
            .expect("create");

        let updated = store
            .update_mesh(
                "tenant-1",
                &mesh.id,
                UpdateFederatedMeshInput {
                    expected_version: 1,
                    mesh_name: Some("updated-once".to_string()),
                    mcp_firewall_enabled: None,
                    hedged_timeout_ms: None,
                    repos: None,
                },
            )
            .expect("first update");
        assert_eq!(updated.version, 2);

        let err = store
            .update_mesh(
                "tenant-1",
                &mesh.id,
                UpdateFederatedMeshInput {
                    expected_version: 1,
                    mesh_name: Some("stale-update".to_string()),
                    mcp_firewall_enabled: None,
                    hedged_timeout_ms: None,
                    repos: None,
                },
            )
            .expect_err("stale version must conflict");
        assert!(matches!(err, FederatedRagError::Conflict(_)));
    }

    #[test]
    fn cross_tenant_isolation_enforced() {
        let dir = tempdir().expect("tempdir");
        let store = FederatedRagStore::open(dir.path()).expect("open store");

        let (mesh, _) = store
            .create_mesh(
                "tenant-alpha",
                "idem-shared",
                sample_create_input(5, vec![sample_repo("repo-a", &["alice"], true)]),
            )
            .expect("create alpha");

        assert!(matches!(
            store.get_mesh("tenant-beta", &mesh.id),
            Err(FederatedRagError::NotFound(_))
        ));
        assert!(store.list_meshes("tenant-beta").expect("list beta").is_empty());
        assert!(matches!(
            store.delete_mesh("tenant-beta", &mesh.id),
            Err(FederatedRagError::NotFound(_))
        ));
        assert!(matches!(
            store.federated_query(
                "tenant-beta",
                &mesh.id,
                FederatedQueryInput {
                    principal_id: "alice".to_string(),
                    query: "leak".to_string(),
                    candidate_hits: vec![],
                    top_k: 5,
                },
            ),
            Err(FederatedRagError::NotFound(_))
        ));
        assert!(store.list_events("tenant-beta").expect("events beta").is_empty());
    }

    #[test]
    fn delete_without_resurrection_cascades_idempotency_and_preserves_events() {
        let dir = tempdir().expect("tempdir");
        let store = FederatedRagStore::open(dir.path()).expect("open store");

        let mut input = sample_create_input(5, vec![sample_repo("repo-a", &["alice"], true)]);
        input.id = Some("mesh-fixed-id".to_string());
        let (mesh, created) =
            store.create_mesh("tenant-1", "idem-del", input.clone()).expect("create");
        assert!(created);
        assert_eq!(mesh.id, "mesh-fixed-id");

        store.delete_mesh("tenant-1", "mesh-fixed-id").expect("delete");
        assert!(matches!(
            store.get_mesh("tenant-1", "mesh-fixed-id"),
            Err(FederatedRagError::NotFound(_))
        ));

        let events = store.list_events("tenant-1").expect("events after delete");
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].event_type, EVENT_TYPE);
        assert_eq!(events[0].data["action"], "created");
        assert_eq!(events[1].data["action"], "deleted");

        let (recreated, created_again) = store
            .create_mesh("tenant-1", "idem-del", input)
            .expect("recreate with same idempotency key after delete");
        assert!(created_again);
        assert_eq!(recreated.version, 1);
    }

    #[test]
    fn degraded_mode_toggle_reflected_in_queries_and_reopen() {
        let dir = tempdir().expect("tempdir");
        let mesh_id: String;

        {
            let store = FederatedRagStore::open(dir.path()).expect("open");
            assert!(!store.is_degraded("tenant-1").expect("default not degraded"));

            let (mesh, _) = store
                .create_mesh(
                    "tenant-1",
                    "idem-deg",
                    sample_create_input(5, vec![sample_repo("repo-a", &["alice"], true)]),
                )
                .expect("create");
            mesh_id = mesh.id;

            let state = store
                .set_degraded_mode("tenant-1", true, "upstream replica lag")
                .expect("set degraded");
            assert!(state.degraded);
            assert_eq!(state.reason, "upstream replica lag");
            assert!(store.is_degraded("tenant-1").expect("is degraded"));
        }

        let store = FederatedRagStore::open(dir.path()).expect("reopen");
        assert!(store.is_degraded("tenant-1").expect("still degraded"));

        let res = store
            .federated_query(
                "tenant-1",
                &mesh_id,
                FederatedQueryInput {
                    principal_id: "alice".to_string(),
                    query: "status".to_string(),
                    candidate_hits: vec![],
                    top_k: 3,
                },
            )
            .expect("query in degraded mode");
        assert!(res.degraded_mode);

        let cleared =
            store.set_degraded_mode("tenant-1", false, "recovered").expect("clear degraded");
        assert!(!cleared.degraded);
        assert!(!store.is_degraded("tenant-1").expect("no longer degraded"));
    }
}
