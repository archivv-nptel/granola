//! R24-F65: Hybrid Cloud / BYOC Kubernetes Operator (`Part of #7`).
//!
//! ACID LMDB-backed control-plane store for managing tenant-isolated Bring Your
//! Own Cloud (BYOC) Kubernetes clusters, deterministic Helm values hashing,
//! Kahn DAG-validated upgrade plans with zero-egress NetworkPolicy manifests,
//! optimistic locking, idempotent creation, per-tenant degraded-mode gating,
//! and immutable CloudEvents 1.0 audit records.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use heed::{types::Str, CommitOrAbort, Database, Env, EnvOpenOptions, WithoutTls};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub const FEATURE_ID: &str = "R24-F65";
pub const SCHEMA_VERSION: &str = "1";
pub const EVENT_SOURCE: &str = "granola://byoc-operator/r24-f65";

const DB_CLUSTERS: &str = "granola_byoc_operator_f65_clusters";
const DB_IDEMPOTENCY: &str = "granola_byoc_operator_f65_idempotency";
const DB_EVENTS: &str = "granola_byoc_operator_f65_events";
const DB_DEGRADED: &str = "granola_byoc_operator_f65_degraded";
const DB_META: &str = "granola_byoc_operator_f65_meta";

const META_SCHEMA_VERSION_KEY: &str = "schema_version";
const DEFAULT_NAMESPACE: &str = "granola-byoc";
const DEFAULT_REPLICAS: u32 = 3;
const DEFAULT_IMAGE_TAG: &str = "1.58.0";

const VALID_CLOUD_PROVIDERS: &[&str] = &["aws", "gcp", "azure", "onprem"];

#[derive(Debug, Error)]
pub enum ByocOperatorError {
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("version conflict: expected {expected}, actual {actual}")]
    VersionConflict { expected: u64, actual: u64 },
    #[error("cycle detected: {0}")]
    CycleDetected(String),
    #[error("degraded: {0}")]
    Degraded(String),
    #[error("storage error: {0}")]
    Storage(String),
}

impl From<heed::Error> for ByocOperatorError {
    fn from(err: heed::Error) -> Self {
        Self::Storage(err.to_string())
    }
}

impl From<serde_json::Error> for ByocOperatorError {
    fn from(err: serde_json::Error) -> Self {
        Self::InvalidInput(format!("json serialization error: {err}"))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ByocCluster {
    pub id: String,
    pub tenant_id: String,
    pub name: String,
    pub cloud_provider: String,
    pub vpc_id: String,
    pub region: String,
    pub namespace: String,
    pub replicas: u32,
    pub image_tag: String,
    pub zero_egress_enforced: bool,
    pub helm_values_sha256: String,
    pub version: u64,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateByocClusterRequest {
    pub name: String,
    pub cloud_provider: String,
    pub vpc_id: String,
    pub region: String,
    pub namespace: Option<String>,
    pub replicas: Option<u32>,
    pub image_tag: Option<String>,
    pub zero_egress_enforced: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateByocClusterRequest {
    pub expected_version: u64,
    pub name: Option<String>,
    pub replicas: Option<u32>,
    pub image_tag: Option<String>,
    pub zero_egress_enforced: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpgradeStep {
    pub step_id: String,
    pub component: String,
    pub depends_on: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlanUpgradeRequest {
    pub target_image_tag: String,
    pub steps: Vec<UpgradeStep>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanUpgradeResponse {
    pub cluster_id: String,
    pub target_image_tag: String,
    pub ordered_steps: Vec<String>,
    pub manifest_yaml: String,
    pub manifest_sha256: String,
    pub zero_egress_verified: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ByocCloudEvent {
    pub specversion: String,
    pub id: String,
    pub source: String,
    pub event_type: String,
    pub tenant_id: String,
    pub subject: String,
    pub time_ms: i64,
    pub data: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ByocDegradedState {
    pub tenant_id: String,
    pub degraded: bool,
    pub updated_at_ms: i64,
}

pub struct ByocOperatorStore {
    env: Env<WithoutTls>,
    clusters: Database<'static, Str, Str>,
    idempotency: Database<'static, Str, Str>,
    events: Database<'static, Str, Str>,
    degraded: Database<'static, Str, Str>,
}

impl ByocOperatorStore {
    pub fn open<P: AsRef<Path>>(dir: P) -> Result<Self, ByocOperatorError> {
        let path = dir.as_ref();
        fs::create_dir_all(path).map_err(|e| ByocOperatorError::Storage(e.to_string()))?;

        let env = unsafe {
            EnvOpenOptions::new()
                .read_txn_without_tls()
                .map_size(64 * 1024 * 1024)
                .max_dbs(8)
                .open(path)?
        };

        let wtxn = env.write_txn()?;
        let CommitOrAbort::Commit((clusters, idempotency, events, degraded, meta)) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, heed::Error> {
                let clusters = dbo.create_database::<Str, Str>(wtxn, Some(DB_CLUSTERS))?;
                let idempotency = dbo.create_database::<Str, Str>(wtxn, Some(DB_IDEMPOTENCY))?;
                let events = dbo.create_database::<Str, Str>(wtxn, Some(DB_EVENTS))?;
                let degraded = dbo.create_database::<Str, Str>(wtxn, Some(DB_DEGRADED))?;
                let meta = dbo.create_database::<Str, Str>(wtxn, Some(DB_META))?;
                Ok(CommitOrAbort::<_, ()>::Commit((clusters, idempotency, events, degraded, meta)))
            })
            .map_err(|e| ByocOperatorError::Storage(format!("lmdb init failed: {e:?}")))?
        else {
            return Err(ByocOperatorError::Storage("lmdb init aborted".to_string()));
        };

        let mut schema_txn = env.write_txn()?;
        match meta.get(&schema_txn, META_SCHEMA_VERSION_KEY)? {
            Some(existing) if existing != SCHEMA_VERSION => {
                return Err(ByocOperatorError::Storage(format!(
                    "unsupported schema version: expected {SCHEMA_VERSION}, found {existing}"
                )));
            }
            Some(_) => {}
            None => {
                meta.put(&mut schema_txn, META_SCHEMA_VERSION_KEY, SCHEMA_VERSION)?;
            }
        }
        schema_txn.commit()?;

        Ok(Self { env, clusters, idempotency, events, degraded })
    }

    pub fn list_clusters(&self, tenant_id: &str) -> Result<Vec<ByocCluster>, ByocOperatorError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        let rtxn = self.env.read_txn()?;
        let prefix = tenant_prefix(tenant_id);
        let mut out = Vec::new();
        for item in self.clusters.prefix_iter(&rtxn, &prefix)? {
            let (_key, raw) = item?;
            let cluster: ByocCluster = serde_json::from_str(raw)?;
            if cluster.tenant_id == tenant_id {
                out.push(cluster);
            }
        }
        out.sort_by(|a, b| a.created_at_ms.cmp(&b.created_at_ms).then_with(|| a.id.cmp(&b.id)));
        Ok(out)
    }

    pub fn get_cluster(&self, tenant_id: &str, id: &str) -> Result<ByocCluster, ByocOperatorError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(id, "id")?;
        let rtxn = self.env.read_txn()?;
        let key = composite_key(tenant_id, id);
        let raw = self
            .clusters
            .get(&rtxn, &key)?
            .ok_or_else(|| ByocOperatorError::NotFound(format!("cluster {id} not found")))?;
        let cluster: ByocCluster = serde_json::from_str(raw)?;
        Ok(cluster)
    }

    pub fn create_cluster(
        &self,
        tenant_id: &str,
        actor: &str,
        idempotency_key: Option<&str>,
        req: CreateByocClusterRequest,
    ) -> Result<ByocCluster, ByocOperatorError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(actor, "actor")?;

        let name = trim_required(&req.name, "name")?;
        let cloud_provider = normalize_cloud_provider(&req.cloud_provider)?;
        let vpc_id = trim_required(&req.vpc_id, "vpc_id")?;
        let region = trim_required(&req.region, "region")?;
        let namespace = match req.namespace {
            Some(ns) => trim_required(&ns, "namespace")?,
            None => DEFAULT_NAMESPACE.to_string(),
        };
        let replicas = req.replicas.unwrap_or(DEFAULT_REPLICAS);
        if replicas < 1 {
            return Err(ByocOperatorError::InvalidInput("replicas must be >= 1".to_string()));
        }
        let image_tag = match req.image_tag {
            Some(tag) => trim_required(&tag, "image_tag")?,
            None => DEFAULT_IMAGE_TAG.to_string(),
        };
        let zero_egress_enforced = req.zero_egress_enforced.unwrap_or(true);

        let trimmed_idemp = idempotency_key.map(str::trim).filter(|k| !k.is_empty());

        let mut wtxn = self.env.write_txn()?;
        if let Some(ikey) = trimmed_idemp {
            let scoped_ikey = composite_key(tenant_id, ikey);
            if let Some(existing_id) = self.idempotency.get(&wtxn, &scoped_ikey)? {
                let ckey = composite_key(tenant_id, existing_id);
                if let Some(raw) = self.clusters.get(&wtxn, &ckey)? {
                    let existing: ByocCluster = serde_json::from_str(raw)?;
                    return Ok(existing);
                }
            }
        }

        let id = Uuid::new_v4().to_string();
        let now_ms = now_epoch_ms();
        let helm_values_sha256 = compute_helm_values_sha256(
            tenant_id,
            &id,
            &name,
            &cloud_provider,
            &vpc_id,
            &region,
            &namespace,
            replicas,
            &image_tag,
            zero_egress_enforced,
        );

        let cluster = ByocCluster {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            name,
            cloud_provider,
            vpc_id,
            region,
            namespace,
            replicas,
            image_tag,
            zero_egress_enforced,
            helm_values_sha256,
            version: 1,
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
        };

        let ckey = composite_key(tenant_id, &id);
        let serialized = serde_json::to_string(&cluster)?;
        self.clusters.put(&mut wtxn, &ckey, &serialized)?;

        if let Some(ikey) = trimmed_idemp {
            let scoped_ikey = composite_key(tenant_id, ikey);
            self.idempotency.put(&mut wtxn, &scoped_ikey, &id)?;
        }

        let event_data = serde_json::json!({
            "actor": actor,
            "cloud_provider": cluster.cloud_provider,
            "region": cluster.region,
            "vpc_id": cluster.vpc_id,
            "namespace": cluster.namespace,
            "replicas": cluster.replicas,
            "image_tag": cluster.image_tag,
            "zero_egress_enforced": cluster.zero_egress_enforced,
            "helm_values_sha256": cluster.helm_values_sha256,
            "version": cluster.version,
        });
        self.append_event(&mut wtxn, tenant_id, &id, "byoc.cluster.created", now_ms, event_data)?;

        wtxn.commit()?;
        Ok(cluster)
    }

    pub fn update_cluster(
        &self,
        tenant_id: &str,
        actor: &str,
        id: &str,
        req: UpdateByocClusterRequest,
    ) -> Result<ByocCluster, ByocOperatorError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(actor, "actor")?;
        validate_non_empty(id, "id")?;

        let mut wtxn = self.env.write_txn()?;
        let ckey = composite_key(tenant_id, id);
        let raw = self
            .clusters
            .get(&wtxn, &ckey)?
            .ok_or_else(|| ByocOperatorError::NotFound(format!("cluster {id} not found")))?;
        let mut cluster: ByocCluster = serde_json::from_str(raw)?;

        if cluster.version != req.expected_version {
            return Err(ByocOperatorError::VersionConflict {
                expected: req.expected_version,
                actual: cluster.version,
            });
        }

        if let Some(name) = req.name {
            cluster.name = trim_required(&name, "name")?;
        }
        if let Some(replicas) = req.replicas {
            if replicas < 1 {
                return Err(ByocOperatorError::InvalidInput("replicas must be >= 1".to_string()));
            }
            cluster.replicas = replicas;
        }
        if let Some(image_tag) = req.image_tag {
            cluster.image_tag = trim_required(&image_tag, "image_tag")?;
        }
        if let Some(zero_egress_enforced) = req.zero_egress_enforced {
            cluster.zero_egress_enforced = zero_egress_enforced;
        }

        cluster.helm_values_sha256 = compute_helm_values_sha256(
            &cluster.tenant_id,
            &cluster.id,
            &cluster.name,
            &cluster.cloud_provider,
            &cluster.vpc_id,
            &cluster.region,
            &cluster.namespace,
            cluster.replicas,
            &cluster.image_tag,
            cluster.zero_egress_enforced,
        );
        cluster.version += 1;
        cluster.updated_at_ms = now_epoch_ms();

        let serialized = serde_json::to_string(&cluster)?;
        self.clusters.put(&mut wtxn, &ckey, &serialized)?;

        let event_data = serde_json::json!({
            "actor": actor,
            "name": cluster.name,
            "replicas": cluster.replicas,
            "image_tag": cluster.image_tag,
            "zero_egress_enforced": cluster.zero_egress_enforced,
            "helm_values_sha256": cluster.helm_values_sha256,
            "version": cluster.version,
        });
        self.append_event(
            &mut wtxn,
            tenant_id,
            id,
            "byoc.cluster.updated",
            cluster.updated_at_ms,
            event_data,
        )?;

        wtxn.commit()?;
        Ok(cluster)
    }

    pub fn delete_cluster(
        &self,
        tenant_id: &str,
        actor: &str,
        id: &str,
    ) -> Result<(), ByocOperatorError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(actor, "actor")?;
        validate_non_empty(id, "id")?;

        let mut wtxn = self.env.write_txn()?;
        let ckey = composite_key(tenant_id, id);
        if !self.clusters.delete(&mut wtxn, &ckey)? {
            return Err(ByocOperatorError::NotFound(format!("cluster {id} not found")));
        }

        // Cascade-delete idempotency entries pointing to this cluster within the tenant.
        let prefix = tenant_prefix(tenant_id);
        let mut stale_idemp_keys = Vec::new();
        for item in self.idempotency.prefix_iter(&wtxn, &prefix)? {
            let (ikey, target_id) = item?;
            if target_id == id {
                stale_idemp_keys.push(ikey.to_string());
            }
        }
        for stale_key in stale_idemp_keys {
            self.idempotency.delete(&mut wtxn, &stale_key)?;
        }

        let now_ms = now_epoch_ms();
        let event_data = serde_json::json!({
            "actor": actor,
            "cluster_id": id,
        });
        self.append_event(&mut wtxn, tenant_id, id, "byoc.cluster.deleted", now_ms, event_data)?;

        wtxn.commit()?;
        Ok(())
    }

    pub fn plan_upgrade(
        &self,
        tenant_id: &str,
        actor: &str,
        id: &str,
        req: PlanUpgradeRequest,
    ) -> Result<PlanUpgradeResponse, ByocOperatorError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(actor, "actor")?;
        validate_non_empty(id, "id")?;
        let target_image_tag = trim_required(&req.target_image_tag, "target_image_tag")?;

        let mut wtxn = self.env.write_txn()?;
        if self.read_degraded_in_txn(&wtxn, tenant_id)? {
            return Err(ByocOperatorError::Degraded(format!(
                "tenant {tenant_id} is currently in degraded mode; upgrade planning paused"
            )));
        }

        let ckey = composite_key(tenant_id, id);
        let raw = self
            .clusters
            .get(&wtxn, &ckey)?
            .ok_or_else(|| ByocOperatorError::NotFound(format!("cluster {id} not found")))?;
        let cluster: ByocCluster = serde_json::from_str(raw)?;

        let ordered_steps = kahn_topological_sort(&req.steps)?;
        let step_components: BTreeMap<String, String> = req
            .steps
            .iter()
            .map(|s| (s.step_id.trim().to_string(), s.component.trim().to_string()))
            .collect();

        let manifest_yaml =
            render_upgrade_manifest(&cluster, &target_image_tag, &ordered_steps, &step_components);
        let manifest_sha256 = sha256_hex(manifest_yaml.as_bytes());
        let zero_egress_verified = cluster.zero_egress_enforced;

        let now_ms = now_epoch_ms();
        let event_data = serde_json::json!({
            "actor": actor,
            "target_image_tag": target_image_tag,
            "ordered_steps": ordered_steps,
            "manifest_sha256": manifest_sha256,
            "zero_egress_verified": zero_egress_verified,
        });
        self.append_event(&mut wtxn, tenant_id, id, "byoc.upgrade.planned", now_ms, event_data)?;

        wtxn.commit()?;
        Ok(PlanUpgradeResponse {
            cluster_id: cluster.id,
            target_image_tag,
            ordered_steps,
            manifest_yaml,
            manifest_sha256,
            zero_egress_verified,
        })
    }

    pub fn list_events(&self, tenant_id: &str) -> Result<Vec<ByocCloudEvent>, ByocOperatorError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        let rtxn = self.env.read_txn()?;
        let prefix = tenant_prefix(tenant_id);
        let mut out = Vec::new();
        for item in self.events.prefix_iter(&rtxn, &prefix)? {
            let (_key, raw) = item?;
            let event: ByocCloudEvent = serde_json::from_str(raw)?;
            if event.tenant_id == tenant_id {
                out.push(event);
            }
        }
        out.sort_by(|a, b| a.time_ms.cmp(&b.time_ms).then_with(|| a.id.cmp(&b.id)));
        Ok(out)
    }

    pub fn set_degraded(
        &self,
        tenant_id: &str,
        actor: &str,
        degraded: bool,
    ) -> Result<ByocDegradedState, ByocOperatorError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(actor, "actor")?;

        let now_ms = now_epoch_ms();
        let state =
            ByocDegradedState { tenant_id: tenant_id.to_string(), degraded, updated_at_ms: now_ms };

        let mut wtxn = self.env.write_txn()?;
        let dkey = composite_key(tenant_id, "state");
        let serialized = serde_json::to_string(&state)?;
        self.degraded.put(&mut wtxn, &dkey, &serialized)?;

        let event_data = serde_json::json!({
            "actor": actor,
            "degraded": degraded,
        });
        self.append_event(
            &mut wtxn,
            tenant_id,
            tenant_id,
            "byoc.tenant.degraded_state_changed",
            now_ms,
            event_data,
        )?;

        wtxn.commit()?;
        Ok(state)
    }

    pub fn is_degraded(&self, tenant_id: &str) -> Result<bool, ByocOperatorError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        let rtxn = self.env.read_txn()?;
        self.read_degraded_in_txn(&rtxn, tenant_id)
    }

    fn read_degraded_in_txn(
        &self,
        txn: &heed::RoTxn<'_>,
        tenant_id: &str,
    ) -> Result<bool, ByocOperatorError> {
        let dkey = composite_key(tenant_id, "state");
        match self.degraded.get(txn, &dkey)? {
            Some(raw) => {
                let state: ByocDegradedState = serde_json::from_str(raw)?;
                Ok(state.degraded)
            }
            None => Ok(false),
        }
    }

    fn append_event(
        &self,
        wtxn: &mut heed::RwTxn<'_>,
        tenant_id: &str,
        subject: &str,
        event_type: &str,
        time_ms: i64,
        data: serde_json::Value,
    ) -> Result<(), ByocOperatorError> {
        let event_id = Uuid::new_v4().to_string();
        let event = ByocCloudEvent {
            specversion: "1.0".to_string(),
            id: event_id.clone(),
            source: EVENT_SOURCE.to_string(),
            event_type: event_type.to_string(),
            tenant_id: tenant_id.to_string(),
            subject: subject.to_string(),
            time_ms,
            data,
        };
        let suffix = format!("{time_ms:020}::{event_id}");
        let ekey = composite_key(tenant_id, &suffix);
        let serialized = serde_json::to_string(&event)?;
        self.events.put(wtxn, &ekey, &serialized)?;
        Ok(())
    }
}

fn tenant_prefix(tenant_id: &str) -> String {
    format!("{tenant_id}::")
}

fn composite_key(tenant_id: &str, id: &str) -> String {
    format!("{tenant_id}::{id}")
}

fn validate_non_empty(value: &str, field: &str) -> Result<(), ByocOperatorError> {
    if value.trim().is_empty() {
        return Err(ByocOperatorError::InvalidInput(format!("{field} must not be empty")));
    }
    Ok(())
}

fn trim_required(value: &str, field: &str) -> Result<String, ByocOperatorError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(ByocOperatorError::InvalidInput(format!("{field} must not be empty")));
    }
    Ok(trimmed.to_string())
}

fn normalize_cloud_provider(raw: &str) -> Result<String, ByocOperatorError> {
    let normalized = raw.trim().to_ascii_lowercase();
    if VALID_CLOUD_PROVIDERS.contains(&normalized.as_str()) {
        Ok(normalized)
    } else {
        Err(ByocOperatorError::InvalidInput(format!(
            "cloud_provider must be one of aws|gcp|azure|onprem, got '{raw}'"
        )))
    }
}

fn now_epoch_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

#[allow(clippy::too_many_arguments)]
fn compute_helm_values_sha256(
    tenant_id: &str,
    cluster_id: &str,
    name: &str,
    cloud_provider: &str,
    vpc_id: &str,
    region: &str,
    namespace: &str,
    replicas: u32,
    image_tag: &str,
    zero_egress_enforced: bool,
) -> String {
    let rendered = format!(
        "tenantId: {tenant_id}\n\
         clusterId: {cluster_id}\n\
         name: {name}\n\
         cloudProvider: {cloud_provider}\n\
         vpcId: {vpc_id}\n\
         region: {region}\n\
         namespace: {namespace}\n\
         replicas: {replicas}\n\
         image:\n\
           tag: \"{image_tag}\"\n\
         networkPolicy:\n\
           zeroEgress: {zero_egress_enforced}\n"
    );
    sha256_hex(rendered.as_bytes())
}

/// Validates and topologically sorts upgrade steps using Kahn's algorithm.
/// Uses a `BTreeSet` queue so execution order is deterministic across runs.
fn kahn_topological_sort(steps: &[UpgradeStep]) -> Result<Vec<String>, ByocOperatorError> {
    let mut step_ids = BTreeSet::new();
    for step in steps {
        let sid = trim_required(&step.step_id, "step_id")?;
        trim_required(&step.component, "component")?;
        if !step_ids.insert(sid.clone()) {
            return Err(ByocOperatorError::InvalidInput(format!("duplicate step_id: '{sid}'")));
        }
    }

    let mut in_degree: BTreeMap<String, usize> =
        step_ids.iter().map(|id| (id.clone(), 0)).collect();
    let mut adjacency: BTreeMap<String, Vec<String>> =
        step_ids.iter().map(|id| (id.clone(), Vec::new())).collect();

    for step in steps {
        let sid = step.step_id.trim();
        let mut unique_deps = BTreeSet::new();
        for dep in &step.depends_on {
            let dep_id = dep.trim();
            if dep_id.is_empty() {
                return Err(ByocOperatorError::CycleDetected(format!(
                    "step '{sid}' contains an empty dependency"
                )));
            }
            if dep_id == sid {
                return Err(ByocOperatorError::CycleDetected(format!(
                    "step '{sid}' cannot depend on itself"
                )));
            }
            if !step_ids.contains(dep_id) {
                return Err(ByocOperatorError::CycleDetected(format!(
                    "missing dependency '{dep_id}' referenced by step '{sid}'"
                )));
            }
            if unique_deps.insert(dep_id.to_string()) {
                adjacency
                    .get_mut(dep_id)
                    .expect("dep_id checked in step_ids")
                    .push(sid.to_string());
                *in_degree.get_mut(sid).expect("sid checked in step_ids") += 1;
            }
        }
    }

    let mut ready: BTreeSet<String> = in_degree
        .iter()
        .filter_map(|(id, &deg)| if deg == 0 { Some(id.clone()) } else { None })
        .collect();

    let mut ordered = Vec::with_capacity(step_ids.len());
    while let Some(current) = ready.pop_first() {
        ordered.push(current.clone());
        if let Some(dependents) = adjacency.get(&current) {
            for dependent in dependents {
                if let Some(deg) = in_degree.get_mut(dependent) {
                    *deg -= 1;
                    if *deg == 0 {
                        ready.insert(dependent.clone());
                    }
                }
            }
        }
    }

    if ordered.len() != step_ids.len() {
        return Err(ByocOperatorError::CycleDetected(
            "upgrade dependency graph contains a cycle".to_string(),
        ));
    }

    Ok(ordered)
}

fn render_upgrade_manifest(
    cluster: &ByocCluster,
    target_image_tag: &str,
    ordered_steps: &[String],
    step_components: &BTreeMap<String, String>,
) -> String {
    let mut yaml = String::new();
    let _ = writeln!(yaml, "apiVersion: granola.dev/v1alpha1");
    let _ = writeln!(yaml, "kind: GranolaByocCluster");
    let _ = writeln!(yaml, "metadata:");
    let _ = writeln!(yaml, "  name: {}", cluster.name);
    let _ = writeln!(yaml, "  namespace: {}", cluster.namespace);
    let _ = writeln!(yaml, "  labels:");
    let _ = writeln!(yaml, "    granola.dev/tenant-id: \"{}\"", cluster.tenant_id);
    let _ = writeln!(yaml, "    granola.dev/cluster-id: \"{}\"", cluster.id);
    let _ = writeln!(yaml, "spec:");
    let _ = writeln!(yaml, "  cloudProvider: {}", cluster.cloud_provider);
    let _ = writeln!(yaml, "  vpcId: {}", cluster.vpc_id);
    let _ = writeln!(yaml, "  region: {}", cluster.region);
    let _ = writeln!(yaml, "  replicas: {}", cluster.replicas);
    let _ = writeln!(yaml, "  imageTag: \"{target_image_tag}\"");
    let _ = writeln!(yaml, "  zeroEgressEnforced: {}", cluster.zero_egress_enforced);
    let _ = writeln!(yaml, "  upgradePlan:");
    if ordered_steps.is_empty() {
        let _ = writeln!(yaml, "    steps: []");
    } else {
        let _ = writeln!(yaml, "    steps:");
        for sid in ordered_steps {
            let component = step_components.get(sid).map(String::as_str).unwrap_or("unknown");
            let _ = writeln!(yaml, "      - stepId: \"{sid}\"");
            let _ = writeln!(yaml, "        component: \"{component}\"");
        }
    }

    if cluster.zero_egress_enforced {
        let _ = writeln!(yaml, "---");
        let _ = writeln!(yaml, "apiVersion: networking.k8s.io/v1");
        let _ = writeln!(yaml, "kind: NetworkPolicy");
        let _ = writeln!(yaml, "metadata:");
        let _ = writeln!(yaml, "  name: {}-zero-egress", cluster.name);
        let _ = writeln!(yaml, "  namespace: {}", cluster.namespace);
        let _ = writeln!(yaml, "spec:");
        let _ = writeln!(yaml, "  podSelector: {{}}");
        let _ = writeln!(yaml, "  policyTypes:");
        let _ = writeln!(yaml, "    - Egress");
        let _ = writeln!(yaml, "  egress: []");
    }

    yaml
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn open_store() -> (TempDir, ByocOperatorStore) {
        let dir = TempDir::new().expect("tempdir");
        let store = ByocOperatorStore::open(dir.path()).expect("open store");
        (dir, store)
    }

    fn sample_create_req(name: &str, provider: &str) -> CreateByocClusterRequest {
        CreateByocClusterRequest {
            name: name.to_string(),
            cloud_provider: provider.to_string(),
            vpc_id: "vpc-0123456789abcdef".to_string(),
            region: "us-east-1".to_string(),
            namespace: None,
            replicas: Some(3),
            image_tag: Some("1.58.0".to_string()),
            zero_egress_enforced: Some(true),
        }
    }

    #[test]
    fn crud_lifecycle_and_events() {
        let (_dir, store) = open_store();
        let created = store
            .create_cluster("tenant-a", "alice", None, sample_create_req("prod-aws", "aws"))
            .expect("create");
        assert_eq!(created.version, 1);
        assert_eq!(created.namespace, DEFAULT_NAMESPACE);
        assert_eq!(created.helm_values_sha256.len(), 64);

        let fetched = store.get_cluster("tenant-a", &created.id).expect("get");
        assert_eq!(fetched, created);

        let list = store.list_clusters("tenant-a").expect("list");
        assert_eq!(list.len(), 1);

        let updated = store
            .update_cluster(
                "tenant-a",
                "alice",
                &created.id,
                UpdateByocClusterRequest {
                    expected_version: 1,
                    name: Some("prod-aws-v2".to_string()),
                    replicas: Some(5),
                    image_tag: Some("1.59.0".to_string()),
                    zero_egress_enforced: Some(true),
                },
            )
            .expect("update");
        assert_eq!(updated.version, 2);
        assert_eq!(updated.replicas, 5);
        assert_eq!(updated.name, "prod-aws-v2");
        assert_ne!(updated.helm_values_sha256, created.helm_values_sha256);

        let events = store.list_events("tenant-a").expect("events");
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].event_type, "byoc.cluster.created");
        assert_eq!(events[1].event_type, "byoc.cluster.updated");
    }

    #[test]
    fn create_is_idempotent_per_tenant() {
        let (_dir, store) = open_store();
        let first = store
            .create_cluster("tenant-a", "alice", Some("req-123"), sample_create_req("c1", "gcp"))
            .expect("first create");
        let second = store
            .create_cluster("tenant-a", "alice", Some("req-123"), sample_create_req("c2", "aws"))
            .expect("second create");
        assert_eq!(first.id, second.id);
        assert_eq!(first.name, second.name);
        assert_eq!(store.list_clusters("tenant-a").expect("list").len(), 1);

        // Same idempotency key under a different tenant creates a distinct cluster.
        let other = store
            .create_cluster("tenant-b", "bob", Some("req-123"), sample_create_req("c3", "azure"))
            .expect("other tenant create");
        assert_ne!(first.id, other.id);
    }

    #[test]
    fn update_enforces_optimistic_locking() {
        let (_dir, store) = open_store();
        let created = store
            .create_cluster("tenant-a", "alice", None, sample_create_req("c1", "onprem"))
            .expect("create");
        let err = store
            .update_cluster(
                "tenant-a",
                "alice",
                &created.id,
                UpdateByocClusterRequest {
                    expected_version: 99,
                    name: None,
                    replicas: Some(4),
                    image_tag: None,
                    zero_egress_enforced: None,
                },
            )
            .expect_err("expected version conflict");
        match err {
            ByocOperatorError::VersionConflict { expected, actual } => {
                assert_eq!(expected, 99);
                assert_eq!(actual, 1);
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn validates_cloud_provider_and_replicas() {
        let (_dir, store) = open_store();
        for valid in ["aws", "gcp", "azure", "onprem", "AWS"] {
            let created = store
                .create_cluster("tenant-a", "alice", None, sample_create_req(valid, valid))
                .expect("valid provider");
            assert_eq!(created.cloud_provider, valid.to_ascii_lowercase());
        }

        let bad_provider = store
            .create_cluster("tenant-a", "alice", None, sample_create_req("bad", "digitalocean"))
            .expect_err("invalid provider");
        assert!(matches!(bad_provider, ByocOperatorError::InvalidInput(_)));

        let mut zero_replicas = sample_create_req("zero", "aws");
        zero_replicas.replicas = Some(0);
        let err = store
            .create_cluster("tenant-a", "alice", None, zero_replicas)
            .expect_err("zero replicas");
        assert!(matches!(err, ByocOperatorError::InvalidInput(_)));
    }

    #[test]
    fn kahn_dag_orders_upgrade_steps_and_renders_zero_egress_manifest() {
        let (_dir, store) = open_store();
        let cluster = store
            .create_cluster("tenant-a", "alice", None, sample_create_req("prod", "aws"))
            .expect("create");

        let plan = store
            .plan_upgrade(
                "tenant-a",
                "alice",
                &cluster.id,
                PlanUpgradeRequest {
                    target_image_tag: "1.60.0".to_string(),
                    steps: vec![
                        UpgradeStep {
                            step_id: "step-3-app".to_string(),
                            component: "meilisearch".to_string(),
                            depends_on: vec!["step-2-crd".to_string()],
                        },
                        UpgradeStep {
                            step_id: "step-1-backup".to_string(),
                            component: "snapshotter".to_string(),
                            depends_on: vec![],
                        },
                        UpgradeStep {
                            step_id: "step-2-crd".to_string(),
                            component: "operator-crd".to_string(),
                            depends_on: vec!["step-1-backup".to_string()],
                        },
                    ],
                },
            )
            .expect("plan upgrade");

        assert_eq!(plan.ordered_steps, vec!["step-1-backup", "step-2-crd", "step-3-app"]);
        assert!(plan.zero_egress_verified);
        assert!(plan.manifest_yaml.contains("kind: GranolaByocCluster"));
        assert!(plan.manifest_yaml.contains("kind: NetworkPolicy"));
        assert!(plan.manifest_yaml.contains("egress: []"));
        assert_eq!(plan.manifest_sha256, sha256_hex(plan.manifest_yaml.as_bytes()));
    }

    #[test]
    fn plan_upgrade_rejects_cycles_and_missing_dependencies() {
        let (_dir, store) = open_store();
        let cluster = store
            .create_cluster("tenant-a", "alice", None, sample_create_req("prod", "gcp"))
            .expect("create");

        let cycle_err = store
            .plan_upgrade(
                "tenant-a",
                "alice",
                &cluster.id,
                PlanUpgradeRequest {
                    target_image_tag: "1.60.0".to_string(),
                    steps: vec![
                        UpgradeStep {
                            step_id: "a".to_string(),
                            component: "comp-a".to_string(),
                            depends_on: vec!["b".to_string()],
                        },
                        UpgradeStep {
                            step_id: "b".to_string(),
                            component: "comp-b".to_string(),
                            depends_on: vec!["a".to_string()],
                        },
                    ],
                },
            )
            .expect_err("expected cycle");
        assert!(matches!(cycle_err, ByocOperatorError::CycleDetected(_)));

        let missing_err = store
            .plan_upgrade(
                "tenant-a",
                "alice",
                &cluster.id,
                PlanUpgradeRequest {
                    target_image_tag: "1.60.0".to_string(),
                    steps: vec![UpgradeStep {
                        step_id: "a".to_string(),
                        component: "comp-a".to_string(),
                        depends_on: vec!["ghost".to_string()],
                    }],
                },
            )
            .expect_err("expected missing dep");
        assert!(matches!(missing_err, ByocOperatorError::CycleDetected(_)));
    }

    #[test]
    fn degraded_mode_blocks_upgrade_planning() {
        let (_dir, store) = open_store();
        let cluster = store
            .create_cluster("tenant-a", "alice", None, sample_create_req("prod", "azure"))
            .expect("create");
        assert!(!store.is_degraded("tenant-a").expect("not degraded"));

        let state = store.set_degraded("tenant-a", "ops", true).expect("set degraded");
        assert!(state.degraded);
        assert!(store.is_degraded("tenant-a").expect("is degraded"));
        assert!(!store.is_degraded("tenant-b").expect("tenant-b unaffected"));

        let err = store
            .plan_upgrade(
                "tenant-a",
                "alice",
                &cluster.id,
                PlanUpgradeRequest { target_image_tag: "1.61.0".to_string(), steps: vec![] },
            )
            .expect_err("degraded blocks plan");
        assert!(matches!(err, ByocOperatorError::Degraded(_)));

        store.set_degraded("tenant-a", "ops", false).expect("clear degraded");
        let plan = store
            .plan_upgrade(
                "tenant-a",
                "alice",
                &cluster.id,
                PlanUpgradeRequest { target_image_tag: "1.61.0".to_string(), steps: vec![] },
            )
            .expect("plan succeeds after clearing degraded");
        assert_eq!(plan.target_image_tag, "1.61.0");
    }

    #[test]
    fn delete_cascades_idempotency_and_enforces_tenant_isolation() {
        let (_dir, store) = open_store();
        let a = store
            .create_cluster("tenant-a", "alice", Some("idem-1"), sample_create_req("c-a", "aws"))
            .expect("create a");
        let b = store
            .create_cluster("tenant-b", "bob", Some("idem-1"), sample_create_req("c-b", "gcp"))
            .expect("create b");

        // Cross-tenant get/delete must fail.
        assert!(matches!(
            store.get_cluster("tenant-a", &b.id),
            Err(ByocOperatorError::NotFound(_))
        ));
        assert!(matches!(
            store.delete_cluster("tenant-a", "alice", &b.id),
            Err(ByocOperatorError::NotFound(_))
        ));

        store.delete_cluster("tenant-a", "alice", &a.id).expect("delete a");
        assert!(matches!(
            store.get_cluster("tenant-a", &a.id),
            Err(ByocOperatorError::NotFound(_))
        ));
        // Tenant B cluster remains untouched.
        assert_eq!(store.get_cluster("tenant-b", &b.id).expect("get b").id, b.id);

        // Re-creating with the same idempotency key after delete produces a new cluster.
        let recreated = store
            .create_cluster("tenant-a", "alice", Some("idem-1"), sample_create_req("c-a2", "aws"))
            .expect("recreate a");
        assert_ne!(recreated.id, a.id);

        let events = store.list_events("tenant-a").expect("events");
        assert!(events.iter().any(|e| e.event_type == "byoc.cluster.deleted"));
    }
}
