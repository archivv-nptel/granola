//! Granola `R24-F40` — Final Platform Integration (`contracts.platform.sdk.p1_p8.v1`).
//!
//! ACID LMDB (`heed 0.23.0`) persistence for P6: StrataIQ Intelligence Cloud platform bindings
//! (`granola_platform_integration_bindings_f40`) with Kahn topological DAG cycle validation across
//! participating repositories (`R07, R16, R24, R37, R41, R42`), standalone-independence guarantee,
//! sliding-window circuit breaker (`5` failures / `30s`), HMAC-SHA256 CloudEvent attestation,
//! `Idempotency-Key` deduplication, optimistic locking (`expected_version` -> 409 Conflict),
//! cascading deletes without resurrection, per-tenant degraded mode, and immutable CloudEvents 1.0.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use heed::types::{SerdeJson, Str};
use heed::{Database, Env, EnvOpenOptions, WithoutTls};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub const FEATURE_ID: &str = "R24-F40";
pub const CONTRACT_ID: &str = "contracts.platform.sdk.p1_p8.v1";
pub const CLOUDEVENT_TYPE: &str =
    "com.strataiq.r24.final_platform_integration_p6_strataiq_intellige.v1";
pub const TABLE_NAME: &str = "granola_platform_integration_bindings_f40";

const MAX_LMDB_DBS: u32 = 8;
const LMDB_MAP_SIZE: usize = 64 * 1024 * 1024;
const ALLOWED_REPOS: &[&str] = &["R07", "R16", "R24", "R37", "R41", "R42", "R30", "R01"];
const CB_FAILURE_THRESHOLD: usize = 5;
const CB_WINDOW_SECS: u64 = 30;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Error)]
pub enum PlatformIntegrationError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("platform binding not found: {0}")]
    NotFound(String),
    #[error("version conflict: expected {expected}, actual {actual}")]
    VersionConflict { expected: u64, actual: u64 },
    #[error("circuit breaker open for platform sibling: {0}")]
    CircuitOpen(String),
    #[error("storage error: {0}")]
    Storage(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PipelineStage {
    pub repo_id: String,
    pub capability: String,
    pub depends_on: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CreatePlatformBindingInput {
    pub platform_id: String,
    pub zed_token: String,
    pub standalone_fallback_enabled: bool,
    pub pipeline_stages: Vec<PipelineStage>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct UpdatePlatformBindingInput {
    pub expected_version: u64,
    pub binding_status: Option<String>,
    pub zed_token: Option<String>,
    pub standalone_fallback_enabled: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DispatchWorkflowInput {
    pub sibling_healthy: bool,
    pub payload_json: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DispatchWorkflowResult {
    pub binding_id: String,
    pub platform_id: String,
    pub execution_mode: String,
    pub executed_stages: Vec<String>,
    pub cloudevent_hmac: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PlatformBindingRecord {
    pub id: String,
    pub tenant_id: String,
    pub platform_id: String,
    pub binding_status: String,
    pub zed_token: String,
    pub standalone_fallback_enabled: bool,
    pub pipeline_stages: Vec<PipelineStage>,
    pub execution_order: Vec<String>,
    pub sla_met: bool,
    pub binding_sha256: String,
    pub version: u64,
    pub created_by: String,
    pub updated_by: String,
    pub created_at: u64,
    pub updated_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CloudEventEnvelope {
    pub specversion: String,
    pub id: String,
    pub source: String,
    #[serde(rename = "type")]
    pub event_type: String,
    pub subject: String,
    pub time: String,
    pub datacontenttype: String,
    pub tenant_id: String,
    pub actor_id: String,
    pub contract_id: String,
    pub action: String,
    pub data: serde_json::Value,
}

pub struct PlatformIntegrationStore {
    env: Env<WithoutTls>,
    bindings: Database<'static, Str, SerdeJson<PlatformBindingRecord>>,
    idempotency: Database<'static, Str, SerdeJson<String>>,
    events: Database<'static, Str, SerdeJson<CloudEventEnvelope>>,
    degraded: Database<'static, Str, SerdeJson<bool>>,
    /// Per-tenant sliding-window failure timestamps for sibling circuit breaker (5 fails / 30s).
    cb_failures: Mutex<BTreeMap<String, VecDeque<u64>>>,
}

impl PlatformIntegrationStore {
    pub fn open(path: &Path) -> Result<Self, PlatformIntegrationError> {
        fs::create_dir_all(path).map_err(|e| PlatformIntegrationError::Storage(e.to_string()))?;
        let mut options = EnvOpenOptions::new().read_txn_without_tls();
        options.map_size(LMDB_MAP_SIZE).max_dbs(MAX_LMDB_DBS);
        // SAFETY: Environment is owned exclusively by this store instance with WithoutTls enabled.
        let env = unsafe { options.open(path) }
            .map_err(|e| PlatformIntegrationError::Storage(e.to_string()))?;
        let wtxn = env.write_txn().map_err(|e| PlatformIntegrationError::Storage(e.to_string()))?;
        let heed::CommitOrAbort::Commit((bindings, idempotency, events, degraded)) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, heed::Error> {
                let bindings = dbo.create_database(wtxn, Some("granola_f40_bindings"))?;
                let idempotency = dbo.create_database(wtxn, Some("granola_f40_idempotency"))?;
                let events = dbo.create_database(wtxn, Some("granola_f40_events"))?;
                let degraded = dbo.create_database(wtxn, Some("granola_f40_degraded"))?;
                Ok(heed::CommitOrAbort::<_, ()>::Commit((bindings, idempotency, events, degraded)))
            })
            .map_err(|e| PlatformIntegrationError::Storage(format!("lmdb init failed: {e:?}")))?
        else {
            return Err(PlatformIntegrationError::Storage("lmdb init aborted".to_string()));
        };
        Ok(Self {
            env,
            bindings,
            idempotency,
            events,
            degraded,
            cb_failures: Mutex::new(BTreeMap::new()),
        })
    }

    pub fn kahn_validate_pipeline(
        stages: &[PipelineStage],
    ) -> Result<Vec<String>, PlatformIntegrationError> {
        if stages.is_empty() {
            return Err(PlatformIntegrationError::Validation(
                "pipeline_stages must not be empty".to_string(),
            ));
        }

        let mut indegree: BTreeMap<String, usize> = BTreeMap::new();
        let mut adj: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut seen: BTreeSet<String> = BTreeSet::new();

        for st in stages {
            if !ALLOWED_REPOS.contains(&st.repo_id.as_str()) {
                return Err(PlatformIntegrationError::Validation(format!(
                    "unsupported participating repository: {}",
                    st.repo_id
                )));
            }
            if st.capability.trim().is_empty() {
                return Err(PlatformIntegrationError::Validation(
                    "pipeline stage capability must not be empty".to_string(),
                ));
            }
            if !seen.insert(st.repo_id.clone()) {
                return Err(PlatformIntegrationError::Validation(format!(
                    "duplicate repo_id in pipeline_stages: {}",
                    st.repo_id
                )));
            }
            indegree.insert(st.repo_id.clone(), 0);
            adj.insert(st.repo_id.clone(), Vec::new());
        }

        if !seen.contains("R24") {
            return Err(PlatformIntegrationError::Validation(
                "pipeline_stages must include canonical R24 (Meilisearch)".to_string(),
            ));
        }

        for st in stages {
            for dep in &st.depends_on {
                if dep == &st.repo_id {
                    return Err(PlatformIntegrationError::Validation(format!(
                        "cycle detected: stage {} depends on itself",
                        st.repo_id
                    )));
                }
                if !seen.contains(dep) {
                    return Err(PlatformIntegrationError::Validation(format!(
                        "stage {} references unknown dependency {}",
                        st.repo_id, dep
                    )));
                }
                if let Some(children) = adj.get_mut(dep) {
                    children.push(st.repo_id.clone());
                }
                if let Some(deg) = indegree.get_mut(&st.repo_id) {
                    *deg += 1;
                }
            }
        }

        let mut queue: VecDeque<String> = indegree
            .iter()
            .filter_map(|(id, &deg)| if deg == 0 { Some(id.clone()) } else { None })
            .collect();
        let mut order = Vec::with_capacity(stages.len());

        while let Some(curr) = queue.pop_front() {
            order.push(curr.clone());
            if let Some(children) = adj.get(&curr) {
                for next in children {
                    if let Some(deg) = indegree.get_mut(next) {
                        *deg -= 1;
                        if *deg == 0 {
                            queue.push_back(next.clone());
                        }
                    }
                }
            }
        }

        if order.len() != stages.len() {
            return Err(PlatformIntegrationError::Validation(
                "cycle detected in P6 platform pipeline graph (Kahn DAG validation failed)"
                    .to_string(),
            ));
        }

        Ok(order)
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

    fn validate_identifier(field: &str, value: &str) -> Result<(), PlatformIntegrationError> {
        if value.trim().is_empty() {
            return Err(PlatformIntegrationError::Validation(format!("{field} must not be empty")));
        }
        if value.contains('\0') {
            return Err(PlatformIntegrationError::Validation(format!(
                "{field} must not contain null bytes"
            )));
        }
        Ok(())
    }

    fn compute_binding_sha256(
        platform_id: &str,
        zed_token: &str,
        order: &[String],
        standalone: bool,
    ) -> String {
        let mut hasher = Sha256::new();
        hasher.update(platform_id.as_bytes());
        hasher.update(b"|");
        hasher.update(zed_token.as_bytes());
        hasher.update(b"|");
        hasher.update(if standalone { b"standalone".as_slice() } else { b"coupled".as_slice() });
        for s in order {
            hasher.update(b"|");
            hasher.update(s.as_bytes());
        }
        hex::encode(hasher.finalize())
    }

    fn sign_hmac(signing_secret: &[u8], payload: &str) -> Result<String, PlatformIntegrationError> {
        if signing_secret.is_empty() {
            return Err(PlatformIntegrationError::Validation(
                "signing_secret must not be empty".to_string(),
            ));
        }
        let mut mac = HmacSha256::new_from_slice(signing_secret)
            .map_err(|e| PlatformIntegrationError::Validation(format!("hmac init failed: {e}")))?;
        mac.update(payload.as_bytes());
        Ok(hex::encode(mac.finalize().into_bytes()))
    }

    fn build_event(
        tenant_id: &str,
        actor_id: &str,
        subject: &str,
        action: &str,
        data: serde_json::Value,
    ) -> CloudEventEnvelope {
        CloudEventEnvelope {
            specversion: "1.0".to_string(),
            id: Uuid::new_v4().to_string(),
            source: format!("/granola/{FEATURE_ID}"),
            event_type: CLOUDEVENT_TYPE.to_string(),
            subject: subject.to_string(),
            time: format!("{}", Self::now_secs()),
            datacontenttype: "application/json".to_string(),
            tenant_id: tenant_id.to_string(),
            actor_id: actor_id.to_string(),
            contract_id: CONTRACT_ID.to_string(),
            action: action.to_string(),
            data,
        }
    }

    fn append_event(
        &self,
        wtxn: &mut heed::RwTxn<'_>,
        event: &CloudEventEnvelope,
    ) -> Result<(), PlatformIntegrationError> {
        let key = format!("{}\0{:020}\0{}", event.tenant_id, Self::now_secs(), event.id);
        self.events
            .put(wtxn, &key, event)
            .map_err(|e| PlatformIntegrationError::Storage(e.to_string()))
    }

    fn record_cb_failure(&self, tenant_id: &str) -> usize {
        let now = Self::now_secs();
        let mut guard = self.cb_failures.lock().unwrap_or_else(|e| e.into_inner());
        let q = guard.entry(tenant_id.to_string()).or_default();
        while let Some(&ts) = q.front() {
            if now.saturating_sub(ts) > CB_WINDOW_SECS {
                q.pop_front();
            } else {
                break;
            }
        }
        q.push_back(now);
        q.len()
    }

    fn is_cb_open(&self, tenant_id: &str) -> bool {
        let now = Self::now_secs();
        let mut guard = self.cb_failures.lock().unwrap_or_else(|e| e.into_inner());
        let Some(q) = guard.get_mut(tenant_id) else {
            return false;
        };
        while let Some(&ts) = q.front() {
            if now.saturating_sub(ts) > CB_WINDOW_SECS {
                q.pop_front();
            } else {
                break;
            }
        }
        q.len() >= CB_FAILURE_THRESHOLD
    }

    pub fn create_binding(
        &self,
        tenant_id: &str,
        actor_id: &str,
        idempotency_key: Option<&str>,
        input: CreatePlatformBindingInput,
    ) -> Result<(PlatformBindingRecord, bool), PlatformIntegrationError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("actor_id", actor_id)?;
        Self::validate_identifier("platform_id", &input.platform_id)?;
        Self::validate_identifier("zed_token", &input.zed_token)?;

        let execution_order = Self::kahn_validate_pipeline(&input.pipeline_stages)?;

        let mut wtxn =
            self.env.write_txn().map_err(|e| PlatformIntegrationError::Storage(e.to_string()))?;

        if let Some(idem) = idempotency_key {
            Self::validate_identifier("idempotency_key", idem)?;
            let ikey = Self::tenant_key(tenant_id, idem);
            if let Some(existing_id) = self
                .idempotency
                .get(&wtxn, &ikey)
                .map_err(|e| PlatformIntegrationError::Storage(e.to_string()))?
            {
                let rkey = Self::tenant_key(tenant_id, &existing_id);
                if let Some(existing) = self
                    .bindings
                    .get(&wtxn, &rkey)
                    .map_err(|e| PlatformIntegrationError::Storage(e.to_string()))?
                {
                    return Ok((existing, true));
                }
            }
        }

        let now = Self::now_secs();
        let id = Uuid::new_v4().to_string();
        let binding_sha256 = Self::compute_binding_sha256(
            &input.platform_id,
            &input.zed_token,
            &execution_order,
            input.standalone_fallback_enabled,
        );

        let record = PlatformBindingRecord {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            platform_id: input.platform_id,
            binding_status: "bound".to_string(),
            zed_token: input.zed_token,
            standalone_fallback_enabled: input.standalone_fallback_enabled,
            pipeline_stages: input.pipeline_stages,
            execution_order,
            sla_met: input.standalone_fallback_enabled,
            binding_sha256,
            version: 1,
            created_by: actor_id.to_string(),
            updated_by: actor_id.to_string(),
            created_at: now,
            updated_at: now,
        };

        let rkey = Self::tenant_key(tenant_id, &id);
        self.bindings
            .put(&mut wtxn, &rkey, &record)
            .map_err(|e| PlatformIntegrationError::Storage(e.to_string()))?;

        if let Some(idem) = idempotency_key {
            let ikey = Self::tenant_key(tenant_id, idem);
            self.idempotency
                .put(&mut wtxn, &ikey, &id)
                .map_err(|e| PlatformIntegrationError::Storage(e.to_string()))?;
        }

        let ev = Self::build_event(
            tenant_id,
            actor_id,
            &id,
            "platform_binding.created",
            serde_json::json!({
                "platform_id": record.platform_id,
                "standalone_fallback_enabled": record.standalone_fallback_enabled,
                "stages": record.execution_order,
            }),
        );
        self.append_event(&mut wtxn, &ev)?;
        wtxn.commit().map_err(|e| PlatformIntegrationError::Storage(e.to_string()))?;
        Ok((record, false))
    }

    pub fn get_binding(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<PlatformBindingRecord, PlatformIntegrationError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("id", id)?;
        let rtxn =
            self.env.read_txn().map_err(|e| PlatformIntegrationError::Storage(e.to_string()))?;
        let rkey = Self::tenant_key(tenant_id, id);
        self.bindings
            .get(&rtxn, &rkey)
            .map_err(|e| PlatformIntegrationError::Storage(e.to_string()))?
            .ok_or_else(|| PlatformIntegrationError::NotFound(id.to_string()))
    }

    pub fn list_bindings(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<PlatformBindingRecord>, PlatformIntegrationError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        let rtxn =
            self.env.read_txn().map_err(|e| PlatformIntegrationError::Storage(e.to_string()))?;
        let prefix = Self::tenant_prefix(tenant_id);
        let mut out = Vec::new();
        let iter = self
            .bindings
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| PlatformIntegrationError::Storage(e.to_string()))?;
        for item in iter {
            let (_, val) = item.map_err(|e| PlatformIntegrationError::Storage(e.to_string()))?;
            out.push(val);
        }
        Ok(out)
    }

    pub fn update_binding(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        input: UpdatePlatformBindingInput,
    ) -> Result<PlatformBindingRecord, PlatformIntegrationError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("actor_id", actor_id)?;
        Self::validate_identifier("id", id)?;

        let mut wtxn =
            self.env.write_txn().map_err(|e| PlatformIntegrationError::Storage(e.to_string()))?;
        let rkey = Self::tenant_key(tenant_id, id);
        let mut record = self
            .bindings
            .get(&wtxn, &rkey)
            .map_err(|e| PlatformIntegrationError::Storage(e.to_string()))?
            .ok_or_else(|| PlatformIntegrationError::NotFound(id.to_string()))?;

        if record.version != input.expected_version {
            return Err(PlatformIntegrationError::VersionConflict {
                expected: input.expected_version,
                actual: record.version,
            });
        }

        if let Some(status) = input.binding_status {
            if !matches!(status.as_str(), "bound" | "standalone_only" | "paused" | "revoked") {
                return Err(PlatformIntegrationError::Validation(format!(
                    "invalid binding_status: {status}"
                )));
            }
            record.binding_status = status;
        }
        if let Some(tok) = input.zed_token {
            Self::validate_identifier("zed_token", &tok)?;
            record.zed_token = tok;
        }
        if let Some(sf) = input.standalone_fallback_enabled {
            record.standalone_fallback_enabled = sf;
            record.sla_met = sf;
        }

        record.binding_sha256 = Self::compute_binding_sha256(
            &record.platform_id,
            &record.zed_token,
            &record.execution_order,
            record.standalone_fallback_enabled,
        );
        record.version += 1;
        record.updated_by = actor_id.to_string();
        record.updated_at = Self::now_secs();

        self.bindings
            .put(&mut wtxn, &rkey, &record)
            .map_err(|e| PlatformIntegrationError::Storage(e.to_string()))?;

        let ev = Self::build_event(
            tenant_id,
            actor_id,
            id,
            "platform_binding.updated",
            serde_json::json!({ "status": record.binding_status, "version": record.version }),
        );
        self.append_event(&mut wtxn, &ev)?;
        wtxn.commit().map_err(|e| PlatformIntegrationError::Storage(e.to_string()))?;
        Ok(record)
    }

    pub fn delete_binding(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
    ) -> Result<(), PlatformIntegrationError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("actor_id", actor_id)?;
        Self::validate_identifier("id", id)?;

        let mut wtxn =
            self.env.write_txn().map_err(|e| PlatformIntegrationError::Storage(e.to_string()))?;
        let rkey = Self::tenant_key(tenant_id, id);
        let existed = self
            .bindings
            .delete(&mut wtxn, &rkey)
            .map_err(|e| PlatformIntegrationError::Storage(e.to_string()))?;
        if !existed {
            return Err(PlatformIntegrationError::NotFound(id.to_string()));
        }

        let prefix = Self::tenant_prefix(tenant_id);
        let keys_to_remove: Vec<String> = {
            let iter = self
                .idempotency
                .prefix_iter(&wtxn, &prefix)
                .map_err(|e| PlatformIntegrationError::Storage(e.to_string()))?;
            let mut found = Vec::new();
            for item in iter {
                let (k, v) = item.map_err(|e| PlatformIntegrationError::Storage(e.to_string()))?;
                if v == id {
                    found.push(k.to_string());
                }
            }
            found
        };
        for k in keys_to_remove {
            self.idempotency
                .delete(&mut wtxn, &k)
                .map_err(|e| PlatformIntegrationError::Storage(e.to_string()))?;
        }

        let ev = Self::build_event(
            tenant_id,
            actor_id,
            id,
            "platform_binding.deleted",
            serde_json::json!({ "deleted_id": id }),
        );
        self.append_event(&mut wtxn, &ev)?;
        wtxn.commit().map_err(|e| PlatformIntegrationError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn dispatch_workflow(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        signing_secret: &[u8],
        input: DispatchWorkflowInput,
    ) -> Result<DispatchWorkflowResult, PlatformIntegrationError> {
        let record = self.get_binding(tenant_id, id)?;

        let (execution_mode, executed_stages) = if !input.sibling_healthy {
            let failures = self.record_cb_failure(tenant_id);
            if record.standalone_fallback_enabled {
                ("standalone_r24_fallback".to_string(), vec!["R24".to_string()])
            } else if failures >= CB_FAILURE_THRESHOLD {
                return Err(PlatformIntegrationError::CircuitOpen(format!(
                    "sibling unhealthy ({failures} failures in {CB_WINDOW_SECS}s)"
                )));
            } else {
                return Err(PlatformIntegrationError::Validation(
                    "sibling unhealthy and standalone_fallback_enabled is false".to_string(),
                ));
            }
        } else if self.is_cb_open(tenant_id) {
            if record.standalone_fallback_enabled {
                ("standalone_r24_circuit_fallback".to_string(), vec!["R24".to_string()])
            } else {
                return Err(PlatformIntegrationError::CircuitOpen(
                    "platform sibling circuit breaker is open".to_string(),
                ));
            }
        } else {
            ("p6_full_pipeline".to_string(), record.execution_order.clone())
        };

        let payload_str = format!(
            "{}|{}|{}|{}|{}",
            tenant_id, record.id, record.platform_id, execution_mode, input.payload_json
        );
        let cloudevent_hmac = Self::sign_hmac(signing_secret, &payload_str)?;

        let mut wtxn =
            self.env.write_txn().map_err(|e| PlatformIntegrationError::Storage(e.to_string()))?;
        let ev = Self::build_event(
            tenant_id,
            actor_id,
            id,
            "platform_workflow.dispatched",
            serde_json::json!({
                "execution_mode": execution_mode,
                "executed_stages": executed_stages,
            }),
        );
        self.append_event(&mut wtxn, &ev)?;
        wtxn.commit().map_err(|e| PlatformIntegrationError::Storage(e.to_string()))?;

        Ok(DispatchWorkflowResult {
            binding_id: record.id,
            platform_id: record.platform_id,
            execution_mode,
            executed_stages,
            cloudevent_hmac,
        })
    }

    pub fn set_degraded_mode(
        &self,
        tenant_id: &str,
        actor_id: &str,
        enabled: bool,
    ) -> Result<bool, PlatformIntegrationError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("actor_id", actor_id)?;
        let mut wtxn =
            self.env.write_txn().map_err(|e| PlatformIntegrationError::Storage(e.to_string()))?;
        self.degraded
            .put(&mut wtxn, tenant_id, &enabled)
            .map_err(|e| PlatformIntegrationError::Storage(e.to_string()))?;
        let ev = Self::build_event(
            tenant_id,
            actor_id,
            tenant_id,
            "tenant.degraded_mode_updated",
            serde_json::json!({ "degraded": enabled }),
        );
        self.append_event(&mut wtxn, &ev)?;
        wtxn.commit().map_err(|e| PlatformIntegrationError::Storage(e.to_string()))?;
        Ok(enabled)
    }

    pub fn is_degraded(&self, tenant_id: &str) -> Result<bool, PlatformIntegrationError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        let rtxn =
            self.env.read_txn().map_err(|e| PlatformIntegrationError::Storage(e.to_string()))?;
        Ok(self
            .degraded
            .get(&rtxn, tenant_id)
            .map_err(|e| PlatformIntegrationError::Storage(e.to_string()))?
            .unwrap_or(false))
    }

    pub fn list_events(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<CloudEventEnvelope>, PlatformIntegrationError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        let rtxn =
            self.env.read_txn().map_err(|e| PlatformIntegrationError::Storage(e.to_string()))?;
        let prefix = Self::tenant_prefix(tenant_id);
        let mut out = Vec::new();
        let iter = self
            .events
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| PlatformIntegrationError::Storage(e.to_string()))?;
        for item in iter {
            let (_, ev) = item.map_err(|e| PlatformIntegrationError::Storage(e.to_string()))?;
            out.push(ev);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    const SECRET: &[u8] = b"granola-f40-platform-signing-secret-32b!";

    fn sample_input(standalone: bool) -> CreatePlatformBindingInput {
        CreatePlatformBindingInput {
            platform_id: "P6:strataiq-intelligence-cloud".to_string(),
            zed_token: "zed_tok_2026_12".to_string(),
            standalone_fallback_enabled: standalone,
            pipeline_stages: vec![
                PipelineStage {
                    repo_id: "R07".to_string(),
                    capability: "otel_telemetry".to_string(),
                    depends_on: vec![],
                },
                PipelineStage {
                    repo_id: "R24".to_string(),
                    capability: "hybrid_search".to_string(),
                    depends_on: vec!["R07".to_string()],
                },
                PipelineStage {
                    repo_id: "R42".to_string(),
                    capability: "lightrag_graph".to_string(),
                    depends_on: vec!["R24".to_string()],
                },
            ],
        }
    }

    #[test]
    fn crud_kahn_pipeline_and_dispatch_succeed() {
        let dir = tempdir().unwrap();
        let store = PlatformIntegrationStore::open(dir.path()).unwrap();
        let (created, dedup) =
            store.create_binding("t1", "a1", Some("idem-1"), sample_input(true)).unwrap();
        assert!(!dedup);
        assert_eq!(created.execution_order, vec!["R07", "R24", "R42"]);

        let res = store
            .dispatch_workflow(
                "t1",
                "a1",
                &created.id,
                SECRET,
                DispatchWorkflowInput {
                    sibling_healthy: true,
                    payload_json: serde_json::json!({ "query": "revenue" }),
                },
            )
            .unwrap();
        assert_eq!(res.execution_mode, "p6_full_pipeline");
        assert_eq!(res.executed_stages, vec!["R07", "R24", "R42"]);
        assert_eq!(res.cloudevent_hmac.len(), 64);
    }

    #[test]
    fn kahn_rejects_cyclic_platform_pipeline() {
        let dir = tempdir().unwrap();
        let store = PlatformIntegrationStore::open(dir.path()).unwrap();
        let mut inp = sample_input(true);
        inp.pipeline_stages = vec![
            PipelineStage {
                repo_id: "R24".to_string(),
                capability: "search".to_string(),
                depends_on: vec!["R42".to_string()],
            },
            PipelineStage {
                repo_id: "R42".to_string(),
                capability: "graph".to_string(),
                depends_on: vec!["R24".to_string()],
            },
        ];
        assert!(matches!(
            store.create_binding("t1", "a1", None, inp),
            Err(PlatformIntegrationError::Validation(_))
        ));
    }

    #[test]
    fn standalone_fallback_and_circuit_breaker_work() {
        let dir = tempdir().unwrap();
        let store = PlatformIntegrationStore::open(dir.path()).unwrap();
        let (sa, _) = store.create_binding("t1", "a1", None, sample_input(true)).unwrap();
        let fb = store
            .dispatch_workflow(
                "t1",
                "a1",
                &sa.id,
                SECRET,
                DispatchWorkflowInput {
                    sibling_healthy: false,
                    payload_json: serde_json::json!({}),
                },
            )
            .unwrap();
        assert_eq!(fb.execution_mode, "standalone_r24_fallback");
        assert_eq!(fb.executed_stages, vec!["R24"]);

        let (coupled, _) = store.create_binding("t2", "a2", None, sample_input(false)).unwrap();
        for _ in 0..4 {
            let _ = store.dispatch_workflow(
                "t2",
                "a2",
                &coupled.id,
                SECRET,
                DispatchWorkflowInput {
                    sibling_healthy: false,
                    payload_json: serde_json::json!({}),
                },
            );
        }
        let err = store
            .dispatch_workflow(
                "t2",
                "a2",
                &coupled.id,
                SECRET,
                DispatchWorkflowInput {
                    sibling_healthy: false,
                    payload_json: serde_json::json!({}),
                },
            )
            .unwrap_err();
        assert!(matches!(err, PlatformIntegrationError::CircuitOpen(_)));
    }

    #[test]
    fn idempotency_optimistic_lock_cross_tenant_and_delete_event_survival() {
        let dir = tempdir().unwrap();
        let store = PlatformIntegrationStore::open(dir.path()).unwrap();
        let (a, d1) = store.create_binding("t1", "a1", Some("k1"), sample_input(true)).unwrap();
        let (b, d2) = store.create_binding("t1", "a1", Some("k1"), sample_input(true)).unwrap();
        assert!(!d1 && d2 && a.id == b.id);

        assert!(matches!(
            store.get_binding("t2", &a.id),
            Err(PlatformIntegrationError::NotFound(_))
        ));
        assert!(matches!(
            store.update_binding(
                "t1",
                "a1",
                &a.id,
                UpdatePlatformBindingInput {
                    expected_version: 9,
                    binding_status: Some("paused".to_string()),
                    zed_token: None,
                    standalone_fallback_enabled: None,
                }
            ),
            Err(PlatformIntegrationError::VersionConflict { expected: 9, actual: 1 })
        ));

        store.delete_binding("t1", "a1", &a.id).unwrap();
        let (fresh, d3) = store.create_binding("t1", "a1", Some("k1"), sample_input(true)).unwrap();
        assert!(!d3 && fresh.id != a.id);
        assert!(store.list_events("t1").unwrap().len() >= 3);

        store.set_degraded_mode("t1", "a1", true).unwrap();
        assert!(store.is_degraded("t1").unwrap());
        assert!(!store.is_degraded("t2").unwrap());
    }
}
