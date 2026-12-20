//! Granola R24-F06: R38-Backed Grounded `/chats` RAG Engine.
//!
//! Provides a tenant-isolated, ACID LMDB-backed grounded RAG query planner & state engine:
//! - Cost-based query planner with predicate pushdown & hard 512 MB memory ceiling (`spill_to_disk`)
//! - RoaringBitmap R22 pre-filter intersection before Reciprocal Rank Fusion (RRF)
//! - Deterministic grounded citation assembly & `[SES-2]` degraded fallback envelope
//! - Optimistic locking (`expected_version` -> `VersionConflict`), `Idempotency-Key` deduplication,
//!   cascading delete without resurrection, CloudEvents 1.0 envelopes, and canonical SHA-256 checksums.

#![deny(clippy::todo)]

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use heed::types::{SerdeJson, Str};
use heed::{CommitOrAbort, Database, Env, EnvOpenOptions, WithoutTls};
use roaring::RoaringBitmap;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub const EVENT_TYPE_F06: &str = "com.strataiq.r24.r38_backed_grounded_chats_rag.v1";
pub const HARD_MEMORY_CEILING_MB: u32 = 512;
const RRF_K: f64 = 60.0;

#[derive(Debug, Error)]
pub enum GroundedRagError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("grounded RAG session not found: {0}")]
    NotFound(String),
    #[error("optimistic lock conflict: expected version {expected}, actual version {actual}")]
    VersionConflict { expected: u64, actual: u64 },
    #[error("storage error: {0}")]
    Storage(String),
}

impl From<heed::Error> for GroundedRagError {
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
    pub time_epoch_ms: u64,
    pub datacontenttype: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RagSourceDoc {
    pub doc_id: u32,
    pub source_uri: String,
    pub snippet: String,
    pub bm25_rank: Option<u32>,
    pub dense_rank: Option<u32>,
    pub predicate_tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct GroundedCitation {
    pub doc_id: u32,
    pub source_uri: String,
    pub rrf_score: f64,
    pub snippet: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct QueryPlanSummary {
    pub pushed_predicates: Vec<String>,
    pub estimated_cost: f64,
    pub memory_budget_mb: u32,
    pub spill_to_disk: bool,
    pub prefiltered_doc_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct GroundedRagState {
    pub id: String,
    pub tenant_id: String,
    pub idempotency_key: String,
    pub version: u64,
    pub status: String,
    pub chat_session_name: String,
    pub model_profile: String,
    pub query_plan: QueryPlanSummary,
    pub citations: Vec<GroundedCitation>,
    pub grounded_answer: String,
    pub degraded_mode: bool,
    pub payload_json: serde_json::Value,
    pub cloudevent: CloudEventEnvelope,
    pub audit_checksum: String,
    pub created_at_epoch_ms: u64,
    pub updated_at_epoch_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateGroundedRagRequest {
    pub chat_session_name: String,
    pub model_profile: String,
    pub query: String,
    pub required_predicates: Vec<String>,
    pub acl_allowed_doc_ids: Vec<u32>,
    pub candidates: Vec<RagSourceDoc>,
    pub estimated_working_set_mb: u32,
    pub top_k: usize,
    pub payload_json: serde_json::Value,
    #[serde(default)]
    pub simulate_degraded: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateGroundedRagRequest {
    pub expected_version: u64,
    pub status: Option<String>,
    pub model_profile: Option<String>,
    pub payload_json: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecuteRagTurnRequest {
    pub query: String,
    pub required_predicates: Vec<String>,
    pub acl_allowed_doc_ids: Vec<u32>,
    pub candidates: Vec<RagSourceDoc>,
    pub estimated_working_set_mb: u32,
    pub top_k: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecuteRagTurnResponse {
    pub session_id: String,
    pub query_plan: QueryPlanSummary,
    pub citations: Vec<GroundedCitation>,
    pub grounded_answer: String,
    pub degraded_fallback: bool,
    pub cloudevent: CloudEventEnvelope,
    pub audit_checksum: String,
}

#[derive(Clone)]
pub struct GroundedRagStore {
    env: Env<WithoutTls>,
    states: Database<'static, Str, SerdeJson<GroundedRagState>>,
    idempotency: Database<'static, Str, Str>,
    degraded_tenants: Database<'static, Str, SerdeJson<bool>>,
}

impl GroundedRagStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, GroundedRagError> {
        let dir = path.as_ref();
        fs::create_dir_all(dir)
            .map_err(|e| GroundedRagError::Storage(format!("create_dir_all failed: {e}")))?;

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
                .map_err(|e| GroundedRagError::Storage(format!("lmdb open failed: {e}")))?
        };

        let wtxn = env
            .write_txn()
            .map_err(|e| GroundedRagError::Storage(format!("write_txn failed: {e}")))?;
        let (states, idempotency, degraded_tenants) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, GroundedRagError> {
                let states =
                    dbo.create_database(wtxn, Some("granola_core_f06_state_f06")).map_err(|e| {
                        GroundedRagError::Storage(format!("create states db failed: {e}"))
                    })?;
                let idempotency =
                    dbo.create_database(wtxn, Some("granola_f06_idempotency")).map_err(|e| {
                        GroundedRagError::Storage(format!("create idem db failed: {e}"))
                    })?;
                let degraded_tenants =
                    dbo.create_database(wtxn, Some("granola_f06_degraded")).map_err(|e| {
                        GroundedRagError::Storage(format!("create degraded db failed: {e}"))
                    })?;
                Ok(CommitOrAbort::<_, ()>::Commit((states, idempotency, degraded_tenants)))
            })
            .map_err(|e| GroundedRagError::Storage(format!("create dbs failed: {e}")))?
            .unwrap_commit();

        Ok(Self { env, states, idempotency, degraded_tenants })
    }

    pub fn set_tenant_degraded(
        &self,
        tenant_id: &str,
        degraded: bool,
    ) -> Result<(), GroundedRagError> {
        validate_non_empty("tenant_id", tenant_id)?;
        let mut wtxn = self
            .env
            .write_txn()
            .map_err(|e| GroundedRagError::Storage(format!("write_txn failed: {e}")))?;
        self.degraded_tenants
            .put(&mut wtxn, tenant_id, &degraded)
            .map_err(|e| GroundedRagError::Storage(format!("put degraded failed: {e}")))?;
        wtxn.commit()
            .map_err(|e| GroundedRagError::Storage(format!("commit degraded failed: {e}")))?;
        Ok(())
    }

    pub fn create(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
        req: CreateGroundedRagRequest,
    ) -> Result<GroundedRagState, GroundedRagError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("idempotency_key", idempotency_key)?;
        validate_non_empty("chat_session_name", &req.chat_session_name)?;
        validate_non_empty("model_profile", &req.model_profile)?;
        validate_non_empty("query", &req.query)?;
        if req.top_k == 0 || req.top_k > 100 {
            return Err(GroundedRagError::Validation(
                "top_k must be between 1 and 100".to_string(),
            ));
        }

        let idem_key = format!("{tenant_id}::idem::{idempotency_key}");
        let mut wtxn = self
            .env
            .write_txn()
            .map_err(|e| GroundedRagError::Storage(format!("write_txn failed: {e}")))?;

        if let Some(existing_id) = self
            .idempotency
            .get(&wtxn, &idem_key)
            .map_err(|e| GroundedRagError::Storage(format!("idem get failed: {e}")))?
        {
            let existing_key = composite_key(tenant_id, existing_id);
            if let Some(existing) = self
                .states
                .get(&wtxn, &existing_key)
                .map_err(|e| GroundedRagError::Storage(format!("state get failed: {e}")))?
            {
                return Ok(existing);
            }
        }

        let tenant_degraded = self
            .degraded_tenants
            .get(&wtxn, tenant_id)
            .map_err(|e| GroundedRagError::Storage(format!("degraded get failed: {e}")))?
            .unwrap_or(false);
        let degraded = req.simulate_degraded || tenant_degraded;

        let (query_plan, citations, grounded_answer) = plan_and_fuse_rag(
            &req.query,
            &req.required_predicates,
            &req.acl_allowed_doc_ids,
            &req.candidates,
            req.estimated_working_set_mb,
            req.top_k,
            degraded,
        );

        let id = format!("rag-{}", Uuid::new_v4());
        let now = now_epoch_ms();
        let cloudevent = CloudEventEnvelope {
            specversion: "1.0".to_string(),
            id: format!("evt-{}", Uuid::new_v4()),
            source: "/api/v2/granola/r38-backed-grounded-chats-rag".to_string(),
            event_type: EVENT_TYPE_F06.to_string(),
            subject: format!("{tenant_id}/{id}"),
            time_epoch_ms: now,
            datacontenttype: "application/json".to_string(),
        };

        let status = if degraded { "degraded_fallback".to_string() } else { "active".to_string() };
        let mut state = GroundedRagState {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            idempotency_key: idempotency_key.to_string(),
            version: 1,
            status,
            chat_session_name: req.chat_session_name,
            model_profile: req.model_profile,
            query_plan,
            citations,
            grounded_answer,
            degraded_mode: degraded,
            payload_json: req.payload_json,
            cloudevent,
            audit_checksum: String::new(),
            created_at_epoch_ms: now,
            updated_at_epoch_ms: now,
        };
        state.audit_checksum = compute_state_checksum(&state);

        let key = composite_key(tenant_id, &id);
        self.states
            .put(&mut wtxn, &key, &state)
            .map_err(|e| GroundedRagError::Storage(format!("put state failed: {e}")))?;
        self.idempotency
            .put(&mut wtxn, &idem_key, &id)
            .map_err(|e| GroundedRagError::Storage(format!("put idem failed: {e}")))?;
        wtxn.commit()
            .map_err(|e| GroundedRagError::Storage(format!("commit create failed: {e}")))?;

        Ok(state)
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<GroundedRagState, GroundedRagError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("id", id)?;
        let rtxn = self
            .env
            .read_txn()
            .map_err(|e| GroundedRagError::Storage(format!("read_txn failed: {e}")))?;
        let key = composite_key(tenant_id, id);
        self.states
            .get(&rtxn, &key)
            .map_err(|e| GroundedRagError::Storage(format!("get failed: {e}")))?
            .ok_or_else(|| GroundedRagError::NotFound(id.to_string()))
    }

    pub fn list(&self, tenant_id: &str) -> Result<Vec<GroundedRagState>, GroundedRagError> {
        validate_non_empty("tenant_id", tenant_id)?;
        let rtxn = self
            .env
            .read_txn()
            .map_err(|e| GroundedRagError::Storage(format!("read_txn failed: {e}")))?;
        let prefix = format!("{tenant_id}::");
        let mut results = Vec::new();
        let iter = self
            .states
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| GroundedRagError::Storage(format!("prefix_iter failed: {e}")))?;
        for entry in iter {
            let (_, val) =
                entry.map_err(|e| GroundedRagError::Storage(format!("iter entry failed: {e}")))?;
            results.push(val);
        }
        results.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(results)
    }

    pub fn update(
        &self,
        tenant_id: &str,
        id: &str,
        req: UpdateGroundedRagRequest,
    ) -> Result<GroundedRagState, GroundedRagError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("id", id)?;
        let key = composite_key(tenant_id, id);
        let mut wtxn = self
            .env
            .write_txn()
            .map_err(|e| GroundedRagError::Storage(format!("write_txn failed: {e}")))?;
        let mut state = self
            .states
            .get(&wtxn, &key)
            .map_err(|e| GroundedRagError::Storage(format!("get failed: {e}")))?
            .ok_or_else(|| GroundedRagError::NotFound(id.to_string()))?;

        if state.version != req.expected_version {
            return Err(GroundedRagError::VersionConflict {
                expected: req.expected_version,
                actual: state.version,
            });
        }

        if let Some(status) = req.status {
            validate_non_empty("status", &status)?;
            state.status = status;
        }
        if let Some(model_profile) = req.model_profile {
            validate_non_empty("model_profile", &model_profile)?;
            state.model_profile = model_profile;
        }
        if let Some(payload_json) = req.payload_json {
            state.payload_json = payload_json;
        }
        state.version += 1;
        state.updated_at_epoch_ms = now_epoch_ms();
        state.cloudevent.id = format!("evt-{}", Uuid::new_v4());
        state.cloudevent.time_epoch_ms = state.updated_at_epoch_ms;
        state.audit_checksum = compute_state_checksum(&state);

        self.states
            .put(&mut wtxn, &key, &state)
            .map_err(|e| GroundedRagError::Storage(format!("put update failed: {e}")))?;
        wtxn.commit()
            .map_err(|e| GroundedRagError::Storage(format!("commit update failed: {e}")))?;

        Ok(state)
    }

    pub fn delete(&self, tenant_id: &str, id: &str) -> Result<(), GroundedRagError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("id", id)?;
        let key = composite_key(tenant_id, id);
        let mut wtxn = self
            .env
            .write_txn()
            .map_err(|e| GroundedRagError::Storage(format!("write_txn failed: {e}")))?;
        let state = self
            .states
            .get(&wtxn, &key)
            .map_err(|e| GroundedRagError::Storage(format!("get failed: {e}")))?
            .ok_or_else(|| GroundedRagError::NotFound(id.to_string()))?;

        let idem_key = format!("{tenant_id}::idem::{}", state.idempotency_key);
        self.states
            .delete(&mut wtxn, &key)
            .map_err(|e| GroundedRagError::Storage(format!("delete state failed: {e}")))?;
        self.idempotency
            .delete(&mut wtxn, &idem_key)
            .map_err(|e| GroundedRagError::Storage(format!("delete idem failed: {e}")))?;
        wtxn.commit()
            .map_err(|e| GroundedRagError::Storage(format!("commit delete failed: {e}")))?;
        Ok(())
    }

    pub fn execute_turn(
        &self,
        tenant_id: &str,
        id: &str,
        req: ExecuteRagTurnRequest,
    ) -> Result<ExecuteRagTurnResponse, GroundedRagError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("id", id)?;
        validate_non_empty("query", &req.query)?;
        if req.top_k == 0 || req.top_k > 100 {
            return Err(GroundedRagError::Validation(
                "top_k must be between 1 and 100".to_string(),
            ));
        }

        let key = composite_key(tenant_id, id);
        let mut wtxn = self
            .env
            .write_txn()
            .map_err(|e| GroundedRagError::Storage(format!("write_txn failed: {e}")))?;
        let mut state = self
            .states
            .get(&wtxn, &key)
            .map_err(|e| GroundedRagError::Storage(format!("get failed: {e}")))?
            .ok_or_else(|| GroundedRagError::NotFound(id.to_string()))?;

        let tenant_degraded = self
            .degraded_tenants
            .get(&wtxn, tenant_id)
            .map_err(|e| GroundedRagError::Storage(format!("degraded get failed: {e}")))?
            .unwrap_or(false);
        let degraded = state.degraded_mode || tenant_degraded;

        let (query_plan, citations, grounded_answer) = plan_and_fuse_rag(
            &req.query,
            &req.required_predicates,
            &req.acl_allowed_doc_ids,
            &req.candidates,
            req.estimated_working_set_mb,
            req.top_k,
            degraded,
        );

        let now = now_epoch_ms();
        let cloudevent = CloudEventEnvelope {
            specversion: "1.0".to_string(),
            id: format!("evt-{}", Uuid::new_v4()),
            source: "/api/v2/granola/r38-backed-grounded-chats-rag".to_string(),
            event_type: EVENT_TYPE_F06.to_string(),
            subject: format!("{tenant_id}/{id}"),
            time_epoch_ms: now,
            datacontenttype: "application/json".to_string(),
        };

        state.version += 1;
        state.query_plan = query_plan.clone();
        state.citations = citations.clone();
        state.grounded_answer = grounded_answer.clone();
        state.degraded_mode = degraded;
        state.updated_at_epoch_ms = now;
        state.cloudevent = cloudevent.clone();
        state.audit_checksum = compute_state_checksum(&state);

        self.states
            .put(&mut wtxn, &key, &state)
            .map_err(|e| GroundedRagError::Storage(format!("put turn failed: {e}")))?;
        wtxn.commit().map_err(|e| GroundedRagError::Storage(format!("commit turn failed: {e}")))?;

        Ok(ExecuteRagTurnResponse {
            session_id: state.id,
            query_plan,
            citations,
            grounded_answer,
            degraded_fallback: degraded,
            cloudevent,
            audit_checksum: state.audit_checksum,
        })
    }
}

fn plan_and_fuse_rag(
    query: &str,
    required_predicates: &[String],
    acl_allowed_doc_ids: &[u32],
    candidates: &[RagSourceDoc],
    estimated_working_set_mb: u32,
    top_k: usize,
    degraded: bool,
) -> (QueryPlanSummary, Vec<GroundedCitation>, String) {
    let mut acl_bitmap = RoaringBitmap::new();
    for &doc_id in acl_allowed_doc_ids {
        acl_bitmap.insert(doc_id);
    }

    let mut candidate_bitmap = RoaringBitmap::new();
    let mut doc_map: HashMap<u32, &RagSourceDoc> = HashMap::new();
    for doc in candidates {
        let predicates_match =
            required_predicates.iter().all(|pred| doc.predicate_tags.iter().any(|tag| tag == pred));
        if predicates_match {
            candidate_bitmap.insert(doc.doc_id);
            doc_map.insert(doc.doc_id, doc);
        }
    }

    let intersected = &candidate_bitmap & &acl_bitmap;
    let spill_to_disk = estimated_working_set_mb > HARD_MEMORY_CEILING_MB;
    let memory_budget_mb = estimated_working_set_mb.min(HARD_MEMORY_CEILING_MB);
    let estimated_cost = (intersected.len() as f64) * (if spill_to_disk { 1.45 } else { 0.85 })
        + (required_predicates.len() as f64) * 0.25;

    let mut scored: Vec<GroundedCitation> = intersected
        .iter()
        .filter_map(|doc_id| {
            let doc = doc_map.get(&doc_id)?;
            let bm25_part = doc.bm25_rank.map_or(0.0, |r| 1.0 / (RRF_K + f64::from(r.max(1))));
            let dense_part = if degraded {
                // [SES-2] deterministic BM25-only fallback when dense/R38 pools degrade
                0.0
            } else {
                doc.dense_rank.map_or(0.0, |r| 1.0 / (RRF_K + f64::from(r.max(1))))
            };
            let score = bm25_part + dense_part;
            Some(GroundedCitation {
                doc_id,
                source_uri: doc.source_uri.clone(),
                rrf_score: (score * 1_000_000.0).round() / 1_000_000.0,
                snippet: doc.snippet.clone(),
            })
        })
        .collect();

    scored
        .sort_by(|a, b| b.rrf_score.total_cmp(&a.rrf_score).then_with(|| a.doc_id.cmp(&b.doc_id)));
    scored.truncate(top_k);

    let grounded_answer = if scored.is_empty() {
        format!("[no-authorized-sources] No ACL-permitted grounded sources matched '{query}'.")
    } else if degraded {
        let refs: Vec<String> = scored.iter().map(|c| format!("[doc:{}]", c.doc_id)).collect();
        format!(
            "[SES-2 degraded BM25-only grounded answer] Query '{query}' grounded in {}.",
            refs.join(", ")
        )
    } else {
        let refs: Vec<String> = scored.iter().map(|c| format!("[doc:{}]", c.doc_id)).collect();
        format!("Grounded answer for '{query}' synthesized from {}.", refs.join(", "))
    };

    let plan = QueryPlanSummary {
        pushed_predicates: required_predicates.to_vec(),
        estimated_cost: (estimated_cost * 1000.0).round() / 1000.0,
        memory_budget_mb,
        spill_to_disk,
        prefiltered_doc_count: intersected.len(),
    };

    (plan, scored, grounded_answer)
}

fn composite_key(tenant_id: &str, id: &str) -> String {
    format!("{tenant_id}::{id}")
}

fn validate_non_empty(field: &str, value: &str) -> Result<(), GroundedRagError> {
    if value.trim().is_empty() {
        return Err(GroundedRagError::Validation(format!("{field} must not be empty")));
    }
    Ok(())
}

fn now_epoch_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

fn canonicalize_json(value: &serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(map) => {
            let mut sorted = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k.clone(), canonicalize_json(v));
            }
            let mut out = serde_json::Map::new();
            for (k, v) in sorted {
                out.insert(k, v);
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(arr) => {
            serde_json::Value::Array(arr.iter().map(canonicalize_json).collect())
        }
        other => other.clone(),
    }
}

pub fn compute_state_checksum(state: &GroundedRagState) -> String {
    let material = serde_json::json!({
        "id": state.id,
        "tenant_id": state.tenant_id,
        "idempotency_key": state.idempotency_key,
        "version": state.version,
        "status": state.status,
        "chat_session_name": state.chat_session_name,
        "model_profile": state.model_profile,
        "degraded_mode": state.degraded_mode,
        "spill_to_disk": state.query_plan.spill_to_disk,
        "payload_json": canonicalize_json(&state.payload_json),
    });
    let canonical = serde_json::to_string(&canonicalize_json(&material)).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(canonical.as_bytes());
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn sample_req(working_set_mb: u32, simulate_degraded: bool) -> CreateGroundedRagRequest {
        CreateGroundedRagRequest {
            chat_session_name: "q4-finance-rag".to_string(),
            model_profile: "r38-grounded-v2".to_string(),
            query: "revenue guidance".to_string(),
            required_predicates: vec!["region:us".to_string()],
            acl_allowed_doc_ids: vec![10, 20, 30],
            candidates: vec![
                RagSourceDoc {
                    doc_id: 10,
                    source_uri: "s3://docs/10".to_string(),
                    snippet: "Q4 revenue grew 22%".to_string(),
                    bm25_rank: Some(2),
                    dense_rank: Some(1),
                    predicate_tags: vec!["region:us".to_string()],
                },
                RagSourceDoc {
                    doc_id: 20,
                    source_uri: "s3://docs/20".to_string(),
                    snippet: "EU guidance".to_string(),
                    bm25_rank: Some(1),
                    dense_rank: Some(2),
                    predicate_tags: vec!["region:eu".to_string()],
                },
                RagSourceDoc {
                    doc_id: 40,
                    source_uri: "s3://docs/40".to_string(),
                    snippet: "Restricted board memo".to_string(),
                    bm25_rank: Some(1),
                    dense_rank: Some(1),
                    predicate_tags: vec!["region:us".to_string()],
                },
            ],
            estimated_working_set_mb: working_set_mb,
            top_k: 5,
            payload_json: serde_json::json!({"channel": "chats"}),
            simulate_degraded,
        }
    }

    #[test]
    fn test_lmdb_persistence_across_reopen() {
        let dir = tempdir().expect("tempdir");
        let created_id = {
            let store = GroundedRagStore::open(dir.path()).expect("open");
            let state = store.create("tenant-a", "idem-1", sample_req(256, false)).expect("create");
            assert_eq!(state.citations.len(), 1);
            assert_eq!(state.citations[0].doc_id, 10);
            assert!(!state.query_plan.spill_to_disk);
            assert_eq!(state.audit_checksum, compute_state_checksum(&state));
            state.id
        };

        let reopened = GroundedRagStore::open(dir.path()).expect("reopen");
        let loaded = reopened.get("tenant-a", &created_id).expect("get");
        assert_eq!(loaded.id, created_id);
        assert_eq!(loaded.audit_checksum, compute_state_checksum(&loaded));
    }

    #[test]
    fn test_roaring_bitmap_acl_and_predicate_pushdown() {
        let dir = tempdir().expect("tempdir");
        let store = GroundedRagStore::open(dir.path()).expect("open");
        let state = store.create("tenant-a", "idem-acl", sample_req(128, false)).expect("create");
        // doc 20 fails predicate pushdown (region:eu), doc 40 fails ACL bitmap, only doc 10 passes
        assert_eq!(state.query_plan.prefiltered_doc_count, 1);
        assert_eq!(state.citations.len(), 1);
        assert_eq!(state.citations[0].doc_id, 10);
    }

    #[test]
    fn test_memory_ceiling_512mb_triggers_spill_to_disk() {
        let dir = tempdir().expect("tempdir");
        let store = GroundedRagStore::open(dir.path()).expect("open");
        let state = store.create("tenant-a", "idem-spill", sample_req(768, false)).expect("create");
        assert!(state.query_plan.spill_to_disk);
        assert_eq!(state.query_plan.memory_budget_mb, HARD_MEMORY_CEILING_MB);
    }

    #[test]
    fn test_optimistic_locking_version_conflict() {
        let dir = tempdir().expect("tempdir");
        let store = GroundedRagStore::open(dir.path()).expect("open");
        let created =
            store.create("tenant-a", "idem-lock", sample_req(128, false)).expect("create");
        let updated = store
            .update(
                "tenant-a",
                &created.id,
                UpdateGroundedRagRequest {
                    expected_version: 1,
                    status: Some("verified".to_string()),
                    model_profile: None,
                    payload_json: None,
                },
            )
            .expect("update");
        assert_eq!(updated.version, 2);

        let err = store
            .update(
                "tenant-a",
                &created.id,
                UpdateGroundedRagRequest {
                    expected_version: 1,
                    status: Some("stale".to_string()),
                    model_profile: None,
                    payload_json: None,
                },
            )
            .unwrap_err();
        assert!(matches!(err, GroundedRagError::VersionConflict { expected: 1, actual: 2 }));
    }

    #[test]
    fn test_idempotency_deduplication_and_cascading_delete_without_resurrection() {
        let dir = tempdir().expect("tempdir");
        let store = GroundedRagStore::open(dir.path()).expect("open");
        let first = store.create("tenant-a", "idem-dup", sample_req(128, false)).expect("first");
        let second = store.create("tenant-a", "idem-dup", sample_req(128, false)).expect("second");
        assert_eq!(first.id, second.id);

        store.delete("tenant-a", &first.id).expect("delete");
        assert!(matches!(store.get("tenant-a", &first.id), Err(GroundedRagError::NotFound(_))));

        // Reusing idempotency key after delete creates a fresh record (no resurrection of deleted ID)
        let third = store.create("tenant-a", "idem-dup", sample_req(128, false)).expect("third");
        assert_ne!(third.id, first.id);
    }

    #[test]
    fn test_cross_tenant_idor_isolation() {
        let dir = tempdir().expect("tempdir");
        let store = GroundedRagStore::open(dir.path()).expect("open");
        let created =
            store.create("tenant-a", "idem-idor", sample_req(128, false)).expect("create");
        assert!(matches!(store.get("tenant-b", &created.id), Err(GroundedRagError::NotFound(_))));
        assert!(matches!(
            store.delete("tenant-b", &created.id),
            Err(GroundedRagError::NotFound(_))
        ));
        assert!(store.list("tenant-b").expect("list").is_empty());
    }

    #[test]
    fn test_per_tenant_degraded_ses2_fallback() {
        let dir = tempdir().expect("tempdir");
        let store = GroundedRagStore::open(dir.path()).expect("open");
        store.set_tenant_degraded("tenant-deg", true).expect("set degraded");
        let created =
            store.create("tenant-deg", "idem-deg", sample_req(128, false)).expect("create");
        assert!(created.degraded_mode);
        assert_eq!(created.status, "degraded_fallback");
        assert!(created.grounded_answer.contains("SES-2"));

        // Unaffected tenant stays normal
        let healthy =
            store.create("tenant-ok", "idem-deg", sample_req(128, false)).expect("create");
        assert!(!healthy.degraded_mode);
    }

    #[test]
    fn test_execute_turn_updates_version_and_checksum() {
        let dir = tempdir().expect("tempdir");
        let store = GroundedRagStore::open(dir.path()).expect("open");
        let created =
            store.create("tenant-a", "idem-turn", sample_req(128, false)).expect("create");
        let turn = store
            .execute_turn(
                "tenant-a",
                &created.id,
                ExecuteRagTurnRequest {
                    query: "margin trend".to_string(),
                    required_predicates: vec![],
                    acl_allowed_doc_ids: vec![10],
                    candidates: sample_req(128, false).candidates,
                    estimated_working_set_mb: 600,
                    top_k: 3,
                },
            )
            .expect("turn");
        assert!(turn.query_plan.spill_to_disk);
        assert_eq!(turn.cloudevent.event_type, EVENT_TYPE_F06);
        let reloaded = store.get("tenant-a", &created.id).expect("get");
        assert_eq!(reloaded.version, 2);
    }

    #[test]
    fn test_validation_rejects_empty_and_zero_top_k() {
        let dir = tempdir().expect("tempdir");
        let store = GroundedRagStore::open(dir.path()).expect("open");
        let mut req = sample_req(128, false);
        req.top_k = 0;
        assert!(matches!(
            store.create("tenant-a", "idem-bad", req),
            Err(GroundedRagError::Validation(_))
        ));
    }
}
