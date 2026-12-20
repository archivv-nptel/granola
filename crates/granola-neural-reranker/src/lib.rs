use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use heed::types::{SerdeJson, Str};
use heed::{CommitOrAbort, Database, Env, EnvOpenOptions, RoTxn, WithoutTls};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

/// Genesis SHA-256 checksum anchoring the start of each tenant's audit chain.
pub const GENESIS_AUDIT_CHECKSUM: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Default cross-encoder model identifier.
pub const DEFAULT_MODEL_ID: &str = "r38-cross-encoder-v1";

/// Deterministic fallback model identifier used under `[SES-2]` degraded pool mode.
pub const DEGRADED_FALLBACK_MODEL_ID: &str = "r38-deterministic-lexical-fallback-v1";

/// LMDB database name for Feature R24-F05 state records.
pub const DB_STATES: &str = "granola_core_f05_state_f05";

/// LMDB database name for Feature R24-F05 idempotency deduplication index.
pub const DB_IDEMPOTENCY: &str = "granola_core_f05_idempotency";

/// LMDB database name for Feature R24-F05 SHA-256 tamper-evident audit chain.
pub const DB_AUDIT_CHAIN: &str = "granola_core_f05_audit_chain";

/// Error type for neural reranker operations and LMDB persistence.
#[derive(Debug, Error)]
pub enum RerankerError {
    #[error("storage error: {0}")]
    Storage(#[from] heed::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("validation error: {0}")]
    Validation(String),
    #[error("record not found: {0}")]
    NotFound(String),
    #[error("tenant access denied for record: {0}")]
    TenantAccessDenied(String),
}

/// Candidate document supplied to the cross-encoder reranker.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RerankDocument {
    pub doc_id: String,
    pub text: String,
    pub initial_score: f32,
    #[serde(default)]
    pub metadata: serde_json::Value,
}

/// Fail-closed governance policy evaluated as a multi-stage DAG before returning results.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct GovernancePolicy {
    pub blocked_terms: Vec<String>,
    pub required_tenant_tag: Option<String>,
    pub min_score_threshold: f32,
}

impl Default for GovernancePolicy {
    fn default() -> Self {
        Self { blocked_terms: Vec::new(), required_tenant_tag: None, min_score_threshold: 0.0 }
    }
}

/// Scored document surviving the cross-encoder and fail-closed governance policy DAG.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RankedDocument {
    pub doc_id: String,
    pub text: String,
    pub initial_score: f32,
    pub rerank_score: f32,
    pub tfidf_overlap: f32,
    pub phrase_bonus: f32,
    pub bigram_proximity: f32,
    pub normalized_prior: f32,
    pub metadata: serde_json::Value,
}

/// Document removed by the fail-closed governance policy DAG.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FilteredDocument {
    pub doc_id: String,
    pub stage: String,
    pub reason: String,
    pub score_before_filter: Option<f32>,
}

/// Request payload for `rerank_and_record`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RerankRequest {
    pub tenant_id: String,
    pub query: String,
    pub documents: Vec<RerankDocument>,
    #[serde(default)]
    pub policy: GovernancePolicy,
    pub model_id: Option<String>,
    pub idempotency_key: Option<String>,
    #[serde(default)]
    pub top_k: Option<usize>,
    #[serde(default)]
    pub simulate_pool_degraded: bool,
}

/// Persisted state entity stored in `granola_core_f05_state_f05`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RerankerStateRecord {
    pub id: String,
    pub tenant_id: String,
    pub idempotency_key: Option<String>,
    pub status: String,
    pub model_id: String,
    pub payload_json: serde_json::Value,
    pub prev_audit_checksum: String,
    pub audit_checksum: String,
    pub degraded_fallback_used: bool,
    pub created_at_epoch: u64,
    pub updated_at_epoch: u64,
}

/// Partial update payload for `update_state`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct StateUpdateRequest {
    pub status: Option<String>,
    pub model_id: Option<String>,
    pub payload_json: Option<serde_json::Value>,
}

/// Outcome returned by `rerank_and_record`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RerankOutcome {
    pub record: RerankerStateRecord,
    pub ranked_documents: Vec<RankedDocument>,
    pub filtered_documents: Vec<FilteredDocument>,
    pub idempotent_replay: bool,
}

/// Tamper-evident SHA-256 hash-chained audit entry stored per tenant in `granola_core_f05_audit_chain`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AuditChainEntry {
    pub sequence: u64,
    pub tenant_id: String,
    pub record_id: String,
    pub operation: String,
    pub status: String,
    pub model_id: String,
    pub payload_sha256: String,
    pub prev_audit_checksum: String,
    pub audit_checksum: String,
    pub timestamp_epoch: u64,
}

/// Persisted payload stored inside `RerankerStateRecord::payload_json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
struct RerankAuditPayload {
    query: String,
    ranked_documents: Vec<RankedDocument>,
    filtered_documents: Vec<FilteredDocument>,
    policy: GovernancePolicy,
}

/// Cross-encoder neural reranker and LMDB-backed governance store.
pub struct NeuralRerankerStore {
    env: Env<WithoutTls>,
    states: Database<'static, Str, SerdeJson<RerankerStateRecord>>,
    idempotency: Database<'static, Str, Str>,
    audit_chain: Database<'static, Str, SerdeJson<AuditChainEntry>>,
    pool_degraded: AtomicBool,
}

impl NeuralRerankerStore {
    /// Opens or initializes the LMDB-backed reranker store at `path`.
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self, RerankerError> {
        std::fs::create_dir_all(path.as_ref())?;
        let options = EnvOpenOptions::new();
        let mut options = options.read_txn_without_tls();
        options.map_size(64 * 1024 * 1024);
        options.max_dbs(8);
        let env = unsafe { options.open(path.as_ref()) }?;
        let wtxn = env.write_txn()?;
        let (states, idempotency, audit_chain) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, RerankerError> {
                let states = dbo.create_database(wtxn, Some(DB_STATES))?;
                let idempotency = dbo.create_database(wtxn, Some(DB_IDEMPOTENCY))?;
                let audit_chain = dbo.create_database(wtxn, Some(DB_AUDIT_CHAIN))?;
                Ok(CommitOrAbort::<_, ()>::Commit((states, idempotency, audit_chain)))
            })?
            .unwrap_commit();

        Ok(Self { env, states, idempotency, audit_chain, pool_degraded: AtomicBool::new(false) })
    }

    /// Toggles `[SES-2]` simulated degraded pool mode at the store level.
    pub fn set_simulate_pool_degraded(&self, degraded: bool) {
        self.pool_degraded.store(degraded, Ordering::SeqCst);
    }

    /// Returns whether store-level degraded pool fallback mode is active.
    pub fn is_pool_degraded(&self) -> bool {
        self.pool_degraded.load(Ordering::SeqCst)
    }

    /// Executes cross-encoder reranking with fail-closed governance filtering, idempotency
    /// deduplication, `[SES-2]` degraded fallback support, and SHA-256 audit chaining.
    pub fn rerank_and_record(
        &self,
        request: RerankRequest,
    ) -> Result<RerankOutcome, RerankerError> {
        validate_non_empty("tenant_id", &request.tenant_id)?;
        validate_non_empty("query", &request.query)?;
        if !request.policy.min_score_threshold.is_finite()
            || !(0.0..=1.0).contains(&request.policy.min_score_threshold)
        {
            return Err(RerankerError::Validation(
                "policy.min_score_threshold must be finite and within [0.0, 1.0]".to_string(),
            ));
        }

        let normalized_idem_key = request
            .idempotency_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        let mut wtxn = self.env.write_txn()?;

        // Check tenant-scoped Idempotency-Key deduplication first.
        if let Some(ref idem_key) = normalized_idem_key {
            let composite_key = idempotency_db_key(&request.tenant_id, idem_key);
            if let Some(existing_id) = self.idempotency.get(&wtxn, &composite_key)? {
                let existing_id_owned = existing_id.to_owned();
                if let Some(record) = self.states.get(&wtxn, &existing_id_owned)? {
                    if record.tenant_id != request.tenant_id {
                        return Err(RerankerError::TenantAccessDenied(existing_id_owned));
                    }
                    let (ranked_documents, filtered_documents) =
                        extract_rerank_lists(&record.payload_json);
                    return Ok(RerankOutcome {
                        record,
                        ranked_documents,
                        filtered_documents,
                        idempotent_replay: true,
                    });
                }
            }
        }

        let degraded = request.simulate_pool_degraded || self.is_pool_degraded();
        let (mut ranked_documents, filtered_documents) =
            evaluate_rerank_dag(&request.query, &request.documents, &request.policy, degraded);

        if let Some(top_k) = request.top_k {
            ranked_documents.truncate(top_k);
        }

        let model_id = if degraded {
            DEGRADED_FALLBACK_MODEL_ID.to_string()
        } else {
            request
                .model_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(DEFAULT_MODEL_ID)
                .to_string()
        };
        let status =
            if degraded { "completed_degraded".to_string() } else { "completed".to_string() };

        let payload_struct = RerankAuditPayload {
            query: request.query,
            ranked_documents: ranked_documents.clone(),
            filtered_documents: filtered_documents.clone(),
            policy: request.policy,
        };
        let payload_json = serde_json::to_value(&payload_struct)?;
        let payload_sha256 = sha256_json(&payload_json)?;

        let now = current_epoch_secs();
        let record_id = Uuid::new_v4().to_string();
        let (next_seq, prev_checksum) = self.latest_audit_head(&wtxn, &request.tenant_id)?;
        let audit_checksum = compute_audit_checksum(
            next_seq,
            &request.tenant_id,
            &record_id,
            "rerank_create",
            &status,
            &model_id,
            &payload_sha256,
            &prev_checksum,
            now,
        );

        let record = RerankerStateRecord {
            id: record_id.clone(),
            tenant_id: request.tenant_id.clone(),
            idempotency_key: normalized_idem_key.clone(),
            status: status.clone(),
            model_id: model_id.clone(),
            payload_json,
            prev_audit_checksum: prev_checksum.clone(),
            audit_checksum: audit_checksum.clone(),
            degraded_fallback_used: degraded,
            created_at_epoch: now,
            updated_at_epoch: now,
        };

        let audit_entry = AuditChainEntry {
            sequence: next_seq,
            tenant_id: request.tenant_id.clone(),
            record_id: record_id.clone(),
            operation: "rerank_create".to_string(),
            status,
            model_id,
            payload_sha256,
            prev_audit_checksum: prev_checksum,
            audit_checksum,
            timestamp_epoch: now,
        };

        self.states.put(&mut wtxn, &record.id, &record)?;
        if let Some(ref idem_key) = normalized_idem_key {
            let composite_key = idempotency_db_key(&request.tenant_id, idem_key);
            self.idempotency.put(&mut wtxn, &composite_key, &record.id)?;
        }
        let audit_key = audit_db_key(&request.tenant_id, next_seq);
        self.audit_chain.put(&mut wtxn, &audit_key, &audit_entry)?;
        wtxn.commit()?;

        Ok(RerankOutcome { record, ranked_documents, filtered_documents, idempotent_replay: false })
    }

    /// Verifies the full SHA-256 hash-chained audit trail for `tenant_id` and cross-checks
    /// all live state records for that tenant against their latest audit entry.
    pub fn verify_audit_chain(&self, tenant_id: &str) -> Result<bool, RerankerError> {
        validate_non_empty("tenant_id", tenant_id)?;
        let rtxn = self.env.read_txn()?;
        let prefix = format!("{tenant_id}:");

        let mut expected_seq: u64 = 0;
        let mut expected_prev = GENESIS_AUDIT_CHECKSUM.to_string();
        let mut latest_by_record: HashMap<String, AuditChainEntry> = HashMap::new();

        for item in self.audit_chain.iter(&rtxn)? {
            let (key, entry) = item?;
            if !key.starts_with(&prefix) {
                continue;
            }
            if entry.tenant_id != tenant_id {
                return Ok(false);
            }
            if entry.sequence != expected_seq {
                return Ok(false);
            }
            if entry.prev_audit_checksum != expected_prev {
                return Ok(false);
            }
            let recomputed = compute_audit_checksum(
                entry.sequence,
                &entry.tenant_id,
                &entry.record_id,
                &entry.operation,
                &entry.status,
                &entry.model_id,
                &entry.payload_sha256,
                &entry.prev_audit_checksum,
                entry.timestamp_epoch,
            );
            if recomputed != entry.audit_checksum {
                return Ok(false);
            }
            expected_prev = entry.audit_checksum.clone();
            expected_seq = expected_seq.saturating_add(1);
            latest_by_record.insert(entry.record_id.clone(), entry);
        }

        // Cross-check every live state record belonging to this tenant against the audit chain.
        for item in self.states.iter(&rtxn)? {
            let (_key, record) = item?;
            if record.tenant_id != tenant_id {
                continue;
            }
            let Some(latest_entry) = latest_by_record.get(&record.id) else {
                return Ok(false);
            };
            if latest_entry.operation == "delete" {
                return Ok(false);
            }
            if record.audit_checksum != latest_entry.audit_checksum
                || record.prev_audit_checksum != latest_entry.prev_audit_checksum
                || record.status != latest_entry.status
                || record.model_id != latest_entry.model_id
            {
                return Ok(false);
            }
            let live_payload_hash = sha256_json(&record.payload_json)?;
            if live_payload_hash != latest_entry.payload_sha256 {
                return Ok(false);
            }
        }

        Ok(true)
    }

    /// Lists all state records belonging exclusively to `tenant_id`.
    pub fn list_states(&self, tenant_id: &str) -> Result<Vec<RerankerStateRecord>, RerankerError> {
        validate_non_empty("tenant_id", tenant_id)?;
        let rtxn = self.env.read_txn()?;
        let mut results = Vec::new();
        for item in self.states.iter(&rtxn)? {
            let (_key, record) = item?;
            if record.tenant_id == tenant_id {
                results.push(record);
            }
        }
        results.sort_by(|a, b| {
            a.created_at_epoch.cmp(&b.created_at_epoch).then_with(|| a.id.cmp(&b.id))
        });
        Ok(results)
    }

    /// Retrieves a single state record by `id` strictly scoped to `tenant_id` (IDOR-safe).
    pub fn get_state(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<Option<RerankerStateRecord>, RerankerError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("id", id)?;
        let rtxn = self.env.read_txn()?;
        match self.states.get(&rtxn, id)? {
            Some(record) if record.tenant_id == tenant_id => Ok(Some(record)),
            _ => Ok(None),
        }
    }

    /// Updates mutable fields of a tenant-owned state record and appends a new SHA-256 audit entry.
    pub fn update_state(
        &self,
        tenant_id: &str,
        id: &str,
        update: StateUpdateRequest,
    ) -> Result<RerankerStateRecord, RerankerError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("id", id)?;
        if update.status.is_none() && update.model_id.is_none() && update.payload_json.is_none() {
            return Err(RerankerError::Validation(
                "at least one field must be provided for update".to_string(),
            ));
        }

        let mut wtxn = self.env.write_txn()?;
        let mut record = match self.states.get(&wtxn, id)? {
            Some(existing) if existing.tenant_id == tenant_id => existing,
            Some(_) => return Err(RerankerError::TenantAccessDenied(id.to_string())),
            None => return Err(RerankerError::NotFound(id.to_string())),
        };

        if let Some(status) = update.status {
            validate_non_empty("status", &status)?;
            record.status = status;
        }
        if let Some(model_id) = update.model_id {
            validate_non_empty("model_id", &model_id)?;
            record.model_id = model_id;
        }
        if let Some(payload_json) = update.payload_json {
            record.payload_json = payload_json;
        }

        let now = current_epoch_secs();
        let payload_sha256 = sha256_json(&record.payload_json)?;
        let (next_seq, prev_checksum) = self.latest_audit_head(&wtxn, tenant_id)?;
        let audit_checksum = compute_audit_checksum(
            next_seq,
            tenant_id,
            &record.id,
            "update",
            &record.status,
            &record.model_id,
            &payload_sha256,
            &prev_checksum,
            now,
        );

        record.prev_audit_checksum = prev_checksum.clone();
        record.audit_checksum = audit_checksum.clone();
        record.updated_at_epoch = now;

        let audit_entry = AuditChainEntry {
            sequence: next_seq,
            tenant_id: tenant_id.to_string(),
            record_id: record.id.clone(),
            operation: "update".to_string(),
            status: record.status.clone(),
            model_id: record.model_id.clone(),
            payload_sha256,
            prev_audit_checksum: prev_checksum,
            audit_checksum,
            timestamp_epoch: now,
        };

        self.states.put(&mut wtxn, &record.id, &record)?;
        let audit_key = audit_db_key(tenant_id, next_seq);
        self.audit_chain.put(&mut wtxn, &audit_key, &audit_entry)?;
        wtxn.commit()?;

        Ok(record)
    }

    /// Deletes a tenant-owned state record, clears its idempotency mapping, and appends a
    /// tamper-evident deletion entry to the tenant's audit chain.
    pub fn delete_state(&self, tenant_id: &str, id: &str) -> Result<bool, RerankerError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("id", id)?;

        let mut wtxn = self.env.write_txn()?;
        let existing = match self.states.get(&wtxn, id)? {
            Some(record) if record.tenant_id == tenant_id => record,
            Some(_) => return Err(RerankerError::TenantAccessDenied(id.to_string())),
            None => return Ok(false),
        };

        let removed = self.states.delete(&mut wtxn, id)?;
        if let Some(ref idem_key) = existing.idempotency_key {
            let composite_key = idempotency_db_key(tenant_id, idem_key);
            let _ = self.idempotency.delete(&mut wtxn, &composite_key)?;
        }

        let now = current_epoch_secs();
        let tombstone_payload = serde_json::json!({ "deleted_id": id });
        let payload_sha256 = sha256_json(&tombstone_payload)?;
        let (next_seq, prev_checksum) = self.latest_audit_head(&wtxn, tenant_id)?;
        let audit_checksum = compute_audit_checksum(
            next_seq,
            tenant_id,
            id,
            "delete",
            "deleted",
            &existing.model_id,
            &payload_sha256,
            &prev_checksum,
            now,
        );

        let audit_entry = AuditChainEntry {
            sequence: next_seq,
            tenant_id: tenant_id.to_string(),
            record_id: id.to_string(),
            operation: "delete".to_string(),
            status: "deleted".to_string(),
            model_id: existing.model_id,
            payload_sha256,
            prev_audit_checksum: prev_checksum,
            audit_checksum,
            timestamp_epoch: now,
        };

        let audit_key = audit_db_key(tenant_id, next_seq);
        self.audit_chain.put(&mut wtxn, &audit_key, &audit_entry)?;
        wtxn.commit()?;

        Ok(removed)
    }

    fn latest_audit_head(
        &self,
        rtxn: &RoTxn<'_>,
        tenant_id: &str,
    ) -> Result<(u64, String), RerankerError> {
        let prefix = format!("{tenant_id}:");
        let mut last: Option<(u64, String)> = None;
        for item in self.audit_chain.iter(rtxn)? {
            let (key, entry) = item?;
            if key.starts_with(&prefix) {
                last = Some((entry.sequence, entry.audit_checksum));
            }
        }
        match last {
            Some((seq, checksum)) => Ok((seq.saturating_add(1), checksum)),
            None => Ok((0, GENESIS_AUDIT_CHECKSUM.to_string())),
        }
    }
}

/// Pure deterministic cross-encoder + fail-closed governance policy DAG evaluator.
pub fn evaluate_rerank_dag(
    query: &str,
    documents: &[RerankDocument],
    policy: &GovernancePolicy,
    degraded_fallback: bool,
) -> (Vec<RankedDocument>, Vec<FilteredDocument>) {
    let mut filtered = Vec::new();
    let mut eligible: Vec<&RerankDocument> = Vec::new();

    // Stage 1 & 2 (Pre-scoring fail-closed gates): tenant tag & blocked terms.
    for doc in documents {
        if let Some(ref required_tag) = policy.required_tenant_tag {
            if !metadata_has_tenant_tag(&doc.metadata, required_tag) {
                filtered.push(FilteredDocument {
                    doc_id: doc.doc_id.clone(),
                    stage: "tenant_tag_gate".to_string(),
                    reason: format!("missing required tenant tag '{required_tag}'"),
                    score_before_filter: None,
                });
                continue;
            }
        }

        if let Some(matched_term) = find_blocked_term(doc, &policy.blocked_terms) {
            filtered.push(FilteredDocument {
                doc_id: doc.doc_id.clone(),
                stage: "blocked_terms_gate".to_string(),
                reason: format!("matched blocked term '{matched_term}'"),
                score_before_filter: None,
            });
            continue;
        }

        eligible.push(doc);
    }

    if eligible.is_empty() {
        return (Vec::new(), filtered);
    }

    let query_tokens = tokenize(query);
    let query_normalized = query_tokens.join(" ");
    let unique_query_tokens: Vec<String> = unique_ordered(&query_tokens);
    let query_bigrams = extract_bigrams(&query_tokens);

    // Tokenize eligible documents once and compute document frequencies for smooth IDF.
    let doc_token_lists: Vec<Vec<String>> = eligible.iter().map(|d| tokenize(&d.text)).collect();
    let n_docs = eligible.len() as f32;
    let mut df_map: HashMap<&str, usize> = HashMap::new();
    for tokens in &doc_token_lists {
        let unique_doc: HashSet<&str> = tokens.iter().map(String::as_str).collect();
        for tok in unique_doc {
            *df_map.entry(tok).or_insert(0) += 1;
        }
    }

    let mut idf_weights: HashMap<&str, f32> = HashMap::new();
    let mut total_query_idf: f32 = 0.0;
    for q_tok in &unique_query_tokens {
        let df = *df_map.get(q_tok.as_str()).unwrap_or(&0) as f32;
        let idf = ((n_docs + 1.0) / (df + 1.0)).ln() + 1.0;
        idf_weights.insert(q_tok.as_str(), idf);
        total_query_idf += idf;
    }

    // Normalize initial retrieval priors across eligible candidates.
    let normalized_priors = normalize_initial_scores(&eligible);

    let mut ranked = Vec::new();
    for (idx, doc) in eligible.iter().enumerate() {
        let doc_tokens = &doc_token_lists[idx];
        let norm_prior = normalized_priors[idx];

        let (rerank_score, tfidf_overlap, phrase_bonus, bigram_proximity) = if degraded_fallback {
            score_degraded_fallback(&unique_query_tokens, doc_tokens, norm_prior)
        } else {
            score_cross_encoder(
                &unique_query_tokens,
                &query_normalized,
                &query_bigrams,
                doc_tokens,
                &idf_weights,
                total_query_idf,
                norm_prior,
            )
        };

        // Stage 3 (Post-scoring fail-closed gate): minimum relevance threshold.
        if !rerank_score.is_finite() || rerank_score < policy.min_score_threshold {
            filtered.push(FilteredDocument {
                doc_id: doc.doc_id.clone(),
                stage: "min_score_threshold_gate".to_string(),
                reason: format!(
                    "score {:.4} below threshold {:.4}",
                    rerank_score, policy.min_score_threshold
                ),
                score_before_filter: Some(rerank_score),
            });
            continue;
        }

        ranked.push(RankedDocument {
            doc_id: doc.doc_id.clone(),
            text: doc.text.clone(),
            initial_score: doc.initial_score,
            rerank_score,
            tfidf_overlap,
            phrase_bonus,
            bigram_proximity,
            normalized_prior: norm_prior,
            metadata: doc.metadata.clone(),
        });
    }

    // Deterministic descending score sort with doc_id tie-breaker.
    ranked.sort_by(|a, b| {
        b.rerank_score.total_cmp(&a.rerank_score).then_with(|| a.doc_id.cmp(&b.doc_id))
    });

    (ranked, filtered)
}

fn score_cross_encoder(
    unique_query_tokens: &[String],
    query_normalized: &str,
    query_bigrams: &[(String, String)],
    doc_tokens: &[String],
    idf_weights: &HashMap<&str, f32>,
    total_query_idf: f32,
    normalized_prior: f32,
) -> (f32, f32, f32, f32) {
    if unique_query_tokens.is_empty() || doc_tokens.is_empty() {
        let logit = -2.2 + 0.9 * normalized_prior;
        return (sigmoid(logit), 0.0, 0.0, 0.0);
    }

    // 1. TF-IDF weighted query-document overlap in [0.0, 1.0].
    let mut doc_tf: HashMap<&str, usize> = HashMap::new();
    for tok in doc_tokens {
        *doc_tf.entry(tok.as_str()).or_insert(0) += 1;
    }

    let mut weighted_match = 0.0_f32;
    for q_tok in unique_query_tokens {
        if let Some(&count) = doc_tf.get(q_tok.as_str()) {
            let tf_sat = (1.0 + (count as f32).ln()) / (1.0 + (count as f32).ln() + 0.5);
            // Scale saturated TF into [0.667, 1.0] so first match already counts strongly.
            let tf_factor = 0.35 + 0.65 * tf_sat;
            let idf = *idf_weights.get(q_tok.as_str()).unwrap_or(&1.0);
            weighted_match += idf * tf_factor;
        }
    }
    let tfidf_overlap = if total_query_idf > 0.0 {
        (weighted_match / total_query_idf).clamp(0.0, 1.0)
    } else {
        0.0
    };

    // 2. Exact normalized phrase match bonus in {0.0, 1.0}.
    let doc_normalized = doc_tokens.join(" ");
    let phrase_bonus = if unique_query_tokens.len() >= 2
        && !query_normalized.is_empty()
        && doc_normalized.contains(query_normalized)
    {
        1.0
    } else if unique_query_tokens.len() == 1 && doc_tf.contains_key(unique_query_tokens[0].as_str())
    {
        0.5
    } else {
        0.0
    };

    // 3. Bigram proximity alignment in [0.0, 1.0].
    let bigram_proximity = if query_bigrams.is_empty() {
        tfidf_overlap * 0.5
    } else {
        let doc_bigrams: HashSet<(&str, &str)> =
            doc_tokens.windows(2).map(|w| (w[0].as_str(), w[1].as_str())).collect();

        let mut bigram_score_sum = 0.0_f32;
        for (a, b) in query_bigrams {
            if doc_bigrams.contains(&(a.as_str(), b.as_str())) {
                bigram_score_sum += 1.0;
            } else if tokens_within_window(doc_tokens, a, b, 4) {
                bigram_score_sum += 0.45;
            }
        }
        (bigram_score_sum / query_bigrams.len() as f32).clamp(0.0, 1.0)
    };

    let logit = -2.2
        + 3.2 * tfidf_overlap
        + 1.4 * bigram_proximity
        + 1.2 * phrase_bonus
        + 0.9 * normalized_prior;
    let calibrated = sigmoid(logit);
    (calibrated, tfidf_overlap, phrase_bonus, bigram_proximity)
}

fn score_degraded_fallback(
    unique_query_tokens: &[String],
    doc_tokens: &[String],
    normalized_prior: f32,
) -> (f32, f32, f32, f32) {
    let q_set: HashSet<&str> = unique_query_tokens.iter().map(String::as_str).collect();
    let d_set: HashSet<&str> = doc_tokens.iter().map(String::as_str).collect();
    let intersection = q_set.intersection(&d_set).count() as f32;
    let coverage =
        if q_set.is_empty() { 0.0 } else { (intersection / q_set.len() as f32).clamp(0.0, 1.0) };
    let logit = -1.6 + 2.4 * coverage + 1.0 * normalized_prior;
    (sigmoid(logit), coverage, 0.0, 0.0)
}

fn sigmoid(z: f32) -> f32 {
    (1.0 / (1.0 + (-z).exp())).clamp(0.0, 1.0)
}

fn normalize_initial_scores(docs: &[&RerankDocument]) -> Vec<f32> {
    let finite_scores: Vec<f32> = docs
        .iter()
        .map(|d| if d.initial_score.is_finite() { d.initial_score } else { 0.0 })
        .collect();

    let min_s = finite_scores.iter().copied().fold(f32::INFINITY, f32::min);
    let max_s = finite_scores.iter().copied().fold(f32::NEG_INFINITY, f32::max);

    if (max_s - min_s).abs() <= f32::EPSILON {
        finite_scores.into_iter().map(|s| s.clamp(0.0, 1.0)).collect()
    } else {
        finite_scores.into_iter().map(|s| ((s - min_s) / (max_s - min_s)).clamp(0.0, 1.0)).collect()
    }
}

fn tokenize(input: &str) -> Vec<String> {
    input
        .to_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

fn unique_ordered(tokens: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for t in tokens {
        if seen.insert(t.as_str()) {
            out.push(t.clone());
        }
    }
    out
}

fn extract_bigrams(tokens: &[String]) -> Vec<(String, String)> {
    tokens.windows(2).map(|w| (w[0].clone(), w[1].clone())).collect()
}

fn tokens_within_window(doc_tokens: &[String], a: &str, b: &str, window: usize) -> bool {
    let mut positions_a = Vec::new();
    let mut positions_b = Vec::new();
    for (idx, tok) in doc_tokens.iter().enumerate() {
        if tok == a {
            positions_a.push(idx);
        }
        if tok == b {
            positions_b.push(idx);
        }
    }
    for pa in &positions_a {
        for pb in &positions_b {
            if pa != pb && pa.abs_diff(*pb) <= window {
                return true;
            }
        }
    }
    false
}

fn metadata_has_tenant_tag(metadata: &serde_json::Value, required_tag: &str) -> bool {
    let Some(obj) = metadata.as_object() else {
        return false;
    };
    if obj.get("tenant_tag").and_then(serde_json::Value::as_str) == Some(required_tag) {
        return true;
    }
    if let Some(tags) = obj.get("tags").and_then(serde_json::Value::as_array) {
        if tags.iter().any(|v| v.as_str() == Some(required_tag)) {
            return true;
        }
    }
    false
}

fn find_blocked_term<'a>(doc: &RerankDocument, blocked_terms: &'a [String]) -> Option<&'a str> {
    if blocked_terms.is_empty() {
        return None;
    }
    let text_lower = doc.text.to_lowercase();
    let meta_lower = doc.metadata.to_string().to_lowercase();
    for term in blocked_terms {
        let needle = term.trim().to_lowercase();
        if needle.is_empty() {
            continue;
        }
        if text_lower.contains(&needle) || meta_lower.contains(&needle) {
            return Some(term.as_str());
        }
    }
    None
}

fn extract_rerank_lists(
    payload_json: &serde_json::Value,
) -> (Vec<RankedDocument>, Vec<FilteredDocument>) {
    let ranked = payload_json
        .get("ranked_documents")
        .and_then(|v| serde_json::from_value::<Vec<RankedDocument>>(v.clone()).ok())
        .unwrap_or_default();
    let filtered = payload_json
        .get("filtered_documents")
        .and_then(|v| serde_json::from_value::<Vec<FilteredDocument>>(v.clone()).ok())
        .unwrap_or_default();
    (ranked, filtered)
}

fn validate_non_empty(field: &str, value: &str) -> Result<(), RerankerError> {
    if value.trim().is_empty() {
        return Err(RerankerError::Validation(format!("{field} must not be empty")));
    }
    Ok(())
}

fn idempotency_db_key(tenant_id: &str, key: &str) -> String {
    format!("{tenant_id}:{key}")
}

fn audit_db_key(tenant_id: &str, sequence: u64) -> String {
    format!("{tenant_id}:{sequence:020}")
}

fn sha256_json(value: &serde_json::Value) -> Result<String, RerankerError> {
    let raw = serde_json::to_vec(value)?;
    let normalized: serde_json::Value = serde_json::from_slice(&raw)?;
    let canonical = serde_json::to_vec(&normalized)?;
    let mut hasher = Sha256::new();
    hasher.update(&canonical);
    Ok(hex::encode(hasher.finalize()))
}

#[allow(clippy::too_many_arguments)]
fn compute_audit_checksum(
    sequence: u64,
    tenant_id: &str,
    record_id: &str,
    operation: &str,
    status: &str,
    model_id: &str,
    payload_sha256: &str,
    prev_audit_checksum: &str,
    timestamp_epoch: u64,
) -> String {
    let mut hasher = Sha256::new();
    let canonical = format!(
        "{sequence}|{tenant_id}|{record_id}|{operation}|{status}|{model_id}|{payload_sha256}|{prev_audit_checksum}|{timestamp_epoch}"
    );
    hasher.update(canonical.as_bytes());
    hex::encode(hasher.finalize())
}

fn current_epoch_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tempfile::tempdir;

    fn sample_doc(id: &str, text: &str, initial_score: f32, tag: &str) -> RerankDocument {
        RerankDocument {
            doc_id: id.to_string(),
            text: text.to_string(),
            initial_score,
            metadata: json!({ "tenant_tag": tag }),
        }
    }

    #[test]
    fn test_cross_encoder_relevance_ranking_overrides_noisy_prior() {
        let dir = tempdir().expect("tempdir");
        let store = NeuralRerankerStore::open(dir.path()).expect("open store");

        let req = RerankRequest {
            tenant_id: "tenant-alpha".to_string(),
            query: "quarterly revenue forecast".to_string(),
            documents: vec![
                sample_doc(
                    "doc-noisy",
                    "office catering lunch menu sandwiches and drinks",
                    0.98,
                    "alpha",
                ),
                sample_doc(
                    "doc-relevant",
                    "The quarterly revenue forecast shows strong enterprise growth.",
                    0.42,
                    "alpha",
                ),
                sample_doc(
                    "doc-partial",
                    "Annual revenue summary from last fiscal year.",
                    0.70,
                    "alpha",
                ),
            ],
            policy: GovernancePolicy::default(),
            model_id: None,
            idempotency_key: None,
            top_k: None,
            simulate_pool_degraded: false,
        };

        let outcome = store.rerank_and_record(req).expect("rerank");
        assert_eq!(outcome.ranked_documents.len(), 3);
        assert_eq!(outcome.ranked_documents[0].doc_id, "doc-relevant");
        assert_eq!(outcome.ranked_documents[2].doc_id, "doc-noisy");
        for doc in &outcome.ranked_documents {
            assert!((0.0..=1.0).contains(&doc.rerank_score));
        }
        assert!(outcome.ranked_documents[0].rerank_score > 0.80);
        assert!(outcome.ranked_documents[2].rerank_score < 0.35);
    }

    #[test]
    fn test_exact_phrase_and_bigram_proximity_boost() {
        let docs = vec![
            sample_doc(
                "doc-scrambled",
                "forecast the long horizon for alpha then quarterly metrics and revenue",
                0.5,
                "alpha",
            ),
            sample_doc(
                "doc-exact",
                "Executive review of quarterly revenue forecast for Q4.",
                0.5,
                "alpha",
            ),
        ];

        let (ranked, filtered) = evaluate_rerank_dag(
            "quarterly revenue forecast",
            &docs,
            &GovernancePolicy::default(),
            false,
        );
        assert!(filtered.is_empty());
        assert_eq!(ranked[0].doc_id, "doc-exact");
        assert!(ranked[0].phrase_bonus > ranked[1].phrase_bonus);
        assert!(ranked[0].bigram_proximity > ranked[1].bigram_proximity);
        assert!(ranked[0].rerank_score > ranked[1].rerank_score);
    }

    #[test]
    fn test_fail_closed_governance_policy_filtering() {
        let dir = tempdir().expect("tempdir");
        let store = NeuralRerankerStore::open(dir.path()).expect("open store");

        let req = RerankRequest {
            tenant_id: "tenant-gov".to_string(),
            query: "security audit checklist".to_string(),
            documents: vec![
                sample_doc(
                    "doc-blocked",
                    "security audit checklist with SECRET_LEAK credential dump",
                    0.95,
                    "gov-prod",
                ),
                sample_doc(
                    "doc-wrong-tag",
                    "security audit checklist for external vendor",
                    0.95,
                    "other-tenant",
                ),
                RerankDocument {
                    doc_id: "doc-missing-meta".to_string(),
                    text: "security audit checklist without metadata".to_string(),
                    initial_score: 0.90,
                    metadata: serde_json::Value::Null,
                },
                sample_doc(
                    "doc-low-score",
                    "unrelated gardening tips for spring flowers",
                    0.10,
                    "gov-prod",
                ),
                sample_doc(
                    "doc-clean",
                    "Complete security audit checklist for production deployment",
                    0.75,
                    "gov-prod",
                ),
            ],
            policy: GovernancePolicy {
                blocked_terms: vec!["secret_leak".to_string()],
                required_tenant_tag: Some("gov-prod".to_string()),
                min_score_threshold: 0.50,
            },
            model_id: None,
            idempotency_key: None,
            top_k: None,
            simulate_pool_degraded: false,
        };

        let outcome = store.rerank_and_record(req).expect("rerank");
        assert_eq!(outcome.ranked_documents.len(), 1);
        assert_eq!(outcome.ranked_documents[0].doc_id, "doc-clean");
        assert_eq!(outcome.filtered_documents.len(), 4);

        let filtered_ids: HashSet<&str> =
            outcome.filtered_documents.iter().map(|f| f.doc_id.as_str()).collect();
        assert!(filtered_ids.contains("doc-blocked"));
        assert!(filtered_ids.contains("doc-wrong-tag"));
        assert!(filtered_ids.contains("doc-missing-meta"));
        assert!(filtered_ids.contains("doc-low-score"));
    }

    #[test]
    fn test_sha256_audit_chain_verification_and_tamper_detection() {
        let dir = tempdir().expect("tempdir");
        let store = NeuralRerankerStore::open(dir.path()).expect("open store");

        let out1 = store
            .rerank_and_record(RerankRequest {
                tenant_id: "tenant-audit".to_string(),
                query: "cloud compliance".to_string(),
                documents: vec![sample_doc("d1", "cloud compliance standard", 0.8, "a")],
                policy: GovernancePolicy::default(),
                model_id: None,
                idempotency_key: None,
                top_k: None,
                simulate_pool_degraded: false,
            })
            .expect("first rerank");

        let out2 = store
            .rerank_and_record(RerankRequest {
                tenant_id: "tenant-audit".to_string(),
                query: "incident response".to_string(),
                documents: vec![sample_doc("d2", "incident response playbook", 0.7, "a")],
                policy: GovernancePolicy::default(),
                model_id: None,
                idempotency_key: None,
                top_k: None,
                simulate_pool_degraded: false,
            })
            .expect("second rerank");

        assert_eq!(out1.record.prev_audit_checksum, GENESIS_AUDIT_CHECKSUM);
        assert_eq!(out2.record.prev_audit_checksum, out1.record.audit_checksum);
        assert!(store.verify_audit_chain("tenant-audit").expect("verify"));

        // Directly tamper with a persisted state payload in LMDB without updating the audit chain.
        {
            let mut wtxn = store.env.write_txn().expect("write txn");
            let mut tampered =
                store.states.get(&wtxn, &out2.record.id).expect("get").expect("exists");
            tampered.payload_json = json!({ "tampered": true });
            store.states.put(&mut wtxn, &tampered.id, &tampered).expect("put tampered");
            wtxn.commit().expect("commit tamper");
        }
        assert!(!store.verify_audit_chain("tenant-audit").expect("detect state tamper"));

        // Restore state and tamper directly with an audit chain entry checksum.
        {
            let mut wtxn = store.env.write_txn().expect("write txn");
            store.states.put(&mut wtxn, &out2.record.id, &out2.record).expect("restore state");
            let audit_key = audit_db_key("tenant-audit", 0);
            let mut entry =
                store.audit_chain.get(&wtxn, &audit_key).expect("get audit").expect("audit exists");
            entry.audit_checksum = "deadbeef".repeat(8);
            store.audit_chain.put(&mut wtxn, &audit_key, &entry).expect("put tampered audit");
            wtxn.commit().expect("commit audit tamper");
        }
        assert!(!store.verify_audit_chain("tenant-audit").expect("detect audit tamper"));
    }

    #[test]
    fn test_lmdb_persistence_across_reopen() {
        let dir = tempdir().expect("tempdir");
        let saved_id = {
            let store = NeuralRerankerStore::open(dir.path()).expect("open 1");
            let outcome = store
                .rerank_and_record(RerankRequest {
                    tenant_id: "tenant-persist".to_string(),
                    query: "durable storage".to_string(),
                    documents: vec![sample_doc("d1", "durable storage with LMDB", 0.6, "p")],
                    policy: GovernancePolicy::default(),
                    model_id: Some("custom-r38".to_string()),
                    idempotency_key: Some("idem-persist-1".to_string()),
                    top_k: None,
                    simulate_pool_degraded: false,
                })
                .expect("rerank");
            outcome.record.id
        };

        // Reopen from disk and verify state, idempotency, and audit chain persisted.
        let reopened = NeuralRerankerStore::open(dir.path()).expect("open 2");
        let fetched = reopened
            .get_state("tenant-persist", &saved_id)
            .expect("get_state")
            .expect("record must persist");
        assert_eq!(fetched.id, saved_id);
        assert_eq!(fetched.model_id, "custom-r38");
        assert!(reopened.verify_audit_chain("tenant-persist").expect("verify"));
    }

    #[test]
    fn test_idempotency_deduplication_is_tenant_scoped() {
        let dir = tempdir().expect("tempdir");
        let store = NeuralRerankerStore::open(dir.path()).expect("open");

        let make_req = |tenant: &str| RerankRequest {
            tenant_id: tenant.to_string(),
            query: "contract renewal".to_string(),
            documents: vec![sample_doc("c1", "contract renewal terms", 0.8, tenant)],
            policy: GovernancePolicy::default(),
            model_id: None,
            idempotency_key: Some("req-key-001".to_string()),
            top_k: None,
            simulate_pool_degraded: false,
        };

        let first = store.rerank_and_record(make_req("tenant-a")).expect("first");
        let replay = store.rerank_and_record(make_req("tenant-a")).expect("replay");
        let other_tenant = store.rerank_and_record(make_req("tenant-b")).expect("other");

        assert!(!first.idempotent_replay);
        assert!(replay.idempotent_replay);
        assert_eq!(first.record.id, replay.record.id);
        assert_eq!(store.list_states("tenant-a").expect("list a").len(), 1);

        assert!(!other_tenant.idempotent_replay);
        assert_ne!(first.record.id, other_tenant.record.id);
        assert_eq!(store.list_states("tenant-b").expect("list b").len(), 1);
    }

    #[test]
    fn test_cross_tenant_idor_isolation() {
        let dir = tempdir().expect("tempdir");
        let store = NeuralRerankerStore::open(dir.path()).expect("open");

        let owned = store
            .rerank_and_record(RerankRequest {
                tenant_id: "tenant-owner".to_string(),
                query: "private roadmap".to_string(),
                documents: vec![sample_doc("p1", "private roadmap milestones", 0.9, "owner")],
                policy: GovernancePolicy::default(),
                model_id: None,
                idempotency_key: None,
                top_k: None,
                simulate_pool_degraded: false,
            })
            .expect("create");

        // Attacker tenant cannot read, list, update, or delete owner's record.
        assert!(store.get_state("tenant-attacker", &owned.record.id).expect("get").is_none());
        assert!(store.list_states("tenant-attacker").expect("list").is_empty());

        let update_err = store
            .update_state(
                "tenant-attacker",
                &owned.record.id,
                StateUpdateRequest { status: Some("hijacked".to_string()), ..Default::default() },
            )
            .expect_err("cross-tenant update must fail");
        assert!(matches!(update_err, RerankerError::TenantAccessDenied(_)));

        let delete_err = store
            .delete_state("tenant-attacker", &owned.record.id)
            .expect_err("cross-tenant delete must fail");
        assert!(matches!(delete_err, RerankerError::TenantAccessDenied(_)));

        // Owner's record remains intact and audit chain valid.
        let still_there = store
            .get_state("tenant-owner", &owned.record.id)
            .expect("get owner")
            .expect("owner record intact");
        assert_eq!(still_there.status, "completed");
        assert!(store.verify_audit_chain("tenant-owner").expect("verify"));
    }

    #[test]
    fn test_degraded_fallback_mode_ses2() {
        let dir = tempdir().expect("tempdir");
        let store = NeuralRerankerStore::open(dir.path()).expect("open");

        let outcome = store
            .rerank_and_record(RerankRequest {
                tenant_id: "tenant-ses2".to_string(),
                query: "latency budget".to_string(),
                documents: vec![
                    sample_doc("d1", "strict latency budget for edge API", 0.4, "ok"),
                    sample_doc("d2", "blocked term FORBIDDEN latency budget", 0.9, "ok"),
                ],
                policy: GovernancePolicy {
                    blocked_terms: vec!["forbidden".to_string()],
                    required_tenant_tag: Some("ok".to_string()),
                    min_score_threshold: 0.2,
                },
                model_id: None,
                idempotency_key: None,
                top_k: None,
                simulate_pool_degraded: true,
            })
            .expect("degraded rerank");

        assert!(outcome.record.degraded_fallback_used);
        assert_eq!(outcome.record.status, "completed_degraded");
        assert_eq!(outcome.record.model_id, DEGRADED_FALLBACK_MODEL_ID);
        assert_eq!(outcome.ranked_documents.len(), 1);
        assert_eq!(outcome.ranked_documents[0].doc_id, "d1");
        assert_eq!(outcome.filtered_documents.len(), 1);
        assert!(store.verify_audit_chain("tenant-ses2").expect("verify"));
    }

    #[test]
    fn test_full_crud_lifecycle_preserves_audit_integrity() {
        let dir = tempdir().expect("tempdir");
        let store = NeuralRerankerStore::open(dir.path()).expect("open");

        let created = store
            .rerank_and_record(RerankRequest {
                tenant_id: "tenant-crud".to_string(),
                query: "onboarding guide".to_string(),
                documents: vec![sample_doc("g1", "engineering onboarding guide", 0.7, "crud")],
                policy: GovernancePolicy::default(),
                model_id: None,
                idempotency_key: Some("crud-key".to_string()),
                top_k: None,
                simulate_pool_degraded: false,
            })
            .expect("create");
        let id = created.record.id.clone();

        let listed = store.list_states("tenant-crud").expect("list");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, id);

        let updated = store
            .update_state(
                "tenant-crud",
                &id,
                StateUpdateRequest {
                    status: Some("reviewed".to_string()),
                    model_id: Some("r38-cross-encoder-v2".to_string()),
                    payload_json: Some(json!({ "reviewer": "qa", "approved": true })),
                },
            )
            .expect("update");
        assert_eq!(updated.status, "reviewed");
        assert_eq!(updated.model_id, "r38-cross-encoder-v2");
        assert_eq!(updated.prev_audit_checksum, created.record.audit_checksum);
        assert!(store.verify_audit_chain("tenant-crud").expect("verify after update"));

        let deleted = store.delete_state("tenant-crud", &id).expect("delete");
        assert!(deleted);
        assert!(store.get_state("tenant-crud", &id).expect("get").is_none());
        assert!(store.list_states("tenant-crud").expect("list").is_empty());
        assert!(!store.delete_state("tenant-crud", &id).expect("second delete"));
        assert!(store.verify_audit_chain("tenant-crud").expect("verify after delete"));
    }

    #[test]
    fn test_empty_query_and_invalid_inputs_rejected() {
        let dir = tempdir().expect("tempdir");
        let store = NeuralRerankerStore::open(dir.path()).expect("open");

        let err_empty_query = store
            .rerank_and_record(RerankRequest {
                tenant_id: "tenant-val".to_string(),
                query: "   ".to_string(),
                documents: vec![sample_doc("d1", "hello world", 0.5, "v")],
                policy: GovernancePolicy::default(),
                model_id: None,
                idempotency_key: None,
                top_k: None,
                simulate_pool_degraded: false,
            })
            .expect_err("whitespace query must fail");
        assert!(matches!(err_empty_query, RerankerError::Validation(_)));

        let err_empty_tenant = store
            .rerank_and_record(RerankRequest {
                tenant_id: "".to_string(),
                query: "valid query".to_string(),
                documents: vec![],
                policy: GovernancePolicy::default(),
                model_id: None,
                idempotency_key: None,
                top_k: None,
                simulate_pool_degraded: false,
            })
            .expect_err("empty tenant must fail");
        assert!(matches!(err_empty_tenant, RerankerError::Validation(_)));

        let err_bad_threshold = store
            .rerank_and_record(RerankRequest {
                tenant_id: "tenant-val".to_string(),
                query: "valid query".to_string(),
                documents: vec![],
                policy: GovernancePolicy {
                    blocked_terms: vec![],
                    required_tenant_tag: None,
                    min_score_threshold: 1.5,
                },
                model_id: None,
                idempotency_key: None,
                top_k: None,
                simulate_pool_degraded: false,
            })
            .expect_err("out-of-range threshold must fail");
        assert!(matches!(err_bad_threshold, RerankerError::Validation(_)));
    }

    #[test]
    fn test_top_k_truncation_and_store_level_degraded_toggle() {
        let dir = tempdir().expect("tempdir");
        let store = NeuralRerankerStore::open(dir.path()).expect("open");
        store.set_simulate_pool_degraded(true);
        assert!(store.is_pool_degraded());

        let outcome = store
            .rerank_and_record(RerankRequest {
                tenant_id: "tenant-topk".to_string(),
                query: "distributed consensus".to_string(),
                documents: vec![
                    sample_doc("d1", "distributed consensus raft algorithm", 0.9, "k"),
                    sample_doc("d2", "distributed systems notes", 0.6, "k"),
                    sample_doc("d3", "consensus protocol overview", 0.7, "k"),
                ],
                policy: GovernancePolicy::default(),
                model_id: None,
                idempotency_key: None,
                top_k: Some(2),
                simulate_pool_degraded: false,
            })
            .expect("rerank");

        assert!(outcome.record.degraded_fallback_used);
        assert_eq!(outcome.ranked_documents.len(), 2);
        assert!(
            outcome.ranked_documents[0].rerank_score >= outcome.ranked_documents[1].rerank_score
        );
    }
}
