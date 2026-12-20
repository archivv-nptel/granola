//! Feature R24-F04: SPLADE + BM25 + Dense Hybrid Fusion engine with LMDB persistence.
//!
//! Provides deterministic 3-way hybrid retrieval fusion (`ReciprocalRankFusion` and
//! `ConvexNormalized`), SPLADE sparse term-weight dot-product scoring, graceful BM25-only
//! degraded pool fallback (`[SES-2]`), SHA-256 audit checksums, per-tenant idempotency
//! deduplication, and strict tenant-isolated CRUD backed by `heed` 0.23.0.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use heed::types::{SerdeJson, Str};
use heed::{CommitOrAbort, Database, Env, EnvOpenOptions, WithoutTls};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

/// LMDB database name for persisted hybrid fusion state records.
pub const STATE_DB_NAME: &str = "granola_core_f04_state_f04";

/// LMDB database name for tenant-scoped idempotency keys.
pub const IDEMPOTENCY_DB_NAME: &str = "granola_core_f04_idempotency";

/// Default LMDB map size (64 MiB).
const DEFAULT_MAP_SIZE_BYTES: usize = 64 * 1024 * 1024;

/// Maximum named LMDB databases opened by the store.
const MAX_LMDB_DBS: u32 = 8;

/// Errors returned by the hybrid fusion engine and LMDB state store.
#[derive(Debug, Error)]
pub enum FusionError {
    /// Underlying LMDB / `heed` storage error.
    #[error("lmdb error: {0}")]
    Lmdb(#[from] heed::Error),

    /// Filesystem I/O error while preparing the LMDB directory.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON serialization or deserialization error.
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    /// Invalid tenant identifier.
    #[error("invalid tenant_id: must be non-empty")]
    InvalidTenantId,

    /// Invalid record identifier.
    #[error("invalid record id: must be non-empty")]
    InvalidRecordId,

    /// Invalid idempotency key.
    #[error("invalid idempotency_key: must be non-empty when provided")]
    InvalidIdempotencyKey,

    /// Invalid fusion weights.
    #[error("invalid fusion weights: {0}")]
    InvalidWeights(String),

    /// Invalid fusion strategy parameters.
    #[error("invalid fusion strategy: {0}")]
    InvalidStrategy(String),

    /// Invalid `top_k` limit.
    #[error("invalid top_k: must be greater than zero")]
    InvalidTopK,

    /// Invalid candidate entry.
    #[error("invalid candidate: {0}")]
    InvalidCandidate(String),

    /// Invalid sparse term vector entry.
    #[error("invalid sparse term weight: {0}")]
    InvalidSparseWeight(String),

    /// No candidates were supplied for the active retrieval signals.
    #[error("no candidates supplied for fusion")]
    EmptyCandidates,

    /// Invalid update payload.
    #[error("invalid state update: {0}")]
    InvalidUpdate(String),

    /// Requested record does not exist within the caller's tenant scope.
    #[error("fusion state record not found: {id}")]
    NotFound { id: String },

    /// Persisted payload could not be decoded into expected fusion hits.
    #[error("corrupted persisted payload: {0}")]
    CorruptedPayload(String),
}

/// Supported 3-way hybrid fusion strategies.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum FusionStrategy {
    /// Weighted Reciprocal Rank Fusion: `sum_i (w_i / (k + rank_i))`.
    ReciprocalRankFusion { k: f32 },
    /// Convex linear combination of per-signal min-max normalized scores.
    ConvexNormalized,
}

impl FusionStrategy {
    /// Validates strategy parameters.
    pub fn validate(self) -> Result<(), FusionError> {
        match self {
            FusionStrategy::ReciprocalRankFusion { k } => {
                if !k.is_finite() || k <= 0.0 {
                    return Err(FusionError::InvalidStrategy(
                        "RRF parameter k must be finite and > 0.0".to_string(),
                    ));
                }
                Ok(())
            }
            FusionStrategy::ConvexNormalized => Ok(()),
        }
    }
}

/// Per-signal fusion weights for BM25, SPLADE, and dense retrieval.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
pub struct FusionWeights {
    pub bm25: f32,
    pub splade: f32,
    pub dense: f32,
}

impl Default for FusionWeights {
    fn default() -> Self {
        Self { bm25: 0.30, splade: 0.35, dense: 0.35 }
    }
}

impl FusionWeights {
    /// Validates that all weights are finite, non-negative, and have a positive sum.
    pub fn validate(&self) -> Result<(), FusionError> {
        for (name, value) in [("bm25", self.bm25), ("splade", self.splade), ("dense", self.dense)] {
            if !value.is_finite() || value < 0.0 {
                return Err(FusionError::InvalidWeights(format!(
                    "weight `{name}` must be finite and >= 0.0"
                )));
            }
        }
        let sum = self.bm25 + self.splade + self.dense;
        if !sum.is_finite() || sum <= 0.0 {
            return Err(FusionError::InvalidWeights(
                "sum of weights must be finite and > 0.0".to_string(),
            ));
        }
        Ok(())
    }

    /// Returns weights normalized to sum to `1.0`.
    pub fn normalized(&self) -> Result<Self, FusionError> {
        self.validate()?;
        let sum = self.bm25 + self.splade + self.dense;
        Ok(Self { bm25: self.bm25 / sum, splade: self.splade / sum, dense: self.dense / sum })
    }
}

/// Single candidate hit returned by one retrieval signal (BM25, SPLADE, or Dense).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ScoredCandidate {
    pub doc_id: String,
    pub score: f32,
    #[serde(default)]
    pub source_span: Option<String>,
}

impl ScoredCandidate {
    /// Creates a new scored candidate without an explicit source span.
    pub fn new(doc_id: impl Into<String>, score: f32) -> Self {
        Self { doc_id: doc_id.into(), score, source_span: None }
    }

    /// Attaches a verifiable source-span annotation to the candidate.
    pub fn with_source_span(mut self, span: impl Into<String>) -> Self {
        self.source_span = Some(span.into());
        self
    }

    fn validate(&self, signal_name: &str) -> Result<(), FusionError> {
        if self.doc_id.trim().is_empty() {
            return Err(FusionError::InvalidCandidate(format!(
                "{signal_name} candidate has empty doc_id"
            )));
        }
        if !self.score.is_finite() {
            return Err(FusionError::InvalidCandidate(format!(
                "{signal_name} candidate `{}` has non-finite score",
                self.doc_id
            )));
        }
        Ok(())
    }
}

/// A single fused retrieval hit with calibrated confidence, per-signal breakdown, and grounding.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FusedHit {
    pub doc_id: String,
    pub fused_score: f32,
    pub confidence: f32,
    pub bm25_score: Option<f32>,
    pub splade_score: Option<f32>,
    pub dense_score: Option<f32>,
    pub matched_signals: Vec<String>,
    pub source_spans: Vec<String>,
}

/// Pure output of the hybrid fusion engine before persistence.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FusionComputation {
    pub hits: Vec<FusedHit>,
    pub degraded_fallback_used: bool,
    pub normalized_weights: FusionWeights,
}

/// Request payload for executing and persisting a 3-way hybrid fusion run.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HybridFusionRequest {
    pub tenant_id: String,
    pub idempotency_key: Option<String>,
    pub bm25_hits: Vec<ScoredCandidate>,
    pub splade_hits: Vec<ScoredCandidate>,
    pub dense_hits: Vec<ScoredCandidate>,
    pub weights: FusionWeights,
    pub strategy: FusionStrategy,
    pub top_k: usize,
    #[serde(default)]
    pub simulate_pool_degraded: bool,
}

/// Persisted LMDB entity for `granola_core_f04_state_f04`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HybridFusionStateRecord {
    pub id: String,
    pub tenant_id: String,
    pub idempotency_key: Option<String>,
    pub status: String,
    pub strategy: FusionStrategy,
    pub payload_json: serde_json::Value,
    pub audit_checksum: String,
    pub degraded_fallback_used: bool,
    pub created_at_epoch: u64,
    pub updated_at_epoch: u64,
}

/// Partial update payload for `HybridFusionStore::update_state`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct UpdateFusionStateRequest {
    pub status: Option<String>,
    pub payload_json: Option<serde_json::Value>,
}

/// Response returned by `HybridFusionStore::execute_fusion`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FusionExecutionResponse {
    pub record: HybridFusionStateRecord,
    pub hits: Vec<FusedHit>,
    pub deduplicated: bool,
}

/// Computes the exact SPLADE sparse term-weight dot product between query and document vectors.
///
/// SPLADE representations are non-negative sparse lexical expansion weights. Both maps are
/// validated to contain only finite, non-negative weights.
pub fn score_splade_sparse(
    query_terms: &BTreeMap<String, f32>,
    doc_terms: &BTreeMap<String, f32>,
) -> Result<f32, FusionError> {
    for (term, &weight) in query_terms {
        if !weight.is_finite() || weight < 0.0 {
            return Err(FusionError::InvalidSparseWeight(format!(
                "query term `{term}` has invalid weight {weight}"
            )));
        }
    }
    for (term, &weight) in doc_terms {
        if !weight.is_finite() || weight < 0.0 {
            return Err(FusionError::InvalidSparseWeight(format!(
                "document term `{term}` has invalid weight {weight}"
            )));
        }
    }

    let mut dot = 0.0_f64;
    for (term, &q_weight) in query_terms {
        if q_weight > 0.0 {
            if let Some(&d_weight) = doc_terms.get(term) {
                if d_weight > 0.0 {
                    dot += f64::from(q_weight) * f64::from(d_weight);
                }
            }
        }
    }
    Ok(dot as f32)
}

/// Scores a corpus of sparse SPLADE document vectors against a sparse query vector,
/// returning `ScoredCandidate` entries with deterministic ordering and matched-term spans.
pub fn score_splade_corpus(
    query_terms: &BTreeMap<String, f32>,
    documents: &[(String, BTreeMap<String, f32>)],
) -> Result<Vec<ScoredCandidate>, FusionError> {
    let mut out = Vec::with_capacity(documents.len());
    for (doc_id, doc_terms) in documents {
        if doc_id.trim().is_empty() {
            return Err(FusionError::InvalidCandidate(
                "splade corpus document has empty doc_id".to_string(),
            ));
        }
        let score = score_splade_sparse(query_terms, doc_terms)?;
        if score > 0.0 {
            let matched_terms: Vec<&str> = query_terms
                .iter()
                .filter_map(|(term, &qw)| {
                    if qw > 0.0 && doc_terms.get(term).copied().unwrap_or(0.0) > 0.0 {
                        Some(term.as_str())
                    } else {
                        None
                    }
                })
                .collect();
            let span = format!("splade_terms:{}", matched_terms.join(","));
            out.push(ScoredCandidate::new(doc_id.clone(), score).with_source_span(span));
        }
    }
    out.sort_by(|a, b| b.score.total_cmp(&a.score).then_with(|| a.doc_id.cmp(&b.doc_id)));
    Ok(out)
}

/// Executes the 3-way hybrid fusion algorithm without touching storage.
///
/// - When `simulate_pool_degraded` is `true`, falls back to deterministic BM25-only ranking
///   with `degraded_fallback_used: true` (`[SES-2]`).
/// - Applies deterministic tie-breaking `(fused_score desc, doc_id asc)`.
/// - Calibrates every hit's `confidence` strictly within `[0.0, 1.0]`.
pub fn fuse_candidates(
    bm25_hits: &[ScoredCandidate],
    splade_hits: &[ScoredCandidate],
    dense_hits: &[ScoredCandidate],
    weights: FusionWeights,
    strategy: FusionStrategy,
    top_k: usize,
    simulate_pool_degraded: bool,
) -> Result<FusionComputation, FusionError> {
    if top_k == 0 {
        return Err(FusionError::InvalidTopK);
    }
    let normalized_weights = weights.normalized()?;
    strategy.validate()?;

    for candidate in bm25_hits {
        candidate.validate("bm25")?;
    }
    for candidate in splade_hits {
        candidate.validate("splade")?;
    }
    for candidate in dense_hits {
        candidate.validate("dense")?;
    }

    if simulate_pool_degraded {
        if bm25_hits.is_empty() {
            return Err(FusionError::EmptyCandidates);
        }
        let dedup_bm25 = deduplicate_signal(bm25_hits);
        let norm_map = min_max_normalize(&dedup_bm25);
        let mut hits: Vec<FusedHit> = dedup_bm25
            .into_iter()
            .map(|(doc_id, (raw_score, spans))| {
                let confidence = norm_map.get(&doc_id).copied().unwrap_or(0.0).clamp(0.0, 1.0);
                FusedHit {
                    doc_id,
                    fused_score: raw_score,
                    confidence,
                    bm25_score: Some(raw_score),
                    splade_score: None,
                    dense_score: None,
                    matched_signals: vec!["bm25".to_string()],
                    source_spans: spans.into_iter().collect(),
                }
            })
            .collect();

        hits.sort_by(|a, b| {
            b.fused_score.total_cmp(&a.fused_score).then_with(|| a.doc_id.cmp(&b.doc_id))
        });
        hits.truncate(top_k);

        return Ok(FusionComputation { hits, degraded_fallback_used: true, normalized_weights });
    }

    if bm25_hits.is_empty() && splade_hits.is_empty() && dense_hits.is_empty() {
        return Err(FusionError::EmptyCandidates);
    }

    let dedup_bm25 = deduplicate_signal(bm25_hits);
    let dedup_splade = deduplicate_signal(splade_hits);
    let dedup_dense = deduplicate_signal(dense_hits);

    let mut all_doc_ids = BTreeSet::new();
    all_doc_ids.extend(dedup_bm25.keys().cloned());
    all_doc_ids.extend(dedup_splade.keys().cloned());
    all_doc_ids.extend(dedup_dense.keys().cloned());

    let mut hits = Vec::with_capacity(all_doc_ids.len());

    match strategy {
        FusionStrategy::ReciprocalRankFusion { k } => {
            let bm25_ranks = assign_ranks(&dedup_bm25);
            let splade_ranks = assign_ranks(&dedup_splade);
            let dense_ranks = assign_ranks(&dedup_dense);
            let max_rrf = 1.0 / (k + 1.0);

            for doc_id in all_doc_ids {
                let mut fused_score = 0.0_f32;
                let mut matched_signals = Vec::with_capacity(3);
                let mut source_spans = BTreeSet::new();

                let bm25_score = if let Some((score, spans)) = dedup_bm25.get(&doc_id) {
                    let rank = bm25_ranks[&doc_id] as f32;
                    fused_score += normalized_weights.bm25 / (k + rank);
                    matched_signals.push("bm25".to_string());
                    source_spans.extend(spans.iter().cloned());
                    Some(*score)
                } else {
                    None
                };

                let splade_score = if let Some((score, spans)) = dedup_splade.get(&doc_id) {
                    let rank = splade_ranks[&doc_id] as f32;
                    fused_score += normalized_weights.splade / (k + rank);
                    matched_signals.push("splade".to_string());
                    source_spans.extend(spans.iter().cloned());
                    Some(*score)
                } else {
                    None
                };

                let dense_score = if let Some((score, spans)) = dedup_dense.get(&doc_id) {
                    let rank = dense_ranks[&doc_id] as f32;
                    fused_score += normalized_weights.dense / (k + rank);
                    matched_signals.push("dense".to_string());
                    source_spans.extend(spans.iter().cloned());
                    Some(*score)
                } else {
                    None
                };

                let confidence =
                    if max_rrf > 0.0 { (fused_score / max_rrf).clamp(0.0, 1.0) } else { 0.0 };

                hits.push(FusedHit {
                    doc_id,
                    fused_score,
                    confidence,
                    bm25_score,
                    splade_score,
                    dense_score,
                    matched_signals,
                    source_spans: source_spans.into_iter().collect(),
                });
            }
        }
        FusionStrategy::ConvexNormalized => {
            let norm_bm25 = min_max_normalize(&dedup_bm25);
            let norm_splade = min_max_normalize(&dedup_splade);
            let norm_dense = min_max_normalize(&dedup_dense);

            for doc_id in all_doc_ids {
                let mut fused_score = 0.0_f32;
                let mut matched_signals = Vec::with_capacity(3);
                let mut source_spans = BTreeSet::new();

                let bm25_score = if let Some((score, spans)) = dedup_bm25.get(&doc_id) {
                    fused_score += normalized_weights.bm25 * norm_bm25[&doc_id];
                    matched_signals.push("bm25".to_string());
                    source_spans.extend(spans.iter().cloned());
                    Some(*score)
                } else {
                    None
                };

                let splade_score = if let Some((score, spans)) = dedup_splade.get(&doc_id) {
                    fused_score += normalized_weights.splade * norm_splade[&doc_id];
                    matched_signals.push("splade".to_string());
                    source_spans.extend(spans.iter().cloned());
                    Some(*score)
                } else {
                    None
                };

                let dense_score = if let Some((score, spans)) = dedup_dense.get(&doc_id) {
                    fused_score += normalized_weights.dense * norm_dense[&doc_id];
                    matched_signals.push("dense".to_string());
                    source_spans.extend(spans.iter().cloned());
                    Some(*score)
                } else {
                    None
                };

                let confidence = fused_score.clamp(0.0, 1.0);

                hits.push(FusedHit {
                    doc_id,
                    fused_score,
                    confidence,
                    bm25_score,
                    splade_score,
                    dense_score,
                    matched_signals,
                    source_spans: source_spans.into_iter().collect(),
                });
            }
        }
    }

    hits.sort_by(|a, b| {
        b.fused_score.total_cmp(&a.fused_score).then_with(|| a.doc_id.cmp(&b.doc_id))
    });
    hits.truncate(top_k);

    Ok(FusionComputation { hits, degraded_fallback_used: false, normalized_weights })
}

/// Deduplicates candidates within a single signal by keeping the highest score per `doc_id`
/// while accumulating all non-empty source spans.
fn deduplicate_signal(candidates: &[ScoredCandidate]) -> BTreeMap<String, (f32, BTreeSet<String>)> {
    let mut map: BTreeMap<String, (f32, BTreeSet<String>)> = BTreeMap::new();
    for candidate in candidates {
        let entry = map
            .entry(candidate.doc_id.clone())
            .or_insert_with(|| (candidate.score, BTreeSet::new()));
        if candidate.score.total_cmp(&entry.0).is_gt() {
            entry.0 = candidate.score;
        }
        if let Some(ref span) = candidate.source_span {
            let trimmed = span.trim();
            if !trimmed.is_empty() {
                entry.1.insert(trimmed.to_string());
            }
        }
    }
    map
}

/// Assigns deterministic 1-based ranks sorted by `(score desc, doc_id asc)`.
fn assign_ranks(deduped: &BTreeMap<String, (f32, BTreeSet<String>)>) -> BTreeMap<String, usize> {
    let mut ordered: Vec<(&str, f32)> =
        deduped.iter().map(|(doc_id, (score, _))| (doc_id.as_str(), *score)).collect();
    ordered.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(b.0)));

    let mut ranks = BTreeMap::new();
    for (idx, (doc_id, _)) in ordered.into_iter().enumerate() {
        ranks.insert(doc_id.to_string(), idx + 1);
    }
    ranks
}

/// Performs min-max normalization into `[0.0, 1.0]`.
///
/// When all scores in a signal are equal, positive scores normalize to `1.0` and
/// zero/negative scores normalize to `0.0`.
fn min_max_normalize(deduped: &BTreeMap<String, (f32, BTreeSet<String>)>) -> BTreeMap<String, f32> {
    let mut out = BTreeMap::new();
    if deduped.is_empty() {
        return out;
    }

    let mut min_score = f32::INFINITY;
    let mut max_score = f32::NEG_INFINITY;
    for &(score, _) in deduped.values() {
        if score < min_score {
            min_score = score;
        }
        if score > max_score {
            max_score = score;
        }
    }

    let range = max_score - min_score;
    for (doc_id, &(score, _)) in deduped {
        let normalized = if range > f32::EPSILON {
            ((score - min_score) / range).clamp(0.0, 1.0)
        } else if score > 0.0 {
            1.0
        } else {
            0.0
        };
        out.insert(doc_id.clone(), normalized);
    }
    out
}

/// Computes a deterministic SHA-256 audit checksum over the canonical record fields.
pub fn compute_audit_checksum(
    id: &str,
    tenant_id: &str,
    status: &str,
    strategy: FusionStrategy,
    degraded_fallback_used: bool,
    payload_json: &serde_json::Value,
) -> Result<String, FusionError> {
    let canonical = serde_json::json!({
        "id": id,
        "tenant_id": tenant_id,
        "status": status,
        "strategy": strategy,
        "degraded_fallback_used": degraded_fallback_used,
        "payload_json": payload_json,
    });
    let bytes = serde_json::to_vec(&canonical)?;
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    Ok(hex::encode(hasher.finalize()))
}

fn validate_tenant_id(tenant_id: &str) -> Result<(), FusionError> {
    if tenant_id.trim().is_empty() {
        return Err(FusionError::InvalidTenantId);
    }
    Ok(())
}

fn validate_record_id(id: &str) -> Result<(), FusionError> {
    if id.trim().is_empty() {
        return Err(FusionError::InvalidRecordId);
    }
    Ok(())
}

/// Length-prefixed composite key to guarantee injective tenant isolation in LMDB.
fn scoped_key(tenant_id: &str, item_id: &str) -> String {
    format!("{}:{}:{}", tenant_id.len(), tenant_id, item_id)
}

fn current_epoch_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// LMDB-backed store for Feature R24-F04 hybrid fusion state records with strict tenant isolation.
#[derive(Clone)]
pub struct HybridFusionStore {
    env: Env<WithoutTls>,
    states: Database<'static, Str, SerdeJson<HybridFusionStateRecord>>,
    idempotency: Database<'static, Str, Str>,
}

impl HybridFusionStore {
    /// Opens or initializes the LMDB environment at `path`.
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self, FusionError> {
        std::fs::create_dir_all(path.as_ref())?;
        let options = EnvOpenOptions::new();
        let mut options = options.read_txn_without_tls();
        options.map_size(DEFAULT_MAP_SIZE_BYTES);
        options.max_dbs(MAX_LMDB_DBS);
        let env = unsafe { options.open(path.as_ref()) }?;
        let wtxn = env.write_txn()?;
        let (states, idempotency) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, FusionError> {
                let states = dbo.create_database(wtxn, Some(STATE_DB_NAME))?;
                let idempotency = dbo.create_database(wtxn, Some(IDEMPOTENCY_DB_NAME))?;
                Ok(CommitOrAbort::<_, ()>::Commit((states, idempotency)))
            })?
            .unwrap_commit();

        Ok(Self { env, states, idempotency })
    }

    /// Executes 3-way hybrid fusion and atomically persists the state record in LMDB.
    ///
    /// If `idempotency_key` is provided and already exists for `tenant_id`, returns the
    /// existing persisted record and fused hits with `deduplicated: true`.
    pub fn execute_fusion(
        &self,
        request: &HybridFusionRequest,
    ) -> Result<FusionExecutionResponse, FusionError> {
        validate_tenant_id(&request.tenant_id)?;
        if let Some(ref key) = request.idempotency_key {
            if key.trim().is_empty() {
                return Err(FusionError::InvalidIdempotencyKey);
            }
        }

        let mut wtxn = self.env.write_txn()?;

        if let Some(ref key) = request.idempotency_key {
            let idem_key = scoped_key(&request.tenant_id, key);
            if let Some(existing_id) = self.idempotency.get(&wtxn, &idem_key)? {
                let state_key = scoped_key(&request.tenant_id, existing_id);
                if let Some(existing_record) = self.states.get(&wtxn, &state_key)? {
                    let hits_val =
                        existing_record.payload_json.get("hits").cloned().ok_or_else(|| {
                            FusionError::CorruptedPayload(
                                "missing `hits` array in persisted payload".to_string(),
                            )
                        })?;
                    let hits: Vec<FusedHit> = serde_json::from_value(hits_val)?;
                    return Ok(FusionExecutionResponse {
                        record: existing_record,
                        hits,
                        deduplicated: true,
                    });
                }
            }
        }

        let computation = fuse_candidates(
            &request.bm25_hits,
            &request.splade_hits,
            &request.dense_hits,
            request.weights,
            request.strategy,
            request.top_k,
            request.simulate_pool_degraded,
        )?;

        let id = Uuid::new_v4().to_string();
        let now = current_epoch_secs();
        let status = if computation.degraded_fallback_used {
            "degraded_completed".to_string()
        } else {
            "completed".to_string()
        };

        let payload_json = serde_json::json!({
            "hits": computation.hits,
            "normalized_weights": computation.normalized_weights,
            "top_k": request.top_k,
            "degraded_fallback_used": computation.degraded_fallback_used,
            "signal_counts": {
                "bm25": request.bm25_hits.len(),
                "splade": request.splade_hits.len(),
                "dense": request.dense_hits.len(),
            },
        });

        let audit_checksum = compute_audit_checksum(
            &id,
            &request.tenant_id,
            &status,
            request.strategy,
            computation.degraded_fallback_used,
            &payload_json,
        )?;

        let record = HybridFusionStateRecord {
            id: id.clone(),
            tenant_id: request.tenant_id.clone(),
            idempotency_key: request.idempotency_key.clone(),
            status,
            strategy: request.strategy,
            payload_json,
            audit_checksum,
            degraded_fallback_used: computation.degraded_fallback_used,
            created_at_epoch: now,
            updated_at_epoch: now,
        };

        let state_key = scoped_key(&request.tenant_id, &id);
        self.states.put(&mut wtxn, &state_key, &record)?;

        if let Some(ref key) = request.idempotency_key {
            let idem_key = scoped_key(&request.tenant_id, key);
            self.idempotency.put(&mut wtxn, &idem_key, &id)?;
        }

        wtxn.commit()?;

        Ok(FusionExecutionResponse { record, hits: computation.hits, deduplicated: false })
    }

    /// Lists all hybrid fusion state records belonging to `tenant_id`,
    /// sorted deterministically by `(created_at_epoch desc, id asc)`.
    pub fn list_states(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<HybridFusionStateRecord>, FusionError> {
        validate_tenant_id(tenant_id)?;
        let rtxn = self.env.read_txn()?;
        let mut records = Vec::new();
        for entry in self.states.iter(&rtxn)? {
            let (_key, record) = entry?;
            if record.tenant_id == tenant_id {
                records.push(record);
            }
        }
        records.sort_by(|a, b| {
            b.created_at_epoch.cmp(&a.created_at_epoch).then_with(|| a.id.cmp(&b.id))
        });
        Ok(records)
    }

    /// Retrieves a single state record scoped strictly to `tenant_id` (IDOR-safe).
    pub fn get_state(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<HybridFusionStateRecord, FusionError> {
        validate_tenant_id(tenant_id)?;
        validate_record_id(id)?;
        let rtxn = self.env.read_txn()?;
        let key = scoped_key(tenant_id, id);
        match self.states.get(&rtxn, &key)? {
            Some(record) if record.tenant_id == tenant_id => Ok(record),
            _ => Err(FusionError::NotFound { id: id.to_string() }),
        }
    }

    /// Updates a tenant-owned state record, recomputing its SHA-256 `audit_checksum`.
    pub fn update_state(
        &self,
        tenant_id: &str,
        id: &str,
        update: &UpdateFusionStateRequest,
    ) -> Result<HybridFusionStateRecord, FusionError> {
        validate_tenant_id(tenant_id)?;
        validate_record_id(id)?;
        if update.status.is_none() && update.payload_json.is_none() {
            return Err(FusionError::InvalidUpdate(
                "at least one of `status` or `payload_json` must be provided".to_string(),
            ));
        }
        if let Some(ref status) = update.status {
            if status.trim().is_empty() {
                return Err(FusionError::InvalidUpdate("status must be non-empty".to_string()));
            }
        }

        let mut wtxn = self.env.write_txn()?;
        let key = scoped_key(tenant_id, id);
        let mut record = match self.states.get(&wtxn, &key)? {
            Some(rec) if rec.tenant_id == tenant_id => rec,
            _ => return Err(FusionError::NotFound { id: id.to_string() }),
        };

        if let Some(ref status) = update.status {
            record.status = status.clone();
        }
        if let Some(ref payload) = update.payload_json {
            record.payload_json = payload.clone();
        }
        record.updated_at_epoch = current_epoch_secs().max(record.created_at_epoch);
        record.audit_checksum = compute_audit_checksum(
            &record.id,
            &record.tenant_id,
            &record.status,
            record.strategy,
            record.degraded_fallback_used,
            &record.payload_json,
        )?;

        self.states.put(&mut wtxn, &key, &record)?;
        wtxn.commit()?;
        Ok(record)
    }

    /// Deletes a tenant-owned state record and its associated idempotency key mapping.
    pub fn delete_state(&self, tenant_id: &str, id: &str) -> Result<bool, FusionError> {
        validate_tenant_id(tenant_id)?;
        validate_record_id(id)?;

        let mut wtxn = self.env.write_txn()?;
        let key = scoped_key(tenant_id, id);
        let existing = match self.states.get(&wtxn, &key)? {
            Some(rec) if rec.tenant_id == tenant_id => rec,
            _ => return Err(FusionError::NotFound { id: id.to_string() }),
        };

        if let Some(ref idem_key_raw) = existing.idempotency_key {
            let idem_key = scoped_key(tenant_id, idem_key_raw);
            self.idempotency.delete(&mut wtxn, &idem_key)?;
        }

        let deleted = self.states.delete(&mut wtxn, &key)?;
        wtxn.commit()?;
        Ok(deleted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn sample_request(tenant_id: &str, idempotency_key: Option<&str>) -> HybridFusionRequest {
        HybridFusionRequest {
            tenant_id: tenant_id.to_string(),
            idempotency_key: idempotency_key.map(ToString::to_string),
            bm25_hits: vec![
                ScoredCandidate::new("doc_b", 12.0).with_source_span("bm25:title"),
                ScoredCandidate::new("doc_a", 9.0).with_source_span("bm25:body"),
            ],
            splade_hits: vec![
                ScoredCandidate::new("doc_a", 4.5).with_source_span("splade:expansion"),
                ScoredCandidate::new("doc_c", 3.2).with_source_span("splade:body"),
            ],
            dense_hits: vec![
                ScoredCandidate::new("doc_a", 0.91).with_source_span("dense:chunk_1"),
                ScoredCandidate::new("doc_b", 0.85).with_source_span("dense:chunk_2"),
            ],
            weights: FusionWeights { bm25: 0.30, splade: 0.35, dense: 0.35 },
            strategy: FusionStrategy::ReciprocalRankFusion { k: 60.0 },
            top_k: 5,
            simulate_pool_degraded: false,
        }
    }

    #[test]
    fn test_rrf_three_way_ranking() {
        let req = sample_request("tenant-alpha", None);
        let result = fuse_candidates(
            &req.bm25_hits,
            &req.splade_hits,
            &req.dense_hits,
            req.weights,
            req.strategy,
            req.top_k,
            false,
        )
        .expect("3-way RRF should succeed");

        assert!(!result.degraded_fallback_used);
        assert_eq!(result.hits.len(), 3);
        assert_eq!(result.hits[0].doc_id, "doc_a");
        assert_eq!(result.hits[0].matched_signals, vec!["bm25", "splade", "dense"]);
        assert_eq!(result.hits[0].bm25_score, Some(9.0));
        assert_eq!(result.hits[0].splade_score, Some(4.5));
        assert_eq!(result.hits[0].dense_score, Some(0.91));
        assert_eq!(
            result.hits[0].source_spans,
            vec!["bm25:body", "dense:chunk_1", "splade:expansion"]
        );
        for hit in &result.hits {
            assert!((0.0..=1.0).contains(&hit.confidence));
        }
        assert!(result.hits[0].fused_score > result.hits[1].fused_score);
        assert!(result.hits[1].fused_score > result.hits[2].fused_score);
    }

    #[test]
    fn test_convex_normalized_min_max_weighting() {
        let bm25 = vec![ScoredCandidate::new("doc_1", 10.0), ScoredCandidate::new("doc_2", 20.0)];
        let splade = vec![ScoredCandidate::new("doc_1", 5.0), ScoredCandidate::new("doc_2", 1.0)];
        let dense = vec![ScoredCandidate::new("doc_1", 0.9), ScoredCandidate::new("doc_2", 0.1)];
        let weights = FusionWeights { bm25: 0.2, splade: 0.3, dense: 0.5 };

        let result = fuse_candidates(
            &bm25,
            &splade,
            &dense,
            weights,
            FusionStrategy::ConvexNormalized,
            2,
            false,
        )
        .expect("ConvexNormalized should succeed");

        // doc_1: bm25_norm=0.0, splade_norm=1.0, dense_norm=1.0 => 0.8
        // doc_2: bm25_norm=1.0, splade_norm=0.0, dense_norm=0.0 => 0.2
        assert_eq!(result.hits[0].doc_id, "doc_1");
        assert!((result.hits[0].fused_score - 0.8).abs() < 1e-5);
        assert!((result.hits[0].confidence - 0.8).abs() < 1e-5);
        assert_eq!(result.hits[1].doc_id, "doc_2");
        assert!((result.hits[1].fused_score - 0.2).abs() < 1e-5);
    }

    #[test]
    fn test_splade_sparse_dot_product_and_corpus() {
        let mut query = BTreeMap::new();
        query.insert("hybrid".to_string(), 1.5);
        query.insert("fusion".to_string(), 2.0);
        query.insert("unused".to_string(), 0.8);

        let mut doc1 = BTreeMap::new();
        doc1.insert("hybrid".to_string(), 2.0);
        doc1.insert("fusion".to_string(), 0.5);
        doc1.insert("extra".to_string(), 3.0);

        let score = score_splade_sparse(&query, &doc1).expect("dot product should succeed");
        // 1.5 * 2.0 + 2.0 * 0.5 = 4.0
        assert!((score - 4.0).abs() < 1e-5);

        let mut doc2 = BTreeMap::new();
        doc2.insert("unrelated".to_string(), 5.0);

        let corpus = vec![("d2".to_string(), doc2), ("d1".to_string(), doc1)];
        let scored = score_splade_corpus(&query, &corpus).expect("corpus scoring should succeed");
        assert_eq!(scored.len(), 1);
        assert_eq!(scored[0].doc_id, "d1");
        assert_eq!(scored[0].source_span.as_deref(), Some("splade_terms:fusion,hybrid"));

        let mut bad_query = BTreeMap::new();
        bad_query.insert("neg".to_string(), -0.5);
        assert!(matches!(
            score_splade_sparse(&bad_query, &BTreeMap::new()),
            Err(FusionError::InvalidSparseWeight(_))
        ));
    }

    #[test]
    fn test_deterministic_tie_breaking() {
        // Equal weights and symmetric ranks produce identical fused scores.
        let bm25 = vec![ScoredCandidate::new("doc_z", 10.0), ScoredCandidate::new("doc_a", 5.0)];
        let splade = vec![ScoredCandidate::new("doc_a", 10.0), ScoredCandidate::new("doc_z", 5.0)];
        let weights = FusionWeights { bm25: 0.5, splade: 0.5, dense: 0.0 };

        let result = fuse_candidates(
            &bm25,
            &splade,
            &[],
            weights,
            FusionStrategy::ReciprocalRankFusion { k: 60.0 },
            2,
            false,
        )
        .expect("tie-break fusion should succeed");

        assert_eq!(result.hits.len(), 2);
        assert!((result.hits[0].fused_score - result.hits[1].fused_score).abs() < 1e-7);
        assert_eq!(result.hits[0].doc_id, "doc_a");
        assert_eq!(result.hits[1].doc_id, "doc_z");
    }

    #[test]
    fn test_degraded_bm25_fallback() {
        let dir = tempdir().expect("tempdir");
        let store = HybridFusionStore::open(dir.path()).expect("open store");

        let mut req = sample_request("tenant-degraded", Some("idem-degraded-1"));
        req.simulate_pool_degraded = true;

        let resp = store.execute_fusion(&req).expect("degraded fallback should succeed");

        assert!(resp.record.degraded_fallback_used);
        assert_eq!(resp.record.status, "degraded_completed");
        assert_eq!(resp.hits.len(), 2);
        assert_eq!(resp.hits[0].doc_id, "doc_b");
        assert_eq!(resp.hits[1].doc_id, "doc_a");
        for hit in &resp.hits {
            assert_eq!(hit.matched_signals, vec!["bm25"]);
            assert!(hit.bm25_score.is_some());
            assert!(hit.splade_score.is_none());
            assert!(hit.dense_score.is_none());
            assert!((0.0..=1.0).contains(&hit.confidence));
        }
    }

    #[test]
    fn test_lmdb_persistence_across_reopen() {
        let dir = tempdir().expect("tempdir");
        let record_id: String;
        let expected_checksum: String;

        {
            let store = HybridFusionStore::open(dir.path()).expect("open initial store");
            let req = sample_request("tenant-persist", Some("persist-key-1"));
            let resp = store.execute_fusion(&req).expect("execute fusion");
            record_id = resp.record.id.clone();
            expected_checksum = resp.record.audit_checksum.clone();
            assert_eq!(expected_checksum.len(), 64);
        }

        let reopened = HybridFusionStore::open(dir.path()).expect("reopen store");
        let loaded = reopened
            .get_state("tenant-persist", &record_id)
            .expect("record must persist across reopen");
        assert_eq!(loaded.id, record_id);
        assert_eq!(loaded.audit_checksum, expected_checksum);
        assert_eq!(loaded.tenant_id, "tenant-persist");
    }

    #[test]
    fn test_idempotency_deduplication_per_tenant() {
        let dir = tempdir().expect("tempdir");
        let store = HybridFusionStore::open(dir.path()).expect("open store");

        let req_a1 = sample_request("tenant-a", Some("shared-idem-key"));
        let resp_a1 = store.execute_fusion(&req_a1).expect("first call");
        assert!(!resp_a1.deduplicated);

        let resp_a2 = store.execute_fusion(&req_a1).expect("duplicate call");
        assert!(resp_a2.deduplicated);
        assert_eq!(resp_a2.record.id, resp_a1.record.id);
        assert_eq!(resp_a2.hits, resp_a1.hits);

        // Different tenant using the same idempotency key gets an independent record.
        let req_b = sample_request("tenant-b", Some("shared-idem-key"));
        let resp_b = store.execute_fusion(&req_b).expect("tenant-b call");
        assert!(!resp_b.deduplicated);
        assert_ne!(resp_b.record.id, resp_a1.record.id);

        assert_eq!(store.list_states("tenant-a").expect("list a").len(), 1);
        assert_eq!(store.list_states("tenant-b").expect("list b").len(), 1);
    }

    #[test]
    fn test_cross_tenant_idor_isolation() {
        let dir = tempdir().expect("tempdir");
        let store = HybridFusionStore::open(dir.path()).expect("open store");

        let req_a = sample_request("tenant-a", None);
        let resp_a = store.execute_fusion(&req_a).expect("create tenant-a state");

        // Tenant B must not be able to read, list, update, or delete Tenant A's record.
        assert!(matches!(
            store.get_state("tenant-b", &resp_a.record.id),
            Err(FusionError::NotFound { .. })
        ));
        assert!(store.list_states("tenant-b").expect("list b").is_empty());
        assert!(matches!(
            store.update_state(
                "tenant-b",
                &resp_a.record.id,
                &UpdateFusionStateRequest {
                    status: Some("tampered".to_string()),
                    payload_json: None,
                }
            ),
            Err(FusionError::NotFound { .. })
        ));
        assert!(matches!(
            store.delete_state("tenant-b", &resp_a.record.id),
            Err(FusionError::NotFound { .. })
        ));

        // Tenant A's record remains untouched.
        let still_there =
            store.get_state("tenant-a", &resp_a.record.id).expect("tenant-a record intact");
        assert_eq!(still_there.status, "completed");
    }

    #[test]
    fn test_invalid_weights_and_empty_input_rejection() {
        let dir = tempdir().expect("tempdir");
        let store = HybridFusionStore::open(dir.path()).expect("open store");

        // Negative weight
        let mut neg_req = sample_request("tenant-val", None);
        neg_req.weights.bm25 = -0.1;
        assert!(matches!(store.execute_fusion(&neg_req), Err(FusionError::InvalidWeights(_))));

        // Zero-sum weights
        let mut zero_req = sample_request("tenant-val", None);
        zero_req.weights = FusionWeights { bm25: 0.0, splade: 0.0, dense: 0.0 };
        assert!(matches!(store.execute_fusion(&zero_req), Err(FusionError::InvalidWeights(_))));

        // NaN weight
        let mut nan_req = sample_request("tenant-val", None);
        nan_req.weights.dense = f32::NAN;
        assert!(matches!(store.execute_fusion(&nan_req), Err(FusionError::InvalidWeights(_))));

        // Invalid RRF k
        let mut bad_k = sample_request("tenant-val", None);
        bad_k.strategy = FusionStrategy::ReciprocalRankFusion { k: 0.0 };
        assert!(matches!(store.execute_fusion(&bad_k), Err(FusionError::InvalidStrategy(_))));

        // top_k == 0
        let mut zero_k = sample_request("tenant-val", None);
        zero_k.top_k = 0;
        assert!(matches!(store.execute_fusion(&zero_k), Err(FusionError::InvalidTopK)));

        // Empty candidates
        let mut empty_req = sample_request("tenant-val", None);
        empty_req.bm25_hits.clear();
        empty_req.splade_hits.clear();
        empty_req.dense_hits.clear();
        assert!(matches!(store.execute_fusion(&empty_req), Err(FusionError::EmptyCandidates)));

        // Empty tenant_id
        let blank_tenant = sample_request("   ", None);
        assert!(matches!(store.execute_fusion(&blank_tenant), Err(FusionError::InvalidTenantId)));

        // Non-finite candidate score
        let mut inf_cand = sample_request("tenant-val", None);
        inf_cand.dense_hits[0].score = f32::INFINITY;
        assert!(matches!(store.execute_fusion(&inf_cand), Err(FusionError::InvalidCandidate(_))));
    }

    #[test]
    fn test_full_crud_lifecycle_and_checksum_recomputation() {
        let dir = tempdir().expect("tempdir");
        let store = HybridFusionStore::open(dir.path()).expect("open store");

        let req = sample_request("tenant-crud", Some("crud-idem-1"));
        let created = store.execute_fusion(&req).expect("create");
        let id = created.record.id.clone();

        let fetched = store.get_state("tenant-crud", &id).expect("get");
        assert_eq!(fetched.id, created.record.id);
        assert_eq!(fetched.tenant_id, created.record.tenant_id);
        assert_eq!(fetched.status, created.record.status);
        assert_eq!(fetched.audit_checksum, created.record.audit_checksum);
        assert_eq!(fetched.degraded_fallback_used, created.record.degraded_fallback_used);

        let listed = store.list_states("tenant-crud").expect("list");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, id);

        let updated = store
            .update_state(
                "tenant-crud",
                &id,
                &UpdateFusionStateRequest {
                    status: Some("archived".to_string()),
                    payload_json: Some(serde_json::json!({ "hits": [], "archived": true })),
                },
            )
            .expect("update");
        assert_eq!(updated.status, "archived");
        assert_ne!(updated.audit_checksum, created.record.audit_checksum);
        assert!(updated.updated_at_epoch >= created.record.created_at_epoch);

        let deleted = store.delete_state("tenant-crud", &id).expect("delete");
        assert!(deleted);
        assert!(matches!(store.get_state("tenant-crud", &id), Err(FusionError::NotFound { .. })));
        assert!(store.list_states("tenant-crud").expect("list empty").is_empty());

        // Idempotency key was cleaned up on delete, so a fresh run creates a new record.
        let recreated = store.execute_fusion(&req).expect("recreate");
        assert!(!recreated.deduplicated);
        assert_ne!(recreated.record.id, id);
    }

    #[test]
    fn test_duplicate_doc_ids_within_signal_keeps_max_score() {
        let bm25 = vec![
            ScoredCandidate::new("doc_dup", 3.0).with_source_span("bm25:p1"),
            ScoredCandidate::new("doc_dup", 11.5).with_source_span("bm25:p2"),
            ScoredCandidate::new("doc_other", 8.0),
        ];
        let result = fuse_candidates(
            &bm25,
            &[],
            &[],
            FusionWeights { bm25: 1.0, splade: 0.0, dense: 0.0 },
            FusionStrategy::ReciprocalRankFusion { k: 60.0 },
            5,
            false,
        )
        .expect("dedup fusion should succeed");

        assert_eq!(result.hits.len(), 2);
        assert_eq!(result.hits[0].doc_id, "doc_dup");
        assert_eq!(result.hits[0].bm25_score, Some(11.5));
        assert_eq!(result.hits[0].source_spans, vec!["bm25:p1", "bm25:p2"]);
    }
}
