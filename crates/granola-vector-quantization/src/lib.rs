//! Feature R24-F03: Binary 1-Bit & PQ 8x Vector Quantization with LMDB (`heed 0.23.0`) persistence,
//! Lamport clock conflict-free delta reconciliation, snapshot compaction, SHA-256 audit checksums,
//! idempotency deduplication, and strict tenant isolation.

use std::cmp::Ordering;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use heed::types::{SerdeJson, Str};
use heed::{CommitOrAbort, Database, Env, EnvOpenOptions, WithoutTls};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

const STATE_DB_NAME: &str = "granola_core_f03_state_f03";
const IDEMPOTENCY_DB_NAME: &str = "granola_core_f03_idempotency";
const VECTORS_DB_NAME: &str = "granola_core_f03_vectors";
const PQ8X_SUBSPACE_DIM: usize = 2;
const PQ8X_LEVELS: f32 = 15.0;

/// Errors returned by quantization algorithms and the LMDB-backed quantization store.
#[derive(Debug, Error)]
pub enum QuantizationError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("storage error: {0}")]
    Storage(#[from] heed::Error),
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("validation error: {0}")]
    Validation(String),
    #[error("dimension mismatch: expected {expected}, got {actual}")]
    DimensionMismatch { expected: usize, actual: usize },
    #[error("record not found: {0}")]
    NotFound(String),
    #[error("tenant isolation violation")]
    TenantIsolationViolation,
}

/// Supported vector quantization algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuantizationMode {
    /// Sign-bit packing into `u64` words with exact Hamming distance via `count_ones()`.
    Binary1Bit,
    /// 8x Product Quantization splitting dimension `D` into `M` 2D subspaces with 4-bit codes.
    Pq8x,
}

impl QuantizationMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::Binary1Bit => "binary1_bit",
            Self::Pq8x => "pq8x",
        }
    }
}

/// Sign-bit packed 1-bit binary quantized vector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinaryQuantizedVector {
    pub dimensions: usize,
    pub words: Vec<u64>,
}

impl BinaryQuantizedVector {
    /// Packs each dimension's sign (`v >= 0.0` -> 1, `v < 0.0` -> 0) into `u64` bit words.
    pub fn encode(vector: &[f32]) -> Result<Self, QuantizationError> {
        validate_vector(vector)?;
        let word_count = vector.len().div_ceil(64);
        let mut words = vec![0u64; word_count];
        for (idx, &val) in vector.iter().enumerate() {
            if val >= 0.0 {
                words[idx / 64] |= 1u64 << (idx % 64);
            }
        }
        Ok(Self { dimensions: vector.len(), words })
    }

    /// Computes exact Hamming distance between two binary vectors using `u64::count_ones()`.
    pub fn hamming_distance(&self, other: &Self) -> Result<u32, QuantizationError> {
        if self.dimensions != other.dimensions {
            return Err(QuantizationError::DimensionMismatch {
                expected: self.dimensions,
                actual: other.dimensions,
            });
        }
        let distance =
            self.words.iter().zip(other.words.iter()).map(|(a, b)| (a ^ b).count_ones()).sum();
        Ok(distance)
    }

    /// Logical bit-level compression ratio (`f32` 32 bits -> 1 bit = 32.0x).
    pub fn compression_ratio(&self) -> f64 {
        let raw_bits = (self.dimensions * 32) as f64;
        let quantized_bits = self.dimensions.max(1) as f64;
        raw_bits / quantized_bits
    }

    /// Storage-aligned compression ratio accounting for 64-bit word padding.
    pub fn storage_compression_ratio(&self) -> f64 {
        let raw_bytes = (self.dimensions * std::mem::size_of::<f32>()) as f64;
        let stored_bytes = (self.words.len() * std::mem::size_of::<u64>()).max(1) as f64;
        raw_bytes / stored_bytes
    }
}

/// 8x Product Quantized vector splitting dimension `D` into `M = ceil(D / 2)` subspaces
/// with 4-bit uniform scalar/subspace codebook quantization packed into 1 byte per subspace.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Pq8xQuantizedVector {
    pub dimensions: usize,
    pub subspaces: usize,
    pub subspace_dim: usize,
    pub min_val: f32,
    pub max_val: f32,
    pub codes: Vec<u8>,
}

impl Pq8xQuantizedVector {
    /// Quantizes an `f32` vector into 4-bit subspace codes achieving >= 8x code compression.
    pub fn encode(vector: &[f32]) -> Result<Self, QuantizationError> {
        validate_vector(vector)?;

        let mut min_val = f32::INFINITY;
        let mut max_val = f32::NEG_INFINITY;
        for &v in vector {
            if v < min_val {
                min_val = v;
            }
            if v > max_val {
                max_val = v;
            }
        }

        let span = max_val - min_val;
        let subspaces = vector.len().div_ceil(PQ8X_SUBSPACE_DIM);
        let mut codes = Vec::with_capacity(subspaces);

        let quantize_scalar = |value: f32| -> u8 {
            if span <= f32::EPSILON {
                0
            } else {
                let normalized = ((value - min_val) / span).clamp(0.0, 1.0);
                (normalized * PQ8X_LEVELS).round() as u8
            }
        };

        for chunk in vector.chunks(PQ8X_SUBSPACE_DIM) {
            let hi = quantize_scalar(chunk[0]) & 0x0F;
            let lo = if chunk.len() > 1 { quantize_scalar(chunk[1]) & 0x0F } else { 0 };
            codes.push((hi << 4) | lo);
        }

        Ok(Self {
            dimensions: vector.len(),
            subspaces,
            subspace_dim: PQ8X_SUBSPACE_DIM,
            min_val,
            max_val,
            codes,
        })
    }

    /// Reconstructs an approximate `f32` vector from the quantized subspace codebook.
    pub fn reconstruct(&self) -> Vec<f32> {
        let lut = self.build_codebook_lut();
        let mut out = Vec::with_capacity(self.dimensions);
        for &byte in &self.codes {
            let hi = ((byte >> 4) & 0x0F) as usize;
            let lo = (byte & 0x0F) as usize;
            if out.len() < self.dimensions {
                out.push(lut[hi]);
            }
            if out.len() < self.dimensions {
                out.push(lut[lo]);
            }
        }
        out
    }

    /// Computes asymmetric Euclidean (L2) distance between an unquantized query and this PQ vector.
    pub fn asymmetric_l2_distance(&self, query: &[f32]) -> Result<f64, QuantizationError> {
        validate_vector(query)?;
        if query.len() != self.dimensions {
            return Err(QuantizationError::DimensionMismatch {
                expected: self.dimensions,
                actual: query.len(),
            });
        }
        let lut = self.build_codebook_lut();
        let mut sq_sum = 0.0f64;
        for (sub_idx, &byte) in self.codes.iter().enumerate() {
            let base = sub_idx * PQ8X_SUBSPACE_DIM;
            let hi = ((byte >> 4) & 0x0F) as usize;
            let d0 = f64::from(query[base] - lut[hi]);
            sq_sum += d0 * d0;

            if base + 1 < self.dimensions {
                let lo = (byte & 0x0F) as usize;
                let d1 = f64::from(query[base + 1] - lut[lo]);
                sq_sum += d1 * d1;
            }
        }
        Ok(sq_sum.sqrt())
    }

    /// Computes asymmetric cosine similarity between an unquantized query and this PQ vector.
    pub fn asymmetric_cosine_similarity(&self, query: &[f32]) -> Result<f64, QuantizationError> {
        validate_vector(query)?;
        if query.len() != self.dimensions {
            return Err(QuantizationError::DimensionMismatch {
                expected: self.dimensions,
                actual: query.len(),
            });
        }
        let lut = self.build_codebook_lut();
        let mut dot = 0.0f64;
        let mut q_norm_sq = 0.0f64;
        let mut r_norm_sq = 0.0f64;

        for (sub_idx, &byte) in self.codes.iter().enumerate() {
            let base = sub_idx * PQ8X_SUBSPACE_DIM;
            let hi = ((byte >> 4) & 0x0F) as usize;
            let q0 = f64::from(query[base]);
            let r0 = f64::from(lut[hi]);
            dot += q0 * r0;
            q_norm_sq += q0 * q0;
            r_norm_sq += r0 * r0;

            if base + 1 < self.dimensions {
                let lo = (byte & 0x0F) as usize;
                let q1 = f64::from(query[base + 1]);
                let r1 = f64::from(lut[lo]);
                dot += q1 * r1;
                q_norm_sq += q1 * q1;
                r_norm_sq += r1 * r1;
            }
        }

        let denom = q_norm_sq.sqrt() * r_norm_sq.sqrt();
        if denom <= f64::EPSILON {
            Ok(0.0)
        } else {
            Ok((dot / denom).clamp(-1.0, 1.0))
        }
    }

    /// Code compression ratio comparing raw `f32` bytes to PQ 4-bit packed code bytes (8.0x for even `D`).
    pub fn compression_ratio(&self) -> f64 {
        let raw_bytes = (self.dimensions * std::mem::size_of::<f32>()) as f64;
        let code_bytes = self.codes.len().max(1) as f64;
        raw_bytes / code_bytes
    }

    fn build_codebook_lut(&self) -> [f32; 16] {
        let span = self.max_val - self.min_val;
        let mut lut = [self.min_val; 16];
        for (idx, slot) in lut.iter_mut().enumerate() {
            *slot = self.min_val + (idx as f32 / PQ8X_LEVELS) * span;
        }
        lut
    }
}

/// Entity matching `granola_core_f03_state_f03`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuantizationStateRecord {
    pub id: String,
    pub tenant_id: String,
    pub idempotency_key: Option<String>,
    pub status: String,
    pub lamport_clock: u64,
    pub mode: QuantizationMode,
    pub payload_json: serde_json::Value,
    pub audit_checksum: String,
    pub degraded_fallback_used: bool,
    pub created_at_epoch: u64,
    pub updated_at_epoch: u64,
}

/// Persisted quantized vector record stored in `granola_core_f03_vectors`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuantizedVectorRecord {
    pub id: String,
    pub tenant_id: String,
    pub mode: QuantizationMode,
    pub dimensions: usize,
    pub lamport_clock: u64,
    pub binary: Option<BinaryQuantizedVector>,
    pub pq8x: Option<Pq8xQuantizedVector>,
    pub compression_ratio: f64,
    pub metadata: serde_json::Value,
    pub audit_checksum: String,
    pub created_at_epoch: u64,
    pub updated_at_epoch: u64,
}

/// Request payload for upserting a quantized vector.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpsertVectorRequest {
    pub id: Option<String>,
    pub tenant_id: String,
    pub idempotency_key: Option<String>,
    pub mode: QuantizationMode,
    pub vector: Vec<f32>,
    pub metadata: serde_json::Value,
    pub incoming_lamport_clock: Option<u64>,
}

/// Result returned from `upsert_quantized_vector`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UpsertVectorResponse {
    pub vector_record: QuantizedVectorRecord,
    pub state_record: QuantizationStateRecord,
    pub deduplicated: bool,
}

/// Request payload for creating a standalone quantization state record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateStateRequest {
    pub id: Option<String>,
    pub tenant_id: String,
    pub idempotency_key: Option<String>,
    pub status: String,
    pub mode: QuantizationMode,
    pub payload_json: serde_json::Value,
    pub degraded_fallback_used: bool,
    pub incoming_lamport_clock: Option<u64>,
}

/// Request payload for updating an existing tenant-scoped state record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateStateRequest {
    pub status: Option<String>,
    pub mode: Option<QuantizationMode>,
    pub payload_json: Option<serde_json::Value>,
    pub degraded_fallback_used: Option<bool>,
    pub incoming_lamport_clock: Option<u64>,
}

/// Single ranked hit returned by `search_quantized`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuantizedSearchHit {
    pub id: String,
    pub tenant_id: String,
    pub mode: QuantizationMode,
    pub distance: f64,
    pub similarity_score: f64,
    pub compression_ratio: f64,
    pub lamport_clock: u64,
    pub metadata: serde_json::Value,
}

/// Search response including deterministic `[SES-2]` degraded fallback telemetry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuantizedSearchResponse {
    pub tenant_id: String,
    pub mode: QuantizationMode,
    pub degraded_fallback_used: bool,
    pub fallback_reason: Option<String>,
    pub scanned_candidates: usize,
    pub hits: Vec<QuantizedSearchHit>,
}

/// Outcome of Lamport clock conflict-free delta reconciliation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReconciliationOutcome {
    InsertedNew,
    AppliedIncoming,
    KeptExisting,
}

/// Result of `reconcile_delta`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReconciliationResult {
    pub outcome: ReconciliationOutcome,
    pub winning_record: QuantizationStateRecord,
}

/// Summary returned by `compact_tenant_snapshots`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactionReport {
    pub tenant_id: String,
    pub retained_count: usize,
    pub removed_count: usize,
    pub highest_lamport_clock: u64,
}

/// LMDB-backed multi-tenant vector quantization and state reconciliation store.
pub struct QuantizationStore {
    env: Env<WithoutTls>,
    states: Database<'static, Str, SerdeJson<QuantizationStateRecord>>,
    idempotency: Database<'static, Str, SerdeJson<String>>,
    vectors: Database<'static, Str, SerdeJson<QuantizedVectorRecord>>,
}

impl QuantizationStore {
    /// Opens or initializes the LMDB environment at `path` with the three F03 databases.
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self, QuantizationError> {
        fs::create_dir_all(path.as_ref())?;
        let options = EnvOpenOptions::new();
        let mut options = options.read_txn_without_tls();
        options.map_size(64 * 1024 * 1024);
        options.max_dbs(8);
        let env = unsafe { options.open(path.as_ref()) }?;
        let wtxn = env.write_txn()?;
        let (states, idempotency, vectors) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, QuantizationError> {
                let states = dbo.create_database(wtxn, Some(STATE_DB_NAME))?;
                let idempotency = dbo.create_database(wtxn, Some(IDEMPOTENCY_DB_NAME))?;
                let vectors = dbo.create_database(wtxn, Some(VECTORS_DB_NAME))?;
                Ok(CommitOrAbort::<_, ()>::Commit((states, idempotency, vectors)))
            })?
            .unwrap_commit();

        Ok(Self { env, states, idempotency, vectors })
    }

    /// Quantizes and persists a vector together with its `QuantizationStateRecord`, enforcing
    /// tenant-scoped `Idempotency-Key` deduplication and monotonic Lamport clock ordering.
    pub fn upsert_quantized_vector(
        &self,
        req: UpsertVectorRequest,
    ) -> Result<UpsertVectorResponse, QuantizationError> {
        validate_tenant_id(&req.tenant_id)?;
        validate_vector(&req.vector)?;
        if let Some(ref idem) = req.idempotency_key {
            validate_non_empty("idempotency_key", idem)?;
        }

        let mut wtxn = self.env.write_txn()?;

        if let Some(ref idem_key) = req.idempotency_key {
            let scoped_idem = scoped_key(&req.tenant_id, idem_key);
            if let Some(existing_id) = self.idempotency.get(&wtxn, &scoped_idem)? {
                let scoped_rec_key = scoped_key(&req.tenant_id, &existing_id);
                if let (Some(vector_record), Some(state_record)) = (
                    self.vectors.get(&wtxn, &scoped_rec_key)?,
                    self.states.get(&wtxn, &scoped_rec_key)?,
                ) {
                    return Ok(UpsertVectorResponse {
                        vector_record,
                        state_record,
                        deduplicated: true,
                    });
                }
            }
        }

        let id = match req.id {
            Some(explicit_id) => {
                validate_record_id(&explicit_id)?;
                explicit_id
            }
            None => Uuid::new_v4().to_string(),
        };

        let (binary, pq8x, compression_ratio) = match req.mode {
            QuantizationMode::Binary1Bit => {
                let b = BinaryQuantizedVector::encode(&req.vector)?;
                let ratio = b.compression_ratio();
                (Some(b), None, ratio)
            }
            QuantizationMode::Pq8x => {
                let pq = Pq8xQuantizedVector::encode(&req.vector)?;
                let ratio = pq.compression_ratio();
                (None, Some(pq), ratio)
            }
        };

        let now = now_epoch_secs();
        let scoped_rec_key = scoped_key(&req.tenant_id, &id);
        let existing_created =
            self.states.get(&wtxn, &scoped_rec_key)?.map(|s| s.created_at_epoch).unwrap_or(now);

        let next_clock =
            self.next_tenant_lamport_clock(&wtxn, &req.tenant_id, req.incoming_lamport_clock)?;

        let payload_json = serde_json::json!({
            "vector_id": id,
            "dimensions": req.vector.len(),
            "compression_ratio": compression_ratio,
            "metadata": req.metadata,
        });

        let status = "quantized".to_string();
        let audit_checksum = compute_audit_checksum(
            &req.tenant_id,
            &id,
            &status,
            next_clock,
            req.mode,
            &payload_json,
        )?;

        let vector_record = QuantizedVectorRecord {
            id: id.clone(),
            tenant_id: req.tenant_id.clone(),
            mode: req.mode,
            dimensions: req.vector.len(),
            lamport_clock: next_clock,
            binary,
            pq8x,
            compression_ratio,
            metadata: req.metadata,
            audit_checksum: audit_checksum.clone(),
            created_at_epoch: existing_created,
            updated_at_epoch: now,
        };

        let state_record = QuantizationStateRecord {
            id: id.clone(),
            tenant_id: req.tenant_id.clone(),
            idempotency_key: req.idempotency_key.clone(),
            status,
            lamport_clock: next_clock,
            mode: req.mode,
            payload_json,
            audit_checksum,
            degraded_fallback_used: false,
            created_at_epoch: existing_created,
            updated_at_epoch: now,
        };

        self.vectors.put(&mut wtxn, &scoped_rec_key, &vector_record)?;
        self.states.put(&mut wtxn, &scoped_rec_key, &state_record)?;

        if let Some(ref idem_key) = req.idempotency_key {
            let scoped_idem = scoped_key(&req.tenant_id, idem_key);
            self.idempotency.put(&mut wtxn, &scoped_idem, &id)?;
        }

        wtxn.commit()?;

        Ok(UpsertVectorResponse { vector_record, state_record, deduplicated: false })
    }

    /// Performs tenant-scoped nearest-neighbor search over quantized vectors.
    /// When `simulate_pool_degraded` is `true`, executes the deterministic `[SES-2]` fallback path.
    pub fn search_quantized(
        &self,
        tenant_id: &str,
        query_vec: &[f32],
        mode: QuantizationMode,
        top_k: usize,
        simulate_pool_degraded: bool,
    ) -> Result<QuantizedSearchResponse, QuantizationError> {
        validate_tenant_id(tenant_id)?;
        validate_vector(query_vec)?;
        if top_k == 0 {
            return Err(QuantizationError::Validation("top_k must be greater than 0".to_string()));
        }

        let rtxn = self.env.read_txn()?;
        let prefix = tenant_prefix(tenant_id);
        let query_binary = BinaryQuantizedVector::encode(query_vec)?;

        let mut hits = Vec::new();
        let mut scanned_candidates = 0usize;

        for entry in self.vectors.prefix_iter(&rtxn, &prefix)? {
            let (_key, record) = entry?;
            if record.tenant_id != tenant_id {
                continue;
            }
            if record.mode != mode {
                continue;
            }
            if record.dimensions != query_vec.len() {
                return Err(QuantizationError::DimensionMismatch {
                    expected: record.dimensions,
                    actual: query_vec.len(),
                });
            }

            scanned_candidates += 1;

            let (distance, similarity_score) = if simulate_pool_degraded {
                // Deterministic [SES-2] degraded fallback: linear sign-bit Hamming approximation
                // over binary code or reconstructed PQ vector so results remain strictly deterministic.
                let fallback_bin = match mode {
                    QuantizationMode::Binary1Bit => record
                        .binary
                        .as_ref()
                        .ok_or_else(|| {
                            QuantizationError::Validation(
                                "missing binary quantization payload".to_string(),
                            )
                        })?
                        .clone(),
                    QuantizationMode::Pq8x => {
                        let pq = record.pq8x.as_ref().ok_or_else(|| {
                            QuantizationError::Validation(
                                "missing pq8x quantization payload".to_string(),
                            )
                        })?;
                        BinaryQuantizedVector::encode(&pq.reconstruct())?
                    }
                };
                let hamming = query_binary.hamming_distance(&fallback_bin)?;
                let sim = 1.0 - (f64::from(hamming) / record.dimensions.max(1) as f64);
                (f64::from(hamming), sim)
            } else {
                match mode {
                    QuantizationMode::Binary1Bit => {
                        let bin = record.binary.as_ref().ok_or_else(|| {
                            QuantizationError::Validation(
                                "missing binary quantization payload".to_string(),
                            )
                        })?;
                        let hamming = query_binary.hamming_distance(bin)?;
                        let sim = 1.0 - (f64::from(hamming) / record.dimensions.max(1) as f64);
                        (f64::from(hamming), sim)
                    }
                    QuantizationMode::Pq8x => {
                        let pq = record.pq8x.as_ref().ok_or_else(|| {
                            QuantizationError::Validation(
                                "missing pq8x quantization payload".to_string(),
                            )
                        })?;
                        let l2 = pq.asymmetric_l2_distance(query_vec)?;
                        let cos = pq.asymmetric_cosine_similarity(query_vec)?;
                        (l2, cos)
                    }
                }
            };

            hits.push(QuantizedSearchHit {
                id: record.id,
                tenant_id: record.tenant_id,
                mode: record.mode,
                distance,
                similarity_score,
                compression_ratio: record.compression_ratio,
                lamport_clock: record.lamport_clock,
                metadata: record.metadata,
            });
        }

        hits.sort_by(|a, b| a.distance.total_cmp(&b.distance).then_with(|| a.id.cmp(&b.id)));
        hits.truncate(top_k);

        let fallback_reason = if simulate_pool_degraded {
            Some(
                "[SES-2] quantized worker pool degraded; served via deterministic linear binary fallback"
                    .to_string(),
            )
        } else {
            None
        };

        Ok(QuantizedSearchResponse {
            tenant_id: tenant_id.to_string(),
            mode,
            degraded_fallback_used: simulate_pool_degraded,
            fallback_reason,
            scanned_candidates,
            hits,
        })
    }

    /// Creates a tenant-scoped `QuantizationStateRecord` with `Idempotency-Key` deduplication.
    /// Returns `(record, deduplicated)`.
    pub fn create_state(
        &self,
        req: CreateStateRequest,
    ) -> Result<(QuantizationStateRecord, bool), QuantizationError> {
        validate_tenant_id(&req.tenant_id)?;
        validate_non_empty("status", &req.status)?;
        if let Some(ref idem) = req.idempotency_key {
            validate_non_empty("idempotency_key", idem)?;
        }

        let mut wtxn = self.env.write_txn()?;

        if let Some(ref idem_key) = req.idempotency_key {
            let scoped_idem = scoped_key(&req.tenant_id, idem_key);
            if let Some(existing_id) = self.idempotency.get(&wtxn, &scoped_idem)? {
                let scoped_rec_key = scoped_key(&req.tenant_id, &existing_id);
                if let Some(existing_state) = self.states.get(&wtxn, &scoped_rec_key)? {
                    return Ok((existing_state, true));
                }
            }
        }

        let id = match req.id {
            Some(explicit_id) => {
                validate_record_id(&explicit_id)?;
                explicit_id
            }
            None => Uuid::new_v4().to_string(),
        };

        let now = now_epoch_secs();
        let next_clock =
            self.next_tenant_lamport_clock(&wtxn, &req.tenant_id, req.incoming_lamport_clock)?;
        let audit_checksum = compute_audit_checksum(
            &req.tenant_id,
            &id,
            &req.status,
            next_clock,
            req.mode,
            &req.payload_json,
        )?;

        let record = QuantizationStateRecord {
            id: id.clone(),
            tenant_id: req.tenant_id.clone(),
            idempotency_key: req.idempotency_key.clone(),
            status: req.status,
            lamport_clock: next_clock,
            mode: req.mode,
            payload_json: req.payload_json,
            audit_checksum,
            degraded_fallback_used: req.degraded_fallback_used,
            created_at_epoch: now,
            updated_at_epoch: now,
        };

        let scoped_rec_key = scoped_key(&req.tenant_id, &id);
        self.states.put(&mut wtxn, &scoped_rec_key, &record)?;
        if let Some(ref idem_key) = req.idempotency_key {
            let scoped_idem = scoped_key(&req.tenant_id, idem_key);
            self.idempotency.put(&mut wtxn, &scoped_idem, &id)?;
        }

        wtxn.commit()?;
        Ok((record, false))
    }

    /// Lists all `QuantizationStateRecord` entries owned by `tenant_id`, ordered by
    /// `lamport_clock` descending then `id` ascending.
    pub fn list_states(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<QuantizationStateRecord>, QuantizationError> {
        validate_tenant_id(tenant_id)?;
        let rtxn = self.env.read_txn()?;
        let prefix = tenant_prefix(tenant_id);
        let mut records = Vec::new();

        for entry in self.states.prefix_iter(&rtxn, &prefix)? {
            let (_key, record) = entry?;
            if record.tenant_id == tenant_id {
                records.push(record);
            }
        }

        records.sort_by(|a, b| b.lamport_clock.cmp(&a.lamport_clock).then_with(|| a.id.cmp(&b.id)));

        Ok(records)
    }

    /// Retrieves a single `QuantizationStateRecord` strictly scoped to `tenant_id` (IDOR-safe).
    pub fn get_state(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<QuantizationStateRecord, QuantizationError> {
        validate_tenant_id(tenant_id)?;
        validate_record_id(id)?;
        let rtxn = self.env.read_txn()?;
        let key = scoped_key(tenant_id, id);
        match self.states.get(&rtxn, &key)? {
            Some(record) if record.tenant_id == tenant_id => Ok(record),
            _ => Err(QuantizationError::NotFound(id.to_string())),
        }
    }

    /// Retrieves a single `QuantizedVectorRecord` strictly scoped to `tenant_id` (IDOR-safe).
    pub fn get_vector(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<QuantizedVectorRecord, QuantizationError> {
        validate_tenant_id(tenant_id)?;
        validate_record_id(id)?;
        let rtxn = self.env.read_txn()?;
        let key = scoped_key(tenant_id, id);
        match self.vectors.get(&rtxn, &key)? {
            Some(record) if record.tenant_id == tenant_id => Ok(record),
            _ => Err(QuantizationError::NotFound(id.to_string())),
        }
    }

    /// Updates a tenant-scoped `QuantizationStateRecord`, advancing its Lamport clock and
    /// recomputing its SHA-256 `audit_checksum`.
    pub fn update_state(
        &self,
        tenant_id: &str,
        id: &str,
        req: UpdateStateRequest,
    ) -> Result<QuantizationStateRecord, QuantizationError> {
        validate_tenant_id(tenant_id)?;
        validate_record_id(id)?;
        if let Some(ref status) = req.status {
            validate_non_empty("status", status)?;
        }

        let mut wtxn = self.env.write_txn()?;
        let key = scoped_key(tenant_id, id);
        let mut record = match self.states.get(&wtxn, &key)? {
            Some(existing) if existing.tenant_id == tenant_id => existing,
            _ => return Err(QuantizationError::NotFound(id.to_string())),
        };

        if let Some(status) = req.status {
            record.status = status;
        }
        if let Some(mode) = req.mode {
            record.mode = mode;
        }
        if let Some(payload_json) = req.payload_json {
            record.payload_json = payload_json;
        }
        if let Some(degraded) = req.degraded_fallback_used {
            record.degraded_fallback_used = degraded;
        }

        record.lamport_clock =
            self.next_tenant_lamport_clock(&wtxn, tenant_id, req.incoming_lamport_clock)?;
        record.updated_at_epoch = now_epoch_secs();
        record.audit_checksum = compute_audit_checksum(
            &record.tenant_id,
            &record.id,
            &record.status,
            record.lamport_clock,
            record.mode,
            &record.payload_json,
        )?;

        self.states.put(&mut wtxn, &key, &record)?;
        wtxn.commit()?;
        Ok(record)
    }

    /// Deletes a tenant-scoped state record (and any associated quantized vector).
    /// Returns `true` if a record was removed, `false` if not found for `tenant_id`.
    pub fn delete_state(&self, tenant_id: &str, id: &str) -> Result<bool, QuantizationError> {
        validate_tenant_id(tenant_id)?;
        validate_record_id(id)?;

        let mut wtxn = self.env.write_txn()?;
        let key = scoped_key(tenant_id, id);

        let existing = self.states.get(&wtxn, &key)?;
        if let Some(ref state) = existing {
            if state.tenant_id != tenant_id {
                return Err(QuantizationError::TenantIsolationViolation);
            }
            if let Some(ref idem_key) = state.idempotency_key {
                let scoped_idem = scoped_key(tenant_id, idem_key);
                let _ = self.idempotency.delete(&mut wtxn, &scoped_idem)?;
            }
        }

        let deleted_state = self.states.delete(&mut wtxn, &key)?;
        let deleted_vector = self.vectors.delete(&mut wtxn, &key)?;
        wtxn.commit()?;

        Ok(deleted_state || deleted_vector)
    }

    /// Performs conflict-free Lamport clock delta reconciliation (LWW with deterministic
    /// SHA-256 `audit_checksum` tie-breaking) for a tenant-scoped state record.
    pub fn reconcile_delta(
        &self,
        tenant_id: &str,
        mut incoming: QuantizationStateRecord,
    ) -> Result<ReconciliationResult, QuantizationError> {
        validate_tenant_id(tenant_id)?;
        validate_record_id(&incoming.id)?;
        validate_non_empty("status", &incoming.status)?;

        if incoming.tenant_id != tenant_id {
            return Err(QuantizationError::TenantIsolationViolation);
        }

        // Recompute canonical SHA-256 audit checksum to ensure integrity.
        incoming.audit_checksum = compute_audit_checksum(
            &incoming.tenant_id,
            &incoming.id,
            &incoming.status,
            incoming.lamport_clock,
            incoming.mode,
            &incoming.payload_json,
        )?;

        let mut wtxn = self.env.write_txn()?;
        let key = scoped_key(tenant_id, &incoming.id);

        let result = match self.states.get(&wtxn, &key)? {
            None => {
                self.states.put(&mut wtxn, &key, &incoming)?;
                ReconciliationResult {
                    outcome: ReconciliationOutcome::InsertedNew,
                    winning_record: incoming,
                }
            }
            Some(existing) => {
                let incoming_wins = match incoming.lamport_clock.cmp(&existing.lamport_clock) {
                    Ordering::Greater => true,
                    Ordering::Less => false,
                    Ordering::Equal => incoming.audit_checksum > existing.audit_checksum,
                };
                if incoming_wins {
                    self.states.put(&mut wtxn, &key, &incoming)?;
                    ReconciliationResult {
                        outcome: ReconciliationOutcome::AppliedIncoming,
                        winning_record: incoming,
                    }
                } else {
                    ReconciliationResult {
                        outcome: ReconciliationOutcome::KeptExisting,
                        winning_record: existing,
                    }
                }
            }
        };

        wtxn.commit()?;
        Ok(result)
    }

    /// Compacts historical state snapshots for `tenant_id`, retaining only the newest
    /// `retain_latest` records ranked by `lamport_clock` descending.
    pub fn compact_tenant_snapshots(
        &self,
        tenant_id: &str,
        retain_latest: usize,
    ) -> Result<CompactionReport, QuantizationError> {
        validate_tenant_id(tenant_id)?;
        if retain_latest == 0 {
            return Err(QuantizationError::Validation(
                "retain_latest must be at least 1".to_string(),
            ));
        }

        let mut wtxn = self.env.write_txn()?;
        let prefix = tenant_prefix(tenant_id);
        let mut records: Vec<(String, QuantizationStateRecord)> = Vec::new();

        for entry in self.states.prefix_iter(&wtxn, &prefix)? {
            let (key, record) = entry?;
            if record.tenant_id == tenant_id {
                records.push((key.to_string(), record));
            }
        }

        records.sort_by(|a, b| {
            b.1.lamport_clock
                .cmp(&a.1.lamport_clock)
                .then_with(|| b.1.updated_at_epoch.cmp(&a.1.updated_at_epoch))
                .then_with(|| a.1.id.cmp(&b.1.id))
        });

        let highest_lamport_clock = records.first().map(|(_, r)| r.lamport_clock).unwrap_or(0);

        let mut removed_count = 0usize;
        if records.len() > retain_latest {
            for (key, record) in records.iter().skip(retain_latest) {
                if let Some(ref idem_key) = record.idempotency_key {
                    let scoped_idem = scoped_key(tenant_id, idem_key);
                    let _ = self.idempotency.delete(&mut wtxn, &scoped_idem)?;
                }
                if self.states.delete(&mut wtxn, key)? {
                    removed_count += 1;
                }
            }
        }

        let retained_count = records.len().min(retain_latest);
        wtxn.commit()?;

        Ok(CompactionReport {
            tenant_id: tenant_id.to_string(),
            retained_count,
            removed_count,
            highest_lamport_clock,
        })
    }

    fn next_tenant_lamport_clock(
        &self,
        txn: &heed::RoTxn<'_>,
        tenant_id: &str,
        incoming_clock: Option<u64>,
    ) -> Result<u64, QuantizationError> {
        let prefix = tenant_prefix(tenant_id);
        let mut max_clock = incoming_clock.unwrap_or(0);

        for entry in self.states.prefix_iter(txn, &prefix)? {
            let (_key, record) = entry?;
            if record.tenant_id == tenant_id && record.lamport_clock > max_clock {
                max_clock = record.lamport_clock;
            }
        }

        for entry in self.vectors.prefix_iter(txn, &prefix)? {
            let (_key, record) = entry?;
            if record.tenant_id == tenant_id && record.lamport_clock > max_clock {
                max_clock = record.lamport_clock;
            }
        }

        Ok(max_clock.saturating_add(1))
    }
}

/// Computes a deterministic SHA-256 hex audit checksum over canonical state fields.
pub fn compute_audit_checksum(
    tenant_id: &str,
    id: &str,
    status: &str,
    lamport_clock: u64,
    mode: QuantizationMode,
    payload_json: &serde_json::Value,
) -> Result<String, QuantizationError> {
    let payload_str = serde_json::to_string(payload_json)?;
    let mut hasher = Sha256::new();
    hasher.update(tenant_id.as_bytes());
    hasher.update(b"|");
    hasher.update(id.as_bytes());
    hasher.update(b"|");
    hasher.update(status.as_bytes());
    hasher.update(b"|");
    hasher.update(lamport_clock.to_le_bytes());
    hasher.update(b"|");
    hasher.update(mode.as_str().as_bytes());
    hasher.update(b"|");
    hasher.update(payload_str.as_bytes());
    Ok(hex::encode(hasher.finalize()))
}

fn validate_vector(vector: &[f32]) -> Result<(), QuantizationError> {
    if vector.is_empty() {
        return Err(QuantizationError::Validation("vector must not be empty".to_string()));
    }
    if vector.iter().any(|v| !v.is_finite()) {
        return Err(QuantizationError::Validation(
            "vector must contain only finite f32 values".to_string(),
        ));
    }
    Ok(())
}

fn validate_tenant_id(tenant_id: &str) -> Result<(), QuantizationError> {
    if tenant_id.trim().is_empty() || tenant_id.contains(':') {
        return Err(QuantizationError::Validation(
            "tenant_id must be non-empty and must not contain ':'".to_string(),
        ));
    }
    Ok(())
}

fn validate_record_id(id: &str) -> Result<(), QuantizationError> {
    if id.trim().is_empty() || id.contains(':') {
        return Err(QuantizationError::Validation(
            "record id must be non-empty and must not contain ':'".to_string(),
        ));
    }
    Ok(())
}

fn validate_non_empty(field: &str, value: &str) -> Result<(), QuantizationError> {
    if value.trim().is_empty() {
        return Err(QuantizationError::Validation(format!("{field} must not be empty")));
    }
    Ok(())
}

fn tenant_prefix(tenant_id: &str) -> String {
    format!("{tenant_id}:")
}

fn scoped_key(tenant_id: &str, id: &str) -> String {
    format!("{tenant_id}:{id}")
}

fn now_epoch_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tempfile::tempdir;

    fn make_basis_vector(dims: usize, positive_prefix: usize) -> Vec<f32> {
        (0..dims).map(|i| if i < positive_prefix { 1.0 } else { -1.0 }).collect()
    }

    #[test]
    fn test_binary_1bit_packing_compression_and_hamming_ranking() {
        let dir = tempdir().expect("tempdir");
        let store = QuantizationStore::open(dir.path()).expect("open store");

        let v_exact = make_basis_vector(128, 64);
        let v_close = make_basis_vector(128, 60); // differs in 4 bits
        let v_far = make_basis_vector(128, 0); // differs in 64 bits

        let b_exact = BinaryQuantizedVector::encode(&v_exact).expect("encode exact");
        let b_close = BinaryQuantizedVector::encode(&v_close).expect("encode close");
        assert_eq!(b_exact.words.len(), 2);
        assert_eq!(b_exact.compression_ratio(), 32.0);
        assert_eq!(b_exact.storage_compression_ratio(), 32.0);
        assert_eq!(b_exact.hamming_distance(&b_close).expect("hamming"), 4);

        for (id, vec) in [("v-exact", v_exact.clone()), ("v-close", v_close), ("v-far", v_far)] {
            store
                .upsert_quantized_vector(UpsertVectorRequest {
                    id: Some(id.to_string()),
                    tenant_id: "tenant-alpha".to_string(),
                    idempotency_key: None,
                    mode: QuantizationMode::Binary1Bit,
                    vector: vec,
                    metadata: json!({ "label": id }),
                    incoming_lamport_clock: None,
                })
                .expect("upsert binary");
        }

        let res = store
            .search_quantized("tenant-alpha", &v_exact, QuantizationMode::Binary1Bit, 3, false)
            .expect("search binary");

        assert!(!res.degraded_fallback_used);
        assert_eq!(res.hits.len(), 3);
        assert_eq!(res.hits[0].id, "v-exact");
        assert_eq!(res.hits[0].distance, 0.0);
        assert_eq!(res.hits[1].id, "v-close");
        assert_eq!(res.hits[1].distance, 4.0);
        assert_eq!(res.hits[2].id, "v-far");
        assert_eq!(res.hits[2].distance, 64.0);
    }

    #[test]
    fn test_pq8x_compression_ratio_and_nearest_neighbor_accuracy() {
        let dir = tempdir().expect("tempdir");
        let store = QuantizationStore::open(dir.path()).expect("open store");

        let query: Vec<f32> = (0..64).map(|i| (i as f32) * 0.1 - 3.0).collect();
        let near: Vec<f32> = query.iter().map(|v| v + 0.05).collect();
        let mid: Vec<f32> = query.iter().map(|v| v + 0.8).collect();
        let opposite: Vec<f32> = query.iter().map(|v| -v).collect();

        let pq = Pq8xQuantizedVector::encode(&query).expect("encode pq8x");
        assert!(pq.compression_ratio() >= 8.0);
        assert_eq!(pq.codes.len(), 32);
        assert!(pq.asymmetric_cosine_similarity(&query).expect("cos") > 0.99);

        for (id, vec) in [("near", near), ("mid", mid), ("opposite", opposite)] {
            let up = store
                .upsert_quantized_vector(UpsertVectorRequest {
                    id: Some(id.to_string()),
                    tenant_id: "tenant-pq".to_string(),
                    idempotency_key: None,
                    mode: QuantizationMode::Pq8x,
                    vector: vec,
                    metadata: json!({ "group": id }),
                    incoming_lamport_clock: None,
                })
                .expect("upsert pq8x");
            assert!(up.vector_record.compression_ratio >= 8.0);
        }

        let res = store
            .search_quantized("tenant-pq", &query, QuantizationMode::Pq8x, 3, false)
            .expect("search pq8x");

        assert_eq!(res.hits.len(), 3);
        assert_eq!(res.hits[0].id, "near");
        assert_eq!(res.hits[1].id, "mid");
        assert_eq!(res.hits[2].id, "opposite");
        assert!(res.hits[0].distance < res.hits[1].distance);
        assert!(res.hits[1].distance < res.hits[2].distance);
        assert!(res.hits[0].similarity_score > res.hits[2].similarity_score);
    }

    #[test]
    fn test_pq8x_constant_and_odd_dimension_vectors() {
        let constant = vec![2.5f32; 16];
        let pq_const = Pq8xQuantizedVector::encode(&constant).expect("encode constant");
        assert_eq!(pq_const.compression_ratio(), 8.0);
        let recon = pq_const.reconstruct();
        assert_eq!(recon.len(), 16);
        assert!(recon.iter().all(|v| (*v - 2.5).abs() < 1e-5));

        let odd = vec![0.0, 1.0, 2.0, 3.0, 4.0];
        let pq_odd = Pq8xQuantizedVector::encode(&odd).expect("encode odd");
        assert_eq!(pq_odd.subspaces, 3);
        assert_eq!(pq_odd.reconstruct().len(), 5);
        assert!(pq_odd.asymmetric_l2_distance(&odd).expect("l2") < 0.5);
    }

    #[test]
    fn test_lmdb_persistence_across_reopen() {
        let dir = tempdir().expect("tempdir");
        let vec_data = vec![0.25, -0.5, 0.75, -1.0, 1.25, -1.5, 1.75, -2.0];

        {
            let store = QuantizationStore::open(dir.path()).expect("open 1");
            let up = store
                .upsert_quantized_vector(UpsertVectorRequest {
                    id: Some("persist-1".to_string()),
                    tenant_id: "tenant-persist".to_string(),
                    idempotency_key: Some("idem-persist-1".to_string()),
                    mode: QuantizationMode::Pq8x,
                    vector: vec_data.clone(),
                    metadata: json!({ "source": "lmdb-test" }),
                    incoming_lamport_clock: None,
                })
                .expect("upsert");
            assert!(!up.deduplicated);
        }

        let reopened = QuantizationStore::open(dir.path()).expect("open 2");
        let state =
            reopened.get_state("tenant-persist", "persist-1").expect("get state after reopen");
        let vector =
            reopened.get_vector("tenant-persist", "persist-1").expect("get vector after reopen");

        assert_eq!(state.id, "persist-1");
        assert_eq!(state.audit_checksum.len(), 64);
        assert_eq!(vector.dimensions, 8);

        let search = reopened
            .search_quantized("tenant-persist", &vec_data, QuantizationMode::Pq8x, 1, false)
            .expect("search after reopen");
        assert_eq!(search.hits.len(), 1);
        assert_eq!(search.hits[0].id, "persist-1");
    }

    #[test]
    fn test_idempotency_key_deduplication_for_vectors_and_states() {
        let dir = tempdir().expect("tempdir");
        let store = QuantizationStore::open(dir.path()).expect("open store");

        let first = store
            .upsert_quantized_vector(UpsertVectorRequest {
                id: None,
                tenant_id: "tenant-idem".to_string(),
                idempotency_key: Some("req-key-001".to_string()),
                mode: QuantizationMode::Binary1Bit,
                vector: vec![1.0, -1.0, 1.0, -1.0],
                metadata: json!({ "attempt": 1 }),
                incoming_lamport_clock: None,
            })
            .expect("first upsert");
        assert!(!first.deduplicated);

        let duplicate = store
            .upsert_quantized_vector(UpsertVectorRequest {
                id: None,
                tenant_id: "tenant-idem".to_string(),
                idempotency_key: Some("req-key-001".to_string()),
                mode: QuantizationMode::Binary1Bit,
                vector: vec![-1.0, 1.0, -1.0, 1.0],
                metadata: json!({ "attempt": 2 }),
                incoming_lamport_clock: None,
            })
            .expect("duplicate upsert");
        assert!(duplicate.deduplicated);
        assert_eq!(duplicate.state_record.id, first.state_record.id);
        assert_eq!(duplicate.state_record.lamport_clock, first.state_record.lamport_clock);

        let (s1, d1) = store
            .create_state(CreateStateRequest {
                id: None,
                tenant_id: "tenant-idem".to_string(),
                idempotency_key: Some("state-key-99".to_string()),
                status: "ready".to_string(),
                mode: QuantizationMode::Pq8x,
                payload_json: json!({ "v": 1 }),
                degraded_fallback_used: false,
                incoming_lamport_clock: None,
            })
            .expect("create state 1");
        let (s2, d2) = store
            .create_state(CreateStateRequest {
                id: None,
                tenant_id: "tenant-idem".to_string(),
                idempotency_key: Some("state-key-99".to_string()),
                status: "different".to_string(),
                mode: QuantizationMode::Pq8x,
                payload_json: json!({ "v": 2 }),
                degraded_fallback_used: true,
                incoming_lamport_clock: None,
            })
            .expect("create state 2");
        assert!(!d1);
        assert!(d2);
        assert_eq!(s1.id, s2.id);
        assert_eq!(s2.status, "ready");
    }

    #[test]
    fn test_cross_tenant_idor_isolation() {
        let dir = tempdir().expect("tempdir");
        let store = QuantizationStore::open(dir.path()).expect("open store");

        store
            .upsert_quantized_vector(UpsertVectorRequest {
                id: Some("secret-vec".to_string()),
                tenant_id: "tenant-a".to_string(),
                idempotency_key: Some("shared-idem".to_string()),
                mode: QuantizationMode::Binary1Bit,
                vector: vec![1.0, 1.0, 1.0, 1.0],
                metadata: json!({ "secret": true }),
                incoming_lamport_clock: None,
            })
            .expect("upsert tenant-a");

        // Tenant B cannot read, update, delete, or search Tenant A's records.
        assert!(matches!(
            store.get_state("tenant-b", "secret-vec"),
            Err(QuantizationError::NotFound(_))
        ));
        assert!(matches!(
            store.get_vector("tenant-b", "secret-vec"),
            Err(QuantizationError::NotFound(_))
        ));
        assert!(matches!(
            store.update_state(
                "tenant-b",
                "secret-vec",
                UpdateStateRequest {
                    status: Some("pwned".to_string()),
                    mode: None,
                    payload_json: None,
                    degraded_fallback_used: None,
                    incoming_lamport_clock: None,
                }
            ),
            Err(QuantizationError::NotFound(_))
        ));
        assert!(!store.delete_state("tenant-b", "secret-vec").expect("delete b"));

        let search_b = store
            .search_quantized(
                "tenant-b",
                &[1.0, 1.0, 1.0, 1.0],
                QuantizationMode::Binary1Bit,
                5,
                false,
            )
            .expect("search b");
        assert!(search_b.hits.is_empty());

        // Tenant A's record remains intact.
        let still_there = store.get_state("tenant-a", "secret-vec").expect("still there");
        assert_eq!(still_there.tenant_id, "tenant-a");

        // Reconciling a mismatched tenant payload is rejected.
        assert!(matches!(
            store.reconcile_delta("tenant-b", still_there),
            Err(QuantizationError::TenantIsolationViolation)
        ));
    }

    #[test]
    fn test_lamport_clock_monotonic_ordering_and_delta_reconciliation() {
        let dir = tempdir().expect("tempdir");
        let store = QuantizationStore::open(dir.path()).expect("open store");

        let (r1, _) = store
            .create_state(CreateStateRequest {
                id: Some("rec-1".to_string()),
                tenant_id: "tenant-clock".to_string(),
                idempotency_key: None,
                status: "v1".to_string(),
                mode: QuantizationMode::Pq8x,
                payload_json: json!({ "step": 1 }),
                degraded_fallback_used: false,
                incoming_lamport_clock: None,
            })
            .expect("create r1");
        let (r2, _) = store
            .create_state(CreateStateRequest {
                id: Some("rec-2".to_string()),
                tenant_id: "tenant-clock".to_string(),
                idempotency_key: None,
                status: "v2".to_string(),
                mode: QuantizationMode::Pq8x,
                payload_json: json!({ "step": 2 }),
                degraded_fallback_used: false,
                incoming_lamport_clock: Some(10),
            })
            .expect("create r2");

        assert_eq!(r1.lamport_clock, 1);
        assert_eq!(r2.lamport_clock, 11);

        // Stale incoming delta (lower Lamport clock) must be ignored.
        let mut stale = r2.clone();
        stale.lamport_clock = 5;
        stale.status = "stale".to_string();
        let res_stale = store.reconcile_delta("tenant-clock", stale).expect("reconcile stale");
        assert_eq!(res_stale.outcome, ReconciliationOutcome::KeptExisting);
        assert_eq!(res_stale.winning_record.status, "v2");

        // Newer incoming delta (higher Lamport clock) must win.
        let mut newer = r2.clone();
        newer.lamport_clock = 25;
        newer.status = "reconciled-v3".to_string();
        let res_new = store.reconcile_delta("tenant-clock", newer).expect("reconcile newer");
        assert_eq!(res_new.outcome, ReconciliationOutcome::AppliedIncoming);
        assert_eq!(res_new.winning_record.lamport_clock, 25);
        assert_eq!(res_new.winning_record.status, "reconciled-v3");
    }

    #[test]
    fn test_snapshot_compaction_retains_latest_lamport_records() {
        let dir = tempdir().expect("tempdir");
        let store = QuantizationStore::open(dir.path()).expect("open store");

        for i in 1..=5 {
            store
                .create_state(CreateStateRequest {
                    id: Some(format!("snap-{i}")),
                    tenant_id: "tenant-compact".to_string(),
                    idempotency_key: None,
                    status: format!("s{i}"),
                    mode: QuantizationMode::Binary1Bit,
                    payload_json: json!({ "seq": i }),
                    degraded_fallback_used: false,
                    incoming_lamport_clock: None,
                })
                .expect("create snap");
        }

        let report = store.compact_tenant_snapshots("tenant-compact", 2).expect("compact");
        assert_eq!(report.retained_count, 2);
        assert_eq!(report.removed_count, 3);
        assert_eq!(report.highest_lamport_clock, 5);

        let remaining = store.list_states("tenant-compact").expect("list");
        assert_eq!(remaining.len(), 2);
        assert_eq!(remaining[0].id, "snap-5");
        assert_eq!(remaining[1].id, "snap-4");

        // Zero retain_latest is rejected.
        assert!(matches!(
            store.compact_tenant_snapshots("tenant-compact", 0),
            Err(QuantizationError::Validation(_))
        ));
    }

    #[test]
    fn test_state_crud_lifecycle_and_sha256_audit_checksum() {
        let dir = tempdir().expect("tempdir");
        let store = QuantizationStore::open(dir.path()).expect("open store");

        let (created, dedup) = store
            .create_state(CreateStateRequest {
                id: Some("crud-1".to_string()),
                tenant_id: "tenant-crud".to_string(),
                idempotency_key: None,
                status: "active".to_string(),
                mode: QuantizationMode::Pq8x,
                payload_json: json!({ "k": "v1" }),
                degraded_fallback_used: false,
                incoming_lamport_clock: None,
            })
            .expect("create");
        assert!(!dedup);
        assert_eq!(created.audit_checksum.len(), 64);

        let updated = store
            .update_state(
                "tenant-crud",
                "crud-1",
                UpdateStateRequest {
                    status: Some("compacted".to_string()),
                    mode: None,
                    payload_json: Some(json!({ "k": "v2" })),
                    degraded_fallback_used: Some(true),
                    incoming_lamport_clock: None,
                },
            )
            .expect("update");
        assert_eq!(updated.status, "compacted");
        assert!(updated.degraded_fallback_used);
        assert!(updated.lamport_clock > created.lamport_clock);
        assert_ne!(updated.audit_checksum, created.audit_checksum);

        let expected_checksum = compute_audit_checksum(
            &updated.tenant_id,
            &updated.id,
            &updated.status,
            updated.lamport_clock,
            updated.mode,
            &updated.payload_json,
        )
        .expect("checksum");
        assert_eq!(updated.audit_checksum, expected_checksum);

        assert!(store.delete_state("tenant-crud", "crud-1").expect("delete"));
        assert!(!store.delete_state("tenant-crud", "crud-1").expect("delete again"));
        assert!(store.list_states("tenant-crud").expect("list").is_empty());
    }

    #[test]
    fn test_validation_rejects_empty_non_finite_and_invalid_tenant() {
        let dir = tempdir().expect("tempdir");
        let store = QuantizationStore::open(dir.path()).expect("open store");

        assert!(matches!(
            BinaryQuantizedVector::encode(&[]),
            Err(QuantizationError::Validation(_))
        ));
        assert!(matches!(
            Pq8xQuantizedVector::encode(&[1.0, f32::NAN, 2.0]),
            Err(QuantizationError::Validation(_))
        ));
        assert!(matches!(
            Pq8xQuantizedVector::encode(&[f32::INFINITY, 1.0]),
            Err(QuantizationError::Validation(_))
        ));

        let bad_tenant = store.upsert_quantized_vector(UpsertVectorRequest {
            id: None,
            tenant_id: "bad:tenant".to_string(),
            idempotency_key: None,
            mode: QuantizationMode::Binary1Bit,
            vector: vec![1.0, -1.0],
            metadata: json!({}),
            incoming_lamport_clock: None,
        });
        assert!(matches!(bad_tenant, Err(QuantizationError::Validation(_))));
    }

    #[test]
    fn test_search_rejects_dimension_mismatch_and_zero_top_k() {
        let dir = tempdir().expect("tempdir");
        let store = QuantizationStore::open(dir.path()).expect("open store");

        store
            .upsert_quantized_vector(UpsertVectorRequest {
                id: Some("dim-8".to_string()),
                tenant_id: "tenant-dim".to_string(),
                idempotency_key: None,
                mode: QuantizationMode::Pq8x,
                vector: vec![1.0; 8],
                metadata: json!({}),
                incoming_lamport_clock: None,
            })
            .expect("upsert 8d");

        assert!(matches!(
            store.search_quantized("tenant-dim", &[1.0; 4], QuantizationMode::Pq8x, 1, false),
            Err(QuantizationError::DimensionMismatch { expected: 8, actual: 4 })
        ));

        assert!(matches!(
            store.search_quantized("tenant-dim", &[1.0; 8], QuantizationMode::Pq8x, 0, false),
            Err(QuantizationError::Validation(_))
        ));
    }

    #[test]
    fn test_search_deterministic_ses2_degraded_fallback() {
        let dir = tempdir().expect("tempdir");
        let store = QuantizationStore::open(dir.path()).expect("open store");

        let q = vec![1.0, 2.0, -1.0, -2.0, 0.5, 1.5, -0.5, -1.5];
        let close = vec![1.1, 1.9, -1.1, -1.9, 0.6, 1.4, -0.6, -1.4];
        let far = vec![-1.0, -2.0, 1.0, 2.0, -0.5, -1.5, 0.5, 1.5];

        for (id, vec) in [("close", close), ("far", far)] {
            store
                .upsert_quantized_vector(UpsertVectorRequest {
                    id: Some(id.to_string()),
                    tenant_id: "tenant-ses2".to_string(),
                    idempotency_key: None,
                    mode: QuantizationMode::Pq8x,
                    vector: vec,
                    metadata: json!({ "id": id }),
                    incoming_lamport_clock: None,
                })
                .expect("upsert");
        }

        let res1 = store
            .search_quantized("tenant-ses2", &q, QuantizationMode::Pq8x, 2, true)
            .expect("fallback search 1");
        let res2 = store
            .search_quantized("tenant-ses2", &q, QuantizationMode::Pq8x, 2, true)
            .expect("fallback search 2");

        assert!(res1.degraded_fallback_used);
        assert!(res1.fallback_reason.as_deref().unwrap_or("").contains("[SES-2]"));
        assert_eq!(res1.hits, res2.hits);
        assert_eq!(res1.hits[0].id, "close");
        assert_eq!(res1.hits[1].id, "far");
    }
}
