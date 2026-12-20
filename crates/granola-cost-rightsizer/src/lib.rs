//! R24-F75: Automated Index Cost & Memory Right-Sizer.
//!
//! ACID LMDB-backed store for tenant-scoped index cost profiles, deterministic
//! quantization tier sizing (FP32 / SQ8 / BQ Disk-Tiered) with p99 latency
//! headroom guard, optimistic concurrency control, idempotency keys,
//! per-tenant degraded-mode gating, and immutable CloudEvents 1.0 audit logs.

use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use heed::{types::Str, CommitOrAbort, Database, Env, EnvOpenOptions, WithoutTls};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub const FEATURE_ID: &str = "R24-F75";
pub const SCHEMA_VERSION: &str = "v1";
pub const EVENT_SOURCE: &str = "granola://cost-rightsizer/r24-f75";

const DB_PROFILES: &str = "granola_cost_rightsizer_f75_profiles_v1";
const DB_IDEMPOTENCY: &str = "granola_cost_rightsizer_f75_idempotency_v1";
const DB_DEGRADED: &str = "granola_cost_rightsizer_f75_degraded_v1";
const DB_EVENTS: &str = "granola_cost_rightsizer_f75_events_v1";
const DB_META: &str = "granola_cost_rightsizer_f75_meta_v1";

const META_SCHEMA_VERSION_KEY: &str = "schema_version";
const BYTES_PER_GB: f64 = 1_073_741_824.0;
const MIN_RECOMMENDED_RAM_GB: f64 = 0.5;

const FP32_BYTES_PER_DIM: f64 = 4.0;
const FP32_OVERHEAD_FACTOR: f64 = 1.35;
const FP32_LATENCY_MULTIPLIER: f64 = 1.0;

const SQ8_BYTES_PER_DIM: f64 = 1.0;
const SQ8_OVERHEAD_FACTOR: f64 = 1.25;
const SQ8_LATENCY_MULTIPLIER: f64 = 1.12;

const BQ_BYTES_PER_DIM: f64 = 1.0 / 8.0;
const BQ_OVERHEAD_FACTOR: f64 = 1.30;
const BQ_LATENCY_MULTIPLIER: f64 = 1.38;

#[derive(Debug, Error)]
pub enum RightsizerError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("version conflict: expected {expected}, actual {actual}")]
    VersionConflict { expected: u64, actual: u64 },
    #[error("degraded mode active: {0}")]
    DegradedMode(String),
    #[error("storage error: {0}")]
    Storage(String),
    #[error("serialization error: {0}")]
    Serialization(String),
}

impl From<heed::Error> for RightsizerError {
    fn from(err: heed::Error) -> Self {
        Self::Storage(err.to_string())
    }
}

impl From<serde_json::Error> for RightsizerError {
    fn from(err: serde_json::Error) -> Self {
        Self::Serialization(err.to_string())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuantizationTier {
    Fp32,
    Sq8,
    BqDiskTiered,
}

impl QuantizationTier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Fp32 => "fp32",
            Self::Sq8 => "sq8",
            Self::BqDiskTiered => "bq_disk_tiered",
        }
    }

    pub fn latency_multiplier(self) -> f64 {
        match self {
            Self::Fp32 => FP32_LATENCY_MULTIPLIER,
            Self::Sq8 => SQ8_LATENCY_MULTIPLIER,
            Self::BqDiskTiered => BQ_LATENCY_MULTIPLIER,
        }
    }

    pub fn required_ram_gb(self, vector_count: u64, dimensions: u32, headroom_pct: f64) -> f64 {
        let count = vector_count as f64;
        let dims = dimensions as f64;
        let raw_bytes = match self {
            Self::Fp32 => count * dims * FP32_BYTES_PER_DIM * FP32_OVERHEAD_FACTOR,
            Self::Sq8 => count * dims * SQ8_BYTES_PER_DIM * SQ8_OVERHEAD_FACTOR,
            Self::BqDiskTiered => count * dims * BQ_BYTES_PER_DIM * BQ_OVERHEAD_FACTOR,
        };
        let with_headroom = (raw_bytes / BYTES_PER_GB) * (1.0 + headroom_pct / 100.0);
        with_headroom.max(MIN_RECOMMENDED_RAM_GB)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct IndexCostProfile {
    pub id: String,
    pub tenant_id: String,
    pub index_name: String,
    pub vector_count: u64,
    pub dimensions: u32,
    pub current_ram_gb: f64,
    pub ram_cost_per_gb_month_usd: f64,
    pub current_tier: QuantizationTier,
    pub current_p99_ms: f64,
    pub max_p99_ms: f64,
    pub headroom_pct: f64,
    pub version: u64,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateCostProfileRequest {
    pub index_name: String,
    pub vector_count: u64,
    pub dimensions: u32,
    pub current_ram_gb: f64,
    pub ram_cost_per_gb_month_usd: f64,
    pub current_tier: QuantizationTier,
    pub current_p99_ms: f64,
    pub max_p99_ms: f64,
    pub headroom_pct: f64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpdateCostProfileRequest {
    pub expected_version: u64,
    pub index_name: Option<String>,
    pub vector_count: Option<u64>,
    pub dimensions: Option<u32>,
    pub current_ram_gb: Option<f64>,
    pub ram_cost_per_gb_month_usd: Option<f64>,
    pub current_tier: Option<QuantizationTier>,
    pub current_p99_ms: Option<f64>,
    pub max_p99_ms: Option<f64>,
    pub headroom_pct: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RightsizingRecommendation {
    pub profile_id: String,
    pub index_name: String,
    pub recommended_tier: QuantizationTier,
    pub recommended_ram_gb: f64,
    pub projected_p99_ms: f64,
    pub headroom_guard_triggered: bool,
    pub current_monthly_usd: f64,
    pub recommended_monthly_usd: f64,
    pub monthly_savings_usd: f64,
    pub savings_pct: f64,
    pub rationale: String,
    pub report_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CloudEventRecord {
    pub specversion: String,
    pub id: String,
    pub source: String,
    #[serde(rename = "type")]
    pub event_type: String,
    pub subject: String,
    pub tenant_id: String,
    pub time_ms: u64,
    pub data: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct IdempotencyRecord {
    profile_id: String,
    request_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DegradedStateRecord {
    tenant_id: String,
    enabled: bool,
    updated_at_ms: u64,
}

pub struct CostRightsizerStore {
    env: Env<WithoutTls>,
    profiles: Database<'static, Str, Str>,
    idempotency: Database<'static, Str, Str>,
    degraded: Database<'static, Str, Str>,
    events: Database<'static, Str, Str>,
    meta: Database<'static, Str, Str>,
}

impl CostRightsizerStore {
    pub fn open(path: &Path) -> Result<Self, RightsizerError> {
        fs::create_dir_all(path).map_err(|e| RightsizerError::Storage(e.to_string()))?;

        let env = unsafe {
            EnvOpenOptions::new()
                .read_txn_without_tls()
                .map_size(64 * 1024 * 1024)
                .max_dbs(8)
                .open(path)?
        };

        let wtxn = env.write_txn()?;
        let CommitOrAbort::Commit((profiles, idempotency, degraded, events, meta)) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, heed::Error> {
                let profiles = dbo.create_database::<Str, Str>(wtxn, Some(DB_PROFILES))?;
                let idempotency = dbo.create_database::<Str, Str>(wtxn, Some(DB_IDEMPOTENCY))?;
                let degraded = dbo.create_database::<Str, Str>(wtxn, Some(DB_DEGRADED))?;
                let events = dbo.create_database::<Str, Str>(wtxn, Some(DB_EVENTS))?;
                let meta = dbo.create_database::<Str, Str>(wtxn, Some(DB_META))?;
                meta.put(wtxn, META_SCHEMA_VERSION_KEY, SCHEMA_VERSION)?;
                Ok(CommitOrAbort::<_, ()>::Commit((profiles, idempotency, degraded, events, meta)))
            })
            .map_err(|e| RightsizerError::Storage(format!("lmdb init failed: {e:?}")))?
        else {
            return Err(RightsizerError::Storage("aborted lmdb initialization".to_string()));
        };

        Ok(Self { env, profiles, idempotency, degraded, events, meta })
    }

    pub fn schema_version(&self) -> Result<String, RightsizerError> {
        let rtxn = self.env.read_txn()?;
        let version = self.meta.get(&rtxn, META_SCHEMA_VERSION_KEY)?.ok_or_else(|| {
            RightsizerError::Storage("missing schema_version metadata".to_string())
        })?;
        Ok(version.to_string())
    }

    pub fn create_profile(
        &self,
        tenant_id: &str,
        actor: &str,
        idempotency_key: Option<&str>,
        req: CreateCostProfileRequest,
    ) -> Result<(IndexCostProfile, bool), RightsizerError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(actor, "actor")?;

        let index_name = req.index_name.trim().to_string();
        validate_non_empty(&index_name, "index_name")?;
        validate_profile_fields(
            req.vector_count,
            req.dimensions,
            req.current_ram_gb,
            req.ram_cost_per_gb_month_usd,
            req.current_p99_ms,
            req.max_p99_ms,
            req.headroom_pct,
        )?;

        let clean_idemp = idempotency_key.map(str::trim).filter(|s| !s.is_empty());
        let request_hash = compute_sha256_json(&serde_json::json!({
            "index_name": index_name,
            "vector_count": req.vector_count,
            "dimensions": req.dimensions,
            "current_ram_gb": f64_bits(req.current_ram_gb),
            "ram_cost_per_gb_month_usd": f64_bits(req.ram_cost_per_gb_month_usd),
            "current_tier": req.current_tier,
            "current_p99_ms": f64_bits(req.current_p99_ms),
            "max_p99_ms": f64_bits(req.max_p99_ms),
            "headroom_pct": f64_bits(req.headroom_pct),
        }))?;

        let mut wtxn = self.env.write_txn()?;

        if let Some(idem_key) = clean_idemp {
            let db_key = tenant_key(tenant_id, idem_key);
            if let Some(existing_raw) = self.idempotency.get(&wtxn, &db_key)? {
                let record: IdempotencyRecord = serde_json::from_str(existing_raw)?;
                if record.request_hash != request_hash {
                    return Err(RightsizerError::Validation(
                        "idempotency key reused with a different request payload".to_string(),
                    ));
                }
                let profile_key = tenant_key(tenant_id, &record.profile_id);
                if let Some(profile_raw) = self.profiles.get(&wtxn, &profile_key)? {
                    let profile: IndexCostProfile = serde_json::from_str(profile_raw)?;
                    return Ok((profile, true));
                }
                return Err(RightsizerError::NotFound(format!(
                    "idempotent cost profile {}",
                    record.profile_id
                )));
            }
        }

        let now = now_ms();
        let id = format!("crp_{}", Uuid::new_v4().simple());
        let profile = IndexCostProfile {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            index_name,
            vector_count: req.vector_count,
            dimensions: req.dimensions,
            current_ram_gb: req.current_ram_gb,
            ram_cost_per_gb_month_usd: req.ram_cost_per_gb_month_usd,
            current_tier: req.current_tier,
            current_p99_ms: req.current_p99_ms,
            max_p99_ms: req.max_p99_ms,
            headroom_pct: req.headroom_pct,
            version: 1,
            created_at_ms: now,
            updated_at_ms: now,
        };

        let profile_key = tenant_key(tenant_id, &id);
        let profile_json = serde_json::to_string(&profile)?;
        self.profiles.put(&mut wtxn, &profile_key, &profile_json)?;

        if let Some(idem_key) = clean_idemp {
            let db_key = tenant_key(tenant_id, idem_key);
            let record = IdempotencyRecord { profile_id: id.clone(), request_hash };
            let record_json = serde_json::to_string(&record)?;
            self.idempotency.put(&mut wtxn, &db_key, &record_json)?;
        }

        self.append_event(
            &mut wtxn,
            tenant_id,
            "cost_rightsizer.profile.created",
            &id,
            serde_json::json!({
                "actor": actor,
                "profile_id": id,
                "index_name": profile.index_name,
                "vector_count": profile.vector_count,
                "dimensions": profile.dimensions,
                "current_tier": profile.current_tier,
                "version": profile.version,
            }),
        )?;

        wtxn.commit()?;
        Ok((profile, false))
    }

    pub fn list_profiles(&self, tenant_id: &str) -> Result<Vec<IndexCostProfile>, RightsizerError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        let rtxn = self.env.read_txn()?;
        let prefix = tenant_prefix(tenant_id);
        let mut out = Vec::new();
        for item in self.profiles.prefix_iter(&rtxn, &prefix)? {
            let (_key, val) = item?;
            let profile: IndexCostProfile = serde_json::from_str(val)?;
            out.push(profile);
        }
        out.sort_by(|a, b| a.created_at_ms.cmp(&b.created_at_ms).then_with(|| a.id.cmp(&b.id)));
        Ok(out)
    }

    pub fn get_profile(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<IndexCostProfile, RightsizerError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(id, "id")?;
        let rtxn = self.env.read_txn()?;
        let key = tenant_key(tenant_id, id);
        let raw = self
            .profiles
            .get(&rtxn, &key)?
            .ok_or_else(|| RightsizerError::NotFound(format!("cost profile {id}")))?;
        Ok(serde_json::from_str(raw)?)
    }

    pub fn update_profile(
        &self,
        tenant_id: &str,
        actor: &str,
        id: &str,
        req: UpdateCostProfileRequest,
    ) -> Result<IndexCostProfile, RightsizerError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(actor, "actor")?;
        validate_non_empty(id, "id")?;

        let mut wtxn = self.env.write_txn()?;
        let key = tenant_key(tenant_id, id);
        let raw = self
            .profiles
            .get(&wtxn, &key)?
            .ok_or_else(|| RightsizerError::NotFound(format!("cost profile {id}")))?;
        let mut profile: IndexCostProfile = serde_json::from_str(raw)?;

        if profile.version != req.expected_version {
            return Err(RightsizerError::VersionConflict {
                expected: req.expected_version,
                actual: profile.version,
            });
        }

        if let Some(index_name) = req.index_name {
            let trimmed = index_name.trim().to_string();
            validate_non_empty(&trimmed, "index_name")?;
            profile.index_name = trimmed;
        }
        if let Some(vector_count) = req.vector_count {
            profile.vector_count = vector_count;
        }
        if let Some(dimensions) = req.dimensions {
            profile.dimensions = dimensions;
        }
        if let Some(current_ram_gb) = req.current_ram_gb {
            profile.current_ram_gb = current_ram_gb;
        }
        if let Some(ram_cost_per_gb_month_usd) = req.ram_cost_per_gb_month_usd {
            profile.ram_cost_per_gb_month_usd = ram_cost_per_gb_month_usd;
        }
        if let Some(current_tier) = req.current_tier {
            profile.current_tier = current_tier;
        }
        if let Some(current_p99_ms) = req.current_p99_ms {
            profile.current_p99_ms = current_p99_ms;
        }
        if let Some(max_p99_ms) = req.max_p99_ms {
            profile.max_p99_ms = max_p99_ms;
        }
        if let Some(headroom_pct) = req.headroom_pct {
            profile.headroom_pct = headroom_pct;
        }

        validate_profile_fields(
            profile.vector_count,
            profile.dimensions,
            profile.current_ram_gb,
            profile.ram_cost_per_gb_month_usd,
            profile.current_p99_ms,
            profile.max_p99_ms,
            profile.headroom_pct,
        )?;

        profile.version += 1;
        profile.updated_at_ms = now_ms();

        let profile_json = serde_json::to_string(&profile)?;
        self.profiles.put(&mut wtxn, &key, &profile_json)?;

        self.append_event(
            &mut wtxn,
            tenant_id,
            "cost_rightsizer.profile.updated",
            id,
            serde_json::json!({
                "actor": actor,
                "profile_id": id,
                "index_name": profile.index_name,
                "current_tier": profile.current_tier,
                "version": profile.version,
            }),
        )?;

        wtxn.commit()?;
        Ok(profile)
    }

    pub fn delete_profile(
        &self,
        tenant_id: &str,
        actor: &str,
        id: &str,
    ) -> Result<bool, RightsizerError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(actor, "actor")?;
        validate_non_empty(id, "id")?;

        let mut wtxn = self.env.write_txn()?;
        let key = tenant_key(tenant_id, id);
        let existed = self.profiles.delete(&mut wtxn, &key)?;
        if !existed {
            return Ok(false);
        }

        // Cascade delete any idempotency records pointing to this profile in the same tenant.
        let prefix = tenant_prefix(tenant_id);
        let mut stale_keys = Vec::new();
        for item in self.idempotency.prefix_iter(&wtxn, &prefix)? {
            let (k, v) = item?;
            let record: IdempotencyRecord = serde_json::from_str(v)?;
            if record.profile_id == id {
                stale_keys.push(k.to_string());
            }
        }
        for stale_key in &stale_keys {
            self.idempotency.delete(&mut wtxn, stale_key)?;
        }

        self.append_event(
            &mut wtxn,
            tenant_id,
            "cost_rightsizer.profile.deleted",
            id,
            serde_json::json!({
                "actor": actor,
                "profile_id": id,
                "cascaded_idempotency_keys": stale_keys.len(),
            }),
        )?;

        wtxn.commit()?;
        Ok(true)
    }

    pub fn recommend(
        &self,
        tenant_id: &str,
        actor: &str,
        id: &str,
    ) -> Result<RightsizingRecommendation, RightsizerError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(actor, "actor")?;
        validate_non_empty(id, "id")?;

        let mut wtxn = self.env.write_txn()?;
        if self.is_degraded_in_txn(&wtxn, tenant_id)? {
            return Err(RightsizerError::DegradedMode(format!(
                "cost right-sizing recommendations are paused for tenant {tenant_id}"
            )));
        }

        let key = tenant_key(tenant_id, id);
        let raw = self
            .profiles
            .get(&wtxn, &key)?
            .ok_or_else(|| RightsizerError::NotFound(format!("cost profile {id}")))?;
        let profile: IndexCostProfile = serde_json::from_str(raw)?;

        let recommendation = compute_recommendation(&profile)?;

        self.append_event(
            &mut wtxn,
            tenant_id,
            "cost_rightsizer.recommendation.generated",
            id,
            serde_json::json!({
                "actor": actor,
                "profile_id": id,
                "recommended_tier": recommendation.recommended_tier,
                "recommended_ram_gb": recommendation.recommended_ram_gb,
                "projected_p99_ms": recommendation.projected_p99_ms,
                "headroom_guard_triggered": recommendation.headroom_guard_triggered,
                "monthly_savings_usd": recommendation.monthly_savings_usd,
                "report_sha256": recommendation.report_sha256,
            }),
        )?;

        wtxn.commit()?;
        Ok(recommendation)
    }

    pub fn set_degraded_mode(
        &self,
        tenant_id: &str,
        actor: &str,
        enabled: bool,
    ) -> Result<bool, RightsizerError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(actor, "actor")?;

        let mut wtxn = self.env.write_txn()?;
        let state = DegradedStateRecord {
            tenant_id: tenant_id.to_string(),
            enabled,
            updated_at_ms: now_ms(),
        };
        let key = tenant_key(tenant_id, "state");
        let val = serde_json::to_string(&state)?;
        self.degraded.put(&mut wtxn, &key, &val)?;

        self.append_event(
            &mut wtxn,
            tenant_id,
            "cost_rightsizer.degraded_mode.updated",
            tenant_id,
            serde_json::json!({
                "actor": actor,
                "enabled": enabled,
            }),
        )?;

        wtxn.commit()?;
        Ok(enabled)
    }

    pub fn is_degraded(&self, tenant_id: &str) -> Result<bool, RightsizerError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        let rtxn = self.env.read_txn()?;
        self.is_degraded_in_txn(&rtxn, tenant_id)
    }

    pub fn list_events(&self, tenant_id: &str) -> Result<Vec<CloudEventRecord>, RightsizerError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        let rtxn = self.env.read_txn()?;
        let prefix = tenant_prefix(tenant_id);
        let mut out = Vec::new();
        for item in self.events.prefix_iter(&rtxn, &prefix)? {
            let (_key, val) = item?;
            let event: CloudEventRecord = serde_json::from_str(val)?;
            out.push(event);
        }
        out.sort_by(|a, b| a.time_ms.cmp(&b.time_ms).then_with(|| a.id.cmp(&b.id)));
        Ok(out)
    }

    fn is_degraded_in_txn(
        &self,
        txn: &heed::RoTxn<'_>,
        tenant_id: &str,
    ) -> Result<bool, RightsizerError> {
        let key = tenant_key(tenant_id, "state");
        match self.degraded.get(txn, &key)? {
            Some(raw) => {
                let state: DegradedStateRecord = serde_json::from_str(raw)?;
                Ok(state.enabled)
            }
            None => Ok(false),
        }
    }

    fn append_event(
        &self,
        wtxn: &mut heed::RwTxn<'_>,
        tenant_id: &str,
        event_type: &str,
        subject: &str,
        data: serde_json::Value,
    ) -> Result<(), RightsizerError> {
        let time_ms = now_ms();
        let event_id = format!("evt_{}", Uuid::new_v4().simple());
        let event = CloudEventRecord {
            specversion: "1.0".to_string(),
            id: event_id.clone(),
            source: EVENT_SOURCE.to_string(),
            event_type: event_type.to_string(),
            subject: subject.to_string(),
            tenant_id: tenant_id.to_string(),
            time_ms,
            data,
        };
        let key = tenant_key(tenant_id, &format!("{time_ms:020}_{event_id}"));
        let val = serde_json::to_string(&event)?;
        self.events.put(wtxn, &key, &val)?;
        Ok(())
    }
}

fn compute_recommendation(
    profile: &IndexCostProfile,
) -> Result<RightsizingRecommendation, RightsizerError> {
    // Normalize current latency back to an FP32 baseline so evaluating the
    // currently active tier does not double-apply its quantization multiplier.
    let baseline_p99_ms = profile.current_p99_ms / profile.current_tier.latency_multiplier();

    let bq_p99_ms = baseline_p99_ms * QuantizationTier::BqDiskTiered.latency_multiplier();
    let sq8_p99_ms = baseline_p99_ms * QuantizationTier::Sq8.latency_multiplier();
    let fp32_p99_ms = baseline_p99_ms * QuantizationTier::Fp32.latency_multiplier();

    let (recommended_tier, raw_projected_p99_ms, headroom_guard_triggered, rationale) = if bq_p99_ms
        <= profile.max_p99_ms
    {
        (
                QuantizationTier::BqDiskTiered,
                bq_p99_ms,
                false,
                format!(
                    "BQ disk-tiered satisfies max_p99_ms ({:.2}ms <= {:.2}ms) with lowest RAM footprint.",
                    bq_p99_ms, profile.max_p99_ms
                ),
            )
    } else if sq8_p99_ms <= profile.max_p99_ms {
        (
                QuantizationTier::Sq8,
                sq8_p99_ms,
                true,
                format!(
                    "Headroom guard blocked BQ disk-tiered ({:.2}ms > {:.2}ms); selected SQ8 ({:.2}ms <= {:.2}ms).",
                    bq_p99_ms, profile.max_p99_ms, sq8_p99_ms, profile.max_p99_ms
                ),
            )
    } else {
        (
                QuantizationTier::Fp32,
                fp32_p99_ms,
                true,
                format!(
                    "Headroom guard blocked BQ disk-tiered ({:.2}ms > {:.2}ms) and SQ8 ({:.2}ms > {:.2}ms); retained FP32 ({:.2}ms).",
                    bq_p99_ms, profile.max_p99_ms, sq8_p99_ms, profile.max_p99_ms, fp32_p99_ms
                ),
            )
    };

    let recommended_ram_gb = round_2(recommended_tier.required_ram_gb(
        profile.vector_count,
        profile.dimensions,
        profile.headroom_pct,
    ));
    let projected_p99_ms = round_2(raw_projected_p99_ms);

    let current_monthly_usd = round_2(profile.current_ram_gb * profile.ram_cost_per_gb_month_usd);
    let recommended_monthly_usd = round_2(recommended_ram_gb * profile.ram_cost_per_gb_month_usd);
    let monthly_savings_usd = round_2((current_monthly_usd - recommended_monthly_usd).max(0.0));
    let savings_pct = if current_monthly_usd > 0.0 {
        round_2((monthly_savings_usd / current_monthly_usd) * 100.0)
    } else {
        0.0
    };

    let report_sha256 = compute_sha256_json(&serde_json::json!({
        "profile_id": profile.id,
        "index_name": profile.index_name,
        "recommended_tier": recommended_tier,
        "recommended_ram_gb": recommended_ram_gb,
        "projected_p99_ms": projected_p99_ms,
        "headroom_guard_triggered": headroom_guard_triggered,
        "current_monthly_usd": current_monthly_usd,
        "recommended_monthly_usd": recommended_monthly_usd,
        "monthly_savings_usd": monthly_savings_usd,
        "savings_pct": savings_pct,
        "rationale": rationale,
    }))?;

    Ok(RightsizingRecommendation {
        profile_id: profile.id.clone(),
        index_name: profile.index_name.clone(),
        recommended_tier,
        recommended_ram_gb,
        projected_p99_ms,
        headroom_guard_triggered,
        current_monthly_usd,
        recommended_monthly_usd,
        monthly_savings_usd,
        savings_pct,
        rationale,
        report_sha256,
    })
}

fn tenant_prefix(tenant_id: &str) -> String {
    format!("{tenant_id}::")
}

fn tenant_key(tenant_id: &str, id: &str) -> String {
    format!("{tenant_id}::{id}")
}

fn validate_non_empty(value: &str, field: &str) -> Result<(), RightsizerError> {
    if value.trim().is_empty() {
        return Err(RightsizerError::Validation(format!("{field} must not be empty")));
    }
    Ok(())
}

fn validate_profile_fields(
    vector_count: u64,
    dimensions: u32,
    current_ram_gb: f64,
    ram_cost_per_gb_month_usd: f64,
    current_p99_ms: f64,
    max_p99_ms: f64,
    headroom_pct: f64,
) -> Result<(), RightsizerError> {
    if vector_count == 0 {
        return Err(RightsizerError::Validation("vector_count must be > 0".to_string()));
    }
    if dimensions == 0 {
        return Err(RightsizerError::Validation("dimensions must be > 0".to_string()));
    }
    if !current_ram_gb.is_finite() || current_ram_gb <= 0.0 {
        return Err(RightsizerError::Validation(
            "current_ram_gb must be a finite number > 0.0".to_string(),
        ));
    }
    if !ram_cost_per_gb_month_usd.is_finite() || ram_cost_per_gb_month_usd < 0.0 {
        return Err(RightsizerError::Validation(
            "ram_cost_per_gb_month_usd must be a finite number >= 0.0".to_string(),
        ));
    }
    if !current_p99_ms.is_finite() || current_p99_ms <= 0.0 {
        return Err(RightsizerError::Validation(
            "current_p99_ms must be a finite number > 0.0".to_string(),
        ));
    }
    if !max_p99_ms.is_finite() || max_p99_ms <= 0.0 {
        return Err(RightsizerError::Validation(
            "max_p99_ms must be a finite number > 0.0".to_string(),
        ));
    }
    if !headroom_pct.is_finite() || headroom_pct < 0.0 || headroom_pct > 500.0 {
        return Err(RightsizerError::Validation(
            "headroom_pct must be a finite number between 0.0 and 500.0".to_string(),
        ));
    }
    Ok(())
}

fn round_2(val: f64) -> f64 {
    (val * 100.0).round() / 100.0
}

fn f64_bits(val: f64) -> u64 {
    let normalized = if val == 0.0 { 0.0 } else { val };
    normalized.to_bits()
}

fn compute_sha256_json(value: &serde_json::Value) -> Result<String, RightsizerError> {
    let bytes = serde_json::to_vec(value)?;
    let digest = Sha256::digest(&bytes);
    Ok(hex::encode(digest))
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn open_temp_store() -> (TempDir, CostRightsizerStore) {
        let dir = TempDir::new().expect("tempdir");
        let store = CostRightsizerStore::open(dir.path()).expect("open store");
        (dir, store)
    }

    fn sample_req() -> CreateCostProfileRequest {
        CreateCostProfileRequest {
            index_name: "docs-prod-v1".to_string(),
            vector_count: 10_000_000,
            dimensions: 768,
            current_ram_gb: 64.0,
            ram_cost_per_gb_month_usd: 10.0,
            current_tier: QuantizationTier::Fp32,
            current_p99_ms: 20.0,
            max_p99_ms: 40.0,
            headroom_pct: 20.0,
        }
    }

    #[test]
    fn crud_lifecycle_and_schema_version() {
        let (_dir, store) = open_temp_store();
        assert_eq!(store.schema_version().expect("schema"), SCHEMA_VERSION);

        let (created, replayed) =
            store.create_profile("tenant_a", "alice", None, sample_req()).expect("create");
        assert!(!replayed);
        assert_eq!(created.version, 1);
        assert_eq!(created.index_name, "docs-prod-v1");

        let listed = store.list_profiles("tenant_a").expect("list");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, created.id);

        let fetched = store.get_profile("tenant_a", &created.id).expect("get");
        assert_eq!(fetched.id, created.id);

        let updated = store
            .update_profile(
                "tenant_a",
                "alice",
                &created.id,
                UpdateCostProfileRequest {
                    expected_version: 1,
                    index_name: Some("docs-prod-v2".to_string()),
                    current_ram_gb: Some(80.0),
                    ..Default::default()
                },
            )
            .expect("update");
        assert_eq!(updated.version, 2);
        assert_eq!(updated.index_name, "docs-prod-v2");
        assert_eq!(updated.current_ram_gb, 80.0);

        let deleted = store.delete_profile("tenant_a", "alice", &created.id).expect("delete");
        assert!(deleted);
        let deleted_again =
            store.delete_profile("tenant_a", "alice", &created.id).expect("delete missing");
        assert!(!deleted_again);

        let events = store.list_events("tenant_a").expect("events");
        assert_eq!(events.len(), 3);
        let types: Vec<&str> = events.iter().map(|e| e.event_type.as_str()).collect();
        assert!(types.contains(&"cost_rightsizer.profile.created"));
        assert!(types.contains(&"cost_rightsizer.profile.updated"));
        assert!(types.contains(&"cost_rightsizer.profile.deleted"));
    }

    #[test]
    fn idempotency_replay_and_payload_mismatch() {
        let (_dir, store) = open_temp_store();
        let (first, replayed_first) = store
            .create_profile("tenant_a", "alice", Some("idem-001"), sample_req())
            .expect("first create");
        assert!(!replayed_first);

        let (second, replayed_second) = store
            .create_profile("tenant_a", "alice", Some("idem-001"), sample_req())
            .expect("replay create");
        assert!(replayed_second);
        assert_eq!(first.id, second.id);
        assert_eq!(store.list_profiles("tenant_a").expect("list").len(), 1);

        let mut modified = sample_req();
        modified.vector_count = 12_000_000;
        let err = store
            .create_profile("tenant_a", "alice", Some("idem-001"), modified)
            .expect_err("should reject mismatch");
        assert!(matches!(err, RightsizerError::Validation(_)));
    }

    #[test]
    fn version_conflict_returns_conflict_error() {
        let (_dir, store) = open_temp_store();
        let (created, _) =
            store.create_profile("tenant_a", "alice", None, sample_req()).expect("create");

        let err = store
            .update_profile(
                "tenant_a",
                "alice",
                &created.id,
                UpdateCostProfileRequest {
                    expected_version: 99,
                    index_name: Some("should-fail".to_string()),
                    ..Default::default()
                },
            )
            .expect_err("should conflict");
        assert!(matches!(err, RightsizerError::VersionConflict { expected: 99, actual: 1 }));
    }

    #[test]
    fn tenant_isolation_enforced() {
        let (_dir, store) = open_temp_store();
        let (p_a, _) =
            store.create_profile("tenant_a", "alice", Some("shared-key"), sample_req()).expect("a");
        let (p_b, _) =
            store.create_profile("tenant_b", "bob", Some("shared-key"), sample_req()).expect("b");
        assert_ne!(p_a.id, p_b.id);

        assert!(matches!(
            store.get_profile("tenant_b", &p_a.id),
            Err(RightsizerError::NotFound(_))
        ));
        assert!(matches!(
            store.recommend("tenant_a", "alice", &p_b.id),
            Err(RightsizerError::NotFound(_))
        ));
        assert_eq!(store.list_profiles("tenant_a").expect("list a").len(), 1);
        assert_eq!(store.list_profiles("tenant_b").expect("list b").len(), 1);
    }

    #[test]
    fn degraded_mode_blocks_recommend_per_tenant() {
        let (_dir, store) = open_temp_store();
        let (p_a, _) =
            store.create_profile("tenant_a", "alice", None, sample_req()).expect("create a");
        let (p_b, _) =
            store.create_profile("tenant_b", "bob", None, sample_req()).expect("create b");

        assert!(!store.is_degraded("tenant_a").expect("degraded default"));
        assert!(store.set_degraded_mode("tenant_a", "ops", true).expect("enable degraded"));
        assert!(store.is_degraded("tenant_a").expect("degraded true"));
        assert!(!store.is_degraded("tenant_b").expect("tenant_b unaffected"));

        let err = store.recommend("tenant_a", "alice", &p_a.id).expect_err("should block");
        assert!(matches!(err, RightsizerError::DegradedMode(_)));

        let rec_b = store.recommend("tenant_b", "bob", &p_b.id).expect("tenant_b works");
        assert_eq!(rec_b.recommended_tier, QuantizationTier::BqDiskTiered);

        assert!(!store.set_degraded_mode("tenant_a", "ops", false).expect("disable degraded"));
        let rec_a = store.recommend("tenant_a", "alice", &p_a.id).expect("tenant_a recovered");
        assert_eq!(rec_a.recommended_tier, QuantizationTier::BqDiskTiered);
    }

    #[test]
    fn cascading_delete_clears_idempotency_key() {
        let (_dir, store) = open_temp_store();
        let (first, replayed) = store
            .create_profile("tenant_a", "alice", Some("idem-cascade"), sample_req())
            .expect("first");
        assert!(!replayed);

        assert!(store.delete_profile("tenant_a", "alice", &first.id).expect("delete"));

        let (recreated, replayed_after_delete) = store
            .create_profile("tenant_a", "alice", Some("idem-cascade"), sample_req())
            .expect("recreate");
        assert!(!replayed_after_delete);
        assert_ne!(first.id, recreated.id);
    }

    #[test]
    fn bq_disk_tiered_recommendation_and_savings_math() {
        let (_dir, store) = open_temp_store();
        let (profile, _) =
            store.create_profile("tenant_a", "alice", None, sample_req()).expect("create");

        let rec = store.recommend("tenant_a", "alice", &profile.id).expect("recommend");
        assert_eq!(rec.recommended_tier, QuantizationTier::BqDiskTiered);
        assert!(!rec.headroom_guard_triggered);
        assert_eq!(rec.projected_p99_ms, 27.6);
        assert_eq!(rec.current_monthly_usd, 640.0);
        // 10_000_000 * (768 / 8) * 1.30 / 1024^3 * 1.20 = 1.394748... -> 1.39 GB
        assert_eq!(rec.recommended_ram_gb, 1.39);
        assert_eq!(rec.recommended_monthly_usd, 13.9);
        assert_eq!(rec.monthly_savings_usd, 626.1);
        assert_eq!(rec.savings_pct, 97.83);
        assert_eq!(rec.report_sha256.len(), 64);

        let rec2 = store.recommend("tenant_a", "alice", &profile.id).expect("recommend again");
        assert_eq!(rec.report_sha256, rec2.report_sha256);
    }

    #[test]
    fn p99_headroom_guard_falls_back_to_sq8_and_fp32() {
        let (_dir, store) = open_temp_store();

        // BQ: 20 * 1.38 = 27.6ms > 25.0ms, SQ8: 20 * 1.12 = 22.4ms <= 25.0ms -> SQ8
        let mut sq8_req = sample_req();
        sq8_req.max_p99_ms = 25.0;
        let (sq8_profile, _) =
            store.create_profile("tenant_a", "alice", None, sq8_req).expect("create sq8");
        let sq8_rec = store.recommend("tenant_a", "alice", &sq8_profile.id).expect("rec sq8");
        assert_eq!(sq8_rec.recommended_tier, QuantizationTier::Sq8);
        assert!(sq8_rec.headroom_guard_triggered);
        assert_eq!(sq8_rec.projected_p99_ms, 22.4);
        assert!(sq8_rec.monthly_savings_usd > 0.0);

        // BQ: 27.6ms > 21.0ms, SQ8: 22.4ms > 21.0ms -> FP32
        let mut fp32_req = sample_req();
        fp32_req.max_p99_ms = 21.0;
        let (fp32_profile, _) =
            store.create_profile("tenant_a", "alice", None, fp32_req).expect("create fp32");
        let fp32_rec = store.recommend("tenant_a", "alice", &fp32_profile.id).expect("rec fp32");
        assert_eq!(fp32_rec.recommended_tier, QuantizationTier::Fp32);
        assert!(fp32_rec.headroom_guard_triggered);
        assert_eq!(fp32_rec.projected_p99_ms, 20.0);
        assert!(fp32_rec.monthly_savings_usd >= 0.0);
    }
}
