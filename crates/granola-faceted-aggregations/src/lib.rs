//! R24-F55: Structured Faceted Aggregations & Range Histograms.
//!
//! ACID LMDB-backed facet configuration store with RoaringBitmap exact ACL-filtered
//! facet counts, numeric range histograms, Haversine geo-radius bucketing, top-N
//! HyperLogLog cardinality estimation, SHA-256 spec digests, optimistic locking,
//! idempotency, per-tenant degraded-mode sets, and immutable CloudEvents 1.0 audit logs.

use std::collections::{BTreeMap, HashSet};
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

pub const FEATURE_ID: &str = "R24-F55";
pub const CLOUD_EVENT_TYPE: &str =
    "com.strataiq.r24.structured_faceted_aggregations_range_histograms.v1";

const DB_RECORDS: &str = "granola_facet_configs_f55";
const DB_IDEMP: &str = "granola_facet_configs_f55_idemp";
const DB_EVENTS: &str = "granola_facet_configs_f55_events";
const DB_META: &str = "granola_facet_configs_f55_meta";
const DB_DEGRADED: &str = "granola_facet_configs_f55_degraded";

#[derive(Debug, Error)]
pub enum FacetError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("resource not found: {0}")]
    NotFound(String),
    #[error("optimistic lock conflict: expected version {expected}, actual {actual}")]
    Conflict { expected: u64, actual: u64 },
    #[error("storage error: {0}")]
    Storage(String),
}

impl From<heed::Error> for FacetError {
    fn from(err: heed::Error) -> Self {
        Self::Storage(err.to_string())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RangeBucketSpec {
    pub label: String,
    pub min: f64,
    pub max: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FacetConfig {
    pub id: String,
    pub tenant_id: String,
    pub index_uid: String,
    pub name: String,
    pub facet_fields: Vec<String>,
    pub range_buckets: Vec<RangeBucketSpec>,
    pub geo_radius_km: f64,
    pub top_n_limit: usize,
    pub acl_enforcement_enabled: bool,
    pub spec_digest_sha256: String,
    pub version: u64,
    pub created_at: String,
    pub updated_at: String,
    pub created_by: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateFacetConfigRequest {
    pub index_uid: String,
    pub name: String,
    pub facet_fields: Vec<String>,
    #[serde(default)]
    pub range_buckets: Vec<RangeBucketSpec>,
    pub geo_radius_km: f64,
    pub top_n_limit: usize,
    #[serde(default = "default_true")]
    pub acl_enforcement_enabled: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateFacetConfigRequest {
    pub expected_version: u64,
    pub name: Option<String>,
    pub facet_fields: Option<Vec<String>>,
    pub range_buckets: Option<Vec<RangeBucketSpec>>,
    pub geo_radius_km: Option<f64>,
    pub top_n_limit: Option<usize>,
    pub acl_enforcement_enabled: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FacetDocument {
    pub doc_id: u32,
    pub facets: BTreeMap<String, String>,
    pub numeric_value: Option<f64>,
    pub lat: Option<f64>,
    pub lon: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AggregateRequest {
    pub allowed_doc_ids: Vec<u32>,
    pub origin_lat: Option<f64>,
    pub origin_lon: Option<f64>,
    pub documents: Vec<FacetDocument>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FacetValueCount {
    pub value: String,
    pub count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RangeBucketCount {
    pub label: String,
    pub min: f64,
    pub max: f64,
    pub count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AggregateResult {
    pub config_id: String,
    pub matched_docs: u64,
    pub acl_filtered_out: u64,
    pub geo_matched_docs: u64,
    pub facet_counts: BTreeMap<String, Vec<FacetValueCount>>,
    pub range_histogram: Vec<RangeBucketCount>,
    pub estimated_unique_cardinality: BTreeMap<String, u64>,
    pub degraded_mode: bool,
    pub spec_digest_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudEvent {
    pub specversion: String,
    pub id: String,
    #[serde(rename = "type")]
    pub event_type: String,
    pub source: String,
    pub subject: String,
    pub time: String,
    pub tenant_id: String,
    pub actor_id: String,
    pub data: serde_json::Value,
}

pub struct FacetedAggregationStore {
    env: Env<WithoutTls>,
    records: Database<'static, Str, SerdeJson<FacetConfig>>,
    idemp: Database<'static, Str, Str>,
    events: Database<'static, Str, SerdeJson<CloudEvent>>,
    meta: Database<'static, Str, SerdeJson<u64>>,
    degraded: Database<'static, Str, SerdeJson<bool>>,
}

impl FacetedAggregationStore {
    pub fn open(path: &Path) -> Result<Self, FacetError> {
        fs::create_dir_all(path).map_err(|e| FacetError::Storage(e.to_string()))?;
        let env = unsafe {
            EnvOpenOptions::new()
                .read_txn_without_tls()
                .map_size(64 * 1024 * 1024)
                .max_dbs(16)
                .open(path)?
        };
        let wtxn = env.write_txn()?;
        let CommitOrAbort::Commit((records, idemp, events, meta, degraded)) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, heed::Error> {
                let records = dbo.create_database(wtxn, Some(DB_RECORDS))?;
                let idemp = dbo.create_database(wtxn, Some(DB_IDEMP))?;
                let events = dbo.create_database(wtxn, Some(DB_EVENTS))?;
                let meta = dbo.create_database(wtxn, Some(DB_META))?;
                let degraded = dbo.create_database(wtxn, Some(DB_DEGRADED))?;
                Ok(CommitOrAbort::<_, ()>::Commit((records, idemp, events, meta, degraded)))
            })
            .map_err(|e| FacetError::Storage(format!("lmdb init failed: {e:?}")))?
        else {
            return Err(FacetError::Storage("lmdb init aborted".to_string()));
        };
        Ok(Self { env, records, idemp, events, meta, degraded })
    }

    pub fn create(
        &self,
        tenant_id: &str,
        actor_id: &str,
        idempotency_key: Option<&str>,
        req: CreateFacetConfigRequest,
    ) -> Result<(FacetConfig, bool), FacetError> {
        validate_tenant_actor(tenant_id, actor_id)?;
        validate_spec(
            &req.index_uid,
            &req.name,
            &req.facet_fields,
            &req.range_buckets,
            req.geo_radius_km,
            req.top_n_limit,
        )?;

        let mut wtxn = self.env.write_txn()?;
        if let Some(key) = idempotency_key.filter(|k| !k.trim().is_empty()) {
            let ikey = format!("{tenant_id}::{key}");
            if let Some(existing_id) = self.idemp.get(&wtxn, &ikey)? {
                let rkey = format!("{tenant_id}::{existing_id}");
                if let Some(existing) = self.records.get(&wtxn, &rkey)? {
                    return Ok((existing, true));
                }
            }
        }

        let now = now_rfc3339();
        let id = Uuid::new_v4().to_string();
        let spec_digest_sha256 = compute_spec_digest(
            tenant_id,
            &req.index_uid,
            &req.facet_fields,
            &req.range_buckets,
            req.geo_radius_km,
            req.top_n_limit,
            req.acl_enforcement_enabled,
        );

        let record = FacetConfig {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            index_uid: req.index_uid.trim().to_string(),
            name: req.name.trim().to_string(),
            facet_fields: req.facet_fields,
            range_buckets: req.range_buckets,
            geo_radius_km: req.geo_radius_km,
            top_n_limit: req.top_n_limit,
            acl_enforcement_enabled: req.acl_enforcement_enabled,
            spec_digest_sha256,
            version: 1,
            created_at: now.clone(),
            updated_at: now,
            created_by: actor_id.to_string(),
        };

        let rkey = format!("{tenant_id}::{id}");
        self.records.put(&mut wtxn, &rkey, &record)?;
        if let Some(key) = idempotency_key.filter(|k| !k.trim().is_empty()) {
            let ikey = format!("{tenant_id}::{key}");
            self.idemp.put(&mut wtxn, &ikey, &id)?;
        }
        self.append_event(
            &mut wtxn,
            tenant_id,
            actor_id,
            &id,
            "created",
            serde_json::json!({ "name": record.name, "index_uid": record.index_uid, "version": 1 }),
        )?;
        wtxn.commit()?;
        Ok((record, false))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<FacetConfig, FacetError> {
        let rtxn = self.env.read_txn()?;
        let rkey = format!("{tenant_id}::{id}");
        self.records.get(&rtxn, &rkey)?.ok_or_else(|| FacetError::NotFound(id.to_string()))
    }

    pub fn list(&self, tenant_id: &str) -> Result<Vec<FacetConfig>, FacetError> {
        let rtxn = self.env.read_txn()?;
        let prefix = format!("{tenant_id}::");
        let mut out = Vec::new();
        for item in self.records.prefix_iter(&rtxn, &prefix)? {
            let (_, val) = item?;
            out.push(val);
        }
        out.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(out)
    }

    pub fn update(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        req: UpdateFacetConfigRequest,
    ) -> Result<FacetConfig, FacetError> {
        validate_tenant_actor(tenant_id, actor_id)?;
        let mut wtxn = self.env.write_txn()?;
        let rkey = format!("{tenant_id}::{id}");
        let mut current =
            self.records.get(&wtxn, &rkey)?.ok_or_else(|| FacetError::NotFound(id.to_string()))?;

        if current.version != req.expected_version {
            return Err(FacetError::Conflict {
                expected: req.expected_version,
                actual: current.version,
            });
        }

        if let Some(name) = req.name {
            current.name = name.trim().to_string();
        }
        if let Some(fields) = req.facet_fields {
            current.facet_fields = fields;
        }
        if let Some(buckets) = req.range_buckets {
            current.range_buckets = buckets;
        }
        if let Some(radius) = req.geo_radius_km {
            current.geo_radius_km = radius;
        }
        if let Some(top_n) = req.top_n_limit {
            current.top_n_limit = top_n;
        }
        if let Some(acl) = req.acl_enforcement_enabled {
            current.acl_enforcement_enabled = acl;
        }

        validate_spec(
            &current.index_uid,
            &current.name,
            &current.facet_fields,
            &current.range_buckets,
            current.geo_radius_km,
            current.top_n_limit,
        )?;

        current.spec_digest_sha256 = compute_spec_digest(
            tenant_id,
            &current.index_uid,
            &current.facet_fields,
            &current.range_buckets,
            current.geo_radius_km,
            current.top_n_limit,
            current.acl_enforcement_enabled,
        );
        current.version += 1;
        current.updated_at = now_rfc3339();

        self.records.put(&mut wtxn, &rkey, &current)?;
        self.append_event(
            &mut wtxn,
            tenant_id,
            actor_id,
            id,
            "updated",
            serde_json::json!({ "version": current.version, "spec_digest_sha256": current.spec_digest_sha256 }),
        )?;
        wtxn.commit()?;
        Ok(current)
    }

    pub fn delete(&self, tenant_id: &str, actor_id: &str, id: &str) -> Result<bool, FacetError> {
        validate_tenant_actor(tenant_id, actor_id)?;
        let mut wtxn = self.env.write_txn()?;
        let rkey = format!("{tenant_id}::{id}");
        let existed = self.records.delete(&mut wtxn, &rkey)?;
        if !existed {
            return Err(FacetError::NotFound(id.to_string()));
        }
        let prefix = format!("{tenant_id}::");
        let stale_keys: Vec<String> = self
            .idemp
            .prefix_iter(&wtxn, &prefix)?
            .filter_map(|res| res.ok())
            .filter(|(_, target_id)| *target_id == id)
            .map(|(k, _)| k.to_string())
            .collect();
        for key in stale_keys {
            self.idemp.delete(&mut wtxn, &key)?;
        }
        self.append_event(
            &mut wtxn,
            tenant_id,
            actor_id,
            id,
            "deleted",
            serde_json::json!({ "deleted": true }),
        )?;
        wtxn.commit()?;
        Ok(true)
    }

    pub fn set_degraded_mode(
        &self,
        tenant_id: &str,
        actor_id: &str,
        enabled: bool,
    ) -> Result<(), FacetError> {
        validate_tenant_actor(tenant_id, actor_id)?;
        let mut wtxn = self.env.write_txn()?;
        self.degraded.put(&mut wtxn, tenant_id, &enabled)?;
        self.append_event(
            &mut wtxn,
            tenant_id,
            actor_id,
            tenant_id,
            "degraded_mode_changed",
            serde_json::json!({ "degraded": enabled }),
        )?;
        wtxn.commit()?;
        Ok(())
    }

    pub fn is_degraded(&self, tenant_id: &str) -> Result<bool, FacetError> {
        let rtxn = self.env.read_txn()?;
        Ok(self.degraded.get(&rtxn, tenant_id)?.unwrap_or(false))
    }

    pub fn aggregate(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        req: AggregateRequest,
    ) -> Result<AggregateResult, FacetError> {
        validate_tenant_actor(tenant_id, actor_id)?;
        let config = self.get(tenant_id, id)?;
        let degraded = self.is_degraded(tenant_id)?;

        // Build RoaringBitmap for ACL-authorized documents
        let mut acl_bitmap = RoaringBitmap::new();
        for doc_id in &req.allowed_doc_ids {
            acl_bitmap.insert(*doc_id);
        }

        let mut eligible_bitmap = RoaringBitmap::new();
        let mut geo_bitmap = RoaringBitmap::new();
        let mut acl_filtered_out = 0u64;

        let mut field_bitmaps: BTreeMap<String, BTreeMap<String, RoaringBitmap>> = BTreeMap::new();
        for field in &config.facet_fields {
            field_bitmaps.insert(field.clone(), BTreeMap::new());
        }

        let mut range_bitmaps: Vec<(RangeBucketSpec, RoaringBitmap)> =
            config.range_buckets.iter().cloned().map(|b| (b, RoaringBitmap::new())).collect();

        for doc in &req.documents {
            if config.acl_enforcement_enabled && !acl_bitmap.contains(doc.doc_id) {
                acl_filtered_out += 1;
                continue;
            }
            if let (Some(olat), Some(olon)) = (req.origin_lat, req.origin_lon) {
                let in_geo = match (doc.lat, doc.lon) {
                    (Some(dlat), Some(dlon)) => {
                        haversine_km(olat, olon, dlat, dlon) <= config.geo_radius_km
                    }
                    _ => false,
                };
                if !in_geo {
                    continue;
                }
                geo_bitmap.insert(doc.doc_id);
            }
            eligible_bitmap.insert(doc.doc_id);

            for field in &config.facet_fields {
                if let Some(val) = doc.facets.get(field) {
                    if let Some(val_map) = field_bitmaps.get_mut(field) {
                        val_map.entry(val.clone()).or_default().insert(doc.doc_id);
                    }
                }
            }
            if let Some(num) = doc.numeric_value {
                for (spec, bm) in &mut range_bitmaps {
                    if num >= spec.min && num < spec.max {
                        bm.insert(doc.doc_id);
                    }
                }
            }
        }

        let effective_top_n = if degraded { config.top_n_limit.min(5) } else { config.top_n_limit };
        let mut facet_counts = BTreeMap::new();
        let mut estimated_unique_cardinality = BTreeMap::new();

        for (field, val_map) in field_bitmaps {
            let unique_values: Vec<&str> = val_map.keys().map(String::as_str).collect();
            estimated_unique_cardinality
                .insert(field.clone(), estimate_hll_cardinality(&unique_values));

            let mut counts: Vec<FacetValueCount> = val_map
                .into_iter()
                .map(|(value, bm)| FacetValueCount { value, count: (&bm & &eligible_bitmap).len() })
                .filter(|c| c.count > 0)
                .collect();
            counts.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.value.cmp(&b.value)));
            counts.truncate(effective_top_n);
            facet_counts.insert(field, counts);
        }

        let range_histogram: Vec<RangeBucketCount> = range_bitmaps
            .into_iter()
            .map(|(spec, bm)| RangeBucketCount {
                label: spec.label,
                min: spec.min,
                max: spec.max,
                count: (&bm & &eligible_bitmap).len(),
            })
            .collect();

        let matched_docs = eligible_bitmap.len();
        let geo_matched_docs = geo_bitmap.len();

        let mut wtxn = self.env.write_txn()?;
        self.append_event(
            &mut wtxn,
            tenant_id,
            actor_id,
            id,
            "aggregated",
            serde_json::json!({
                "matched_docs": matched_docs,
                "acl_filtered_out": acl_filtered_out,
                "geo_matched_docs": geo_matched_docs,
                "degraded_mode": degraded
            }),
        )?;
        wtxn.commit()?;

        Ok(AggregateResult {
            config_id: config.id,
            matched_docs,
            acl_filtered_out,
            geo_matched_docs,
            facet_counts,
            range_histogram,
            estimated_unique_cardinality,
            degraded_mode: degraded,
            spec_digest_sha256: config.spec_digest_sha256,
        })
    }

    pub fn list_events(&self, tenant_id: &str) -> Result<Vec<CloudEvent>, FacetError> {
        let rtxn = self.env.read_txn()?;
        let prefix = format!("{tenant_id}::");
        let mut out = Vec::new();
        for item in self.events.prefix_iter(&rtxn, &prefix)? {
            let (_, ev) = item?;
            out.push(ev);
        }
        Ok(out)
    }

    fn append_event(
        &self,
        wtxn: &mut heed::RwTxn<'_>,
        tenant_id: &str,
        actor_id: &str,
        subject: &str,
        action: &str,
        data: serde_json::Value,
    ) -> Result<(), FacetError> {
        let seq_key = format!("{tenant_id}::seq");
        let next_seq = self.meta.get(wtxn, &seq_key)?.unwrap_or(0) + 1;
        self.meta.put(wtxn, &seq_key, &next_seq)?;
        let ev = CloudEvent {
            specversion: "1.0".to_string(),
            id: Uuid::new_v4().to_string(),
            event_type: CLOUD_EVENT_TYPE.to_string(),
            source: format!("/granola/{FEATURE_ID}/{action}"),
            subject: subject.to_string(),
            time: now_rfc3339(),
            tenant_id: tenant_id.to_string(),
            actor_id: actor_id.to_string(),
            data,
        };
        let ekey = format!("{tenant_id}::{next_seq:020}");
        self.events.put(wtxn, &ekey, &ev)?;
        Ok(())
    }
}

fn validate_tenant_actor(tenant_id: &str, actor_id: &str) -> Result<(), FacetError> {
    if tenant_id.trim().is_empty() || actor_id.trim().is_empty() {
        return Err(FacetError::Validation("tenant_id and actor_id must be non-empty".to_string()));
    }
    Ok(())
}

fn validate_spec(
    index_uid: &str,
    name: &str,
    facet_fields: &[String],
    range_buckets: &[RangeBucketSpec],
    geo_radius_km: f64,
    top_n_limit: usize,
) -> Result<(), FacetError> {
    if index_uid.trim().is_empty() || name.trim().is_empty() {
        return Err(FacetError::Validation("index_uid and name must be non-empty".to_string()));
    }
    if facet_fields.is_empty() || facet_fields.iter().any(|f| f.trim().is_empty()) {
        return Err(FacetError::Validation(
            "facet_fields must contain at least one non-empty field name".to_string(),
        ));
    }
    if !(geo_radius_km.is_finite() && geo_radius_km > 0.0) {
        return Err(FacetError::Validation("geo_radius_km must be > 0".to_string()));
    }
    if top_n_limit == 0 || top_n_limit > 1000 {
        return Err(FacetError::Validation("top_n_limit must be in 1..=1000".to_string()));
    }
    let mut labels = HashSet::new();
    for b in range_buckets {
        if b.label.trim().is_empty() || !(b.min.is_finite() && b.max.is_finite() && b.min < b.max) {
            return Err(FacetError::Validation(
                "each range bucket requires non-empty label and finite min < max".to_string(),
            ));
        }
        if !labels.insert(b.label.as_str()) {
            return Err(FacetError::Validation(format!(
                "duplicate range bucket label: {}",
                b.label
            )));
        }
    }
    Ok(())
}

fn compute_spec_digest(
    tenant_id: &str,
    index_uid: &str,
    facet_fields: &[String],
    range_buckets: &[RangeBucketSpec],
    geo_radius_km: f64,
    top_n_limit: usize,
    acl_enforcement_enabled: bool,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(tenant_id.as_bytes());
    hasher.update(b"|");
    hasher.update(index_uid.as_bytes());
    for f in facet_fields {
        hasher.update(b"|");
        hasher.update(f.as_bytes());
    }
    for b in range_buckets {
        hasher.update(b"|");
        hasher.update(b.label.as_bytes());
        hasher.update(b.min.to_le_bytes());
        hasher.update(b.max.to_le_bytes());
    }
    hasher.update(geo_radius_km.to_le_bytes());
    hasher.update((top_n_limit as u64).to_le_bytes());
    hasher.update([u8::from(acl_enforcement_enabled)]);
    hex::encode(hasher.finalize())
}

fn haversine_km(lat1: f64, lon1: f64, lat2: f64, lon2: f64) -> f64 {
    const EARTH_RADIUS_KM: f64 = 6371.0;
    let dlat = (lat2 - lat1).to_radians();
    let dlon = (lon2 - lon1).to_radians();
    let a = (dlat / 2.0).sin().powi(2)
        + lat1.to_radians().cos() * lat2.to_radians().cos() * (dlon / 2.0).sin().powi(2);
    let c = 2.0 * a.sqrt().atan2((1.0 - a).sqrt());
    EARTH_RADIUS_KM * c
}

/// Deterministic SHA-256 register-based HyperLogLog cardinality estimator (64 registers).
fn estimate_hll_cardinality(values: &[&str]) -> u64 {
    if values.is_empty() {
        return 0;
    }
    if values.len() <= 32 {
        return values.len() as u64;
    }
    const M: usize = 64;
    let mut registers = [0u8; M];
    for val in values {
        let digest = Sha256::digest(val.as_bytes());
        let h = u64::from_be_bytes([
            digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
        ]);
        let idx = (h >> 58) as usize;
        let rem = (h << 6) | (1u64 << 5);
        let rho = (rem.leading_zeros() as u8) + 1;
        if rho > registers[idx] {
            registers[idx] = rho;
        }
    }
    let alpha = 0.709_f64;
    let harmonic: f64 = registers.iter().map(|&r| 2.0_f64.powi(-(r as i32))).sum();
    let raw = alpha * (M as f64) * (M as f64) / harmonic;
    raw.round().max(1.0) as u64
}

fn now_rfc3339() -> String {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    format!("{secs}Z")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn sample_req() -> CreateFacetConfigRequest {
        CreateFacetConfigRequest {
            index_uid: "catalog".to_string(),
            name: "storefront-facets".to_string(),
            facet_fields: vec!["brand".to_string(), "category".to_string()],
            range_buckets: vec![
                RangeBucketSpec { label: "under-50".to_string(), min: 0.0, max: 50.0 },
                RangeBucketSpec { label: "50-to-200".to_string(), min: 50.0, max: 200.0 },
            ],
            geo_radius_km: 25.0,
            top_n_limit: 20,
            acl_enforcement_enabled: true,
        }
    }

    #[test]
    fn crud_idempotency_and_optimistic_locking() {
        let dir = tempdir().unwrap();
        let store = FacetedAggregationStore::open(dir.path()).unwrap();

        let (created, dup1) = store.create("t1", "actor1", Some("k1"), sample_req()).unwrap();
        assert!(!dup1);
        assert_eq!(created.version, 1);
        assert_eq!(created.spec_digest_sha256.len(), 64);

        let (replayed, dup2) = store.create("t1", "actor1", Some("k1"), sample_req()).unwrap();
        assert!(dup2);
        assert_eq!(replayed.id, created.id);

        let listed = store.list("t1").unwrap();
        assert_eq!(listed.len(), 1);

        let conflict = store.update(
            "t1",
            "actor1",
            &created.id,
            UpdateFacetConfigRequest {
                expected_version: 99,
                name: Some("stale".to_string()),
                facet_fields: None,
                range_buckets: None,
                geo_radius_km: None,
                top_n_limit: None,
                acl_enforcement_enabled: None,
            },
        );
        assert!(matches!(conflict, Err(FacetError::Conflict { expected: 99, actual: 1 })));

        let updated = store
            .update(
                "t1",
                "actor1",
                &created.id,
                UpdateFacetConfigRequest {
                    expected_version: 1,
                    name: Some("storefront-v2".to_string()),
                    facet_fields: None,
                    range_buckets: None,
                    geo_radius_km: Some(50.0),
                    top_n_limit: None,
                    acl_enforcement_enabled: None,
                },
            )
            .unwrap();
        assert_eq!(updated.version, 2);
        assert_eq!(updated.name, "storefront-v2");
    }

    #[test]
    fn cross_tenant_isolation_and_events_survive_delete() {
        let dir = tempdir().unwrap();
        let store = FacetedAggregationStore::open(dir.path()).unwrap();

        let (created, _) = store.create("tenant-a", "actor-a", None, sample_req()).unwrap();
        assert!(matches!(store.get("tenant-b", &created.id), Err(FacetError::NotFound(_))));
        assert!(store.list("tenant-b").unwrap().is_empty());

        assert!(store.delete("tenant-a", "actor-a", &created.id).unwrap());
        assert!(matches!(store.get("tenant-a", &created.id), Err(FacetError::NotFound(_))));

        let events = store.list_events("tenant-a").unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].event_type, CLOUD_EVENT_TYPE);
    }

    #[test]
    fn roaring_bitmap_acl_range_histogram_and_geo_radius() {
        let dir = tempdir().unwrap();
        let store = FacetedAggregationStore::open(dir.path()).unwrap();
        let (cfg, _) = store.create("t1", "a1", None, sample_req()).unwrap();

        let docs = vec![
            FacetDocument {
                doc_id: 1,
                facets: BTreeMap::from([
                    ("brand".to_string(), "Acme".to_string()),
                    ("category".to_string(), "Audio".to_string()),
                ]),
                numeric_value: Some(39.0),
                lat: Some(37.7749),
                lon: Some(-122.4194),
            },
            FacetDocument {
                doc_id: 2,
                facets: BTreeMap::from([
                    ("brand".to_string(), "Acme".to_string()),
                    ("category".to_string(), "Audio".to_string()),
                ]),
                numeric_value: Some(120.0),
                lat: Some(37.78),
                lon: Some(-122.41),
            },
            // Blocked by ACL
            FacetDocument {
                doc_id: 3,
                facets: BTreeMap::from([("brand".to_string(), "Secret".to_string())]),
                numeric_value: Some(25.0),
                lat: Some(37.7749),
                lon: Some(-122.4194),
            },
            // Outside 25km geo radius
            FacetDocument {
                doc_id: 4,
                facets: BTreeMap::from([("brand".to_string(), "Far".to_string())]),
                numeric_value: Some(25.0),
                lat: Some(34.0522),
                lon: Some(-118.2437),
            },
        ];

        let res = store
            .aggregate(
                "t1",
                "a1",
                &cfg.id,
                AggregateRequest {
                    allowed_doc_ids: vec![1, 2, 4],
                    origin_lat: Some(37.7749),
                    origin_lon: Some(-122.4194),
                    documents: docs,
                },
            )
            .unwrap();

        assert_eq!(res.matched_docs, 2);
        assert_eq!(res.acl_filtered_out, 1);
        assert_eq!(res.geo_matched_docs, 2);
        assert_eq!(
            res.facet_counts["brand"][0],
            FacetValueCount { value: "Acme".to_string(), count: 2 }
        );
        assert_eq!(res.range_histogram[0].count, 1);
        assert_eq!(res.range_histogram[1].count, 1);
    }

    #[test]
    fn degraded_mode_caps_top_n_and_validates_bad_inputs() {
        let dir = tempdir().unwrap();
        let store = FacetedAggregationStore::open(dir.path()).unwrap();

        let mut bad = sample_req();
        bad.geo_radius_km = -5.0;
        assert!(matches!(store.create("t1", "a1", None, bad), Err(FacetError::Validation(_))));

        let (cfg, _) = store.create("t1", "a1", None, sample_req()).unwrap();
        store.set_degraded_mode("t1", "a1", true).unwrap();
        assert!(store.is_degraded("t1").unwrap());
        assert!(!store.is_degraded("t2").unwrap());

        let docs: Vec<FacetDocument> = (1..=10)
            .map(|i| FacetDocument {
                doc_id: i,
                facets: BTreeMap::from([("brand".to_string(), format!("Brand-{i}"))]),
                numeric_value: Some(10.0),
                lat: None,
                lon: None,
            })
            .collect();
        let res = store
            .aggregate(
                "t1",
                "a1",
                &cfg.id,
                AggregateRequest {
                    allowed_doc_ids: (1..=10).collect(),
                    origin_lat: None,
                    origin_lon: None,
                    documents: docs,
                },
            )
            .unwrap();
        assert!(res.degraded_mode);
        assert_eq!(res.facet_counts["brand"].len(), 5);
    }
}
