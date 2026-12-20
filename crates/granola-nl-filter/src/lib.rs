//! R24-F72: Real-Time Conversational Filter Extraction.
//!
//! ACID LMDB-backed store for tenant-scoped filter extraction profiles,
//! deterministic NER parsing into facet chips and structured filter expressions,
//! optimistic locking, idempotency, per-tenant degraded-mode gating, and
//! immutable CloudEvents 1.0 audit logs.

use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use heed::{types::Str, CommitOrAbort, Database, Env, EnvOpenOptions, WithoutTls};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub const FEATURE_ID: &str = "R24-F72";
pub const EVENT_SOURCE: &str = "granola://nl-filter/r24-f72";
pub const SCHEMA_VERSION: &str = "v1";

const DB_PROFILES: &str = "profiles";
const DB_IDEMPOTENCY: &str = "idempotency";
const DB_DEGRADED: &str = "degraded";
const DB_EVENTS: &str = "events";
const DB_META: &str = "meta";
const META_SCHEMA_VERSION_KEY: &str = "schema_version";

const MAX_MAP_SIZE: usize = 64 * 1024 * 1024;
const MAX_DBS: u32 = 8;

#[derive(Debug, Error)]
pub enum NlFilterError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("version conflict: expected {expected}, actual {actual}")]
    VersionConflict { expected: u64, actual: u64 },
    #[error("degraded mode active for tenant: {0}")]
    DegradedMode(String),
    #[error("storage error: {0}")]
    Storage(String),
    #[error("serialization error: {0}")]
    Serialization(String),
}

impl From<heed::Error> for NlFilterError {
    fn from(err: heed::Error) -> Self {
        Self::Storage(err.to_string())
    }
}

impl From<serde_json::Error> for NlFilterError {
    fn from(err: serde_json::Error) -> Self {
        Self::Serialization(err.to_string())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FilterProfile {
    pub id: String,
    pub tenant_id: String,
    pub name: String,
    pub known_brands: Vec<String>,
    pub known_colors: Vec<String>,
    pub known_categories: Vec<String>,
    pub default_currency: String,
    pub min_confidence: f64,
    pub version: u64,
    pub schema_fingerprint: String,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateFilterProfileRequest {
    pub name: String,
    pub known_brands: Vec<String>,
    pub known_colors: Vec<String>,
    pub known_categories: Vec<String>,
    pub default_currency: String,
    pub min_confidence: f64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpdateFilterProfileRequest {
    pub expected_version: u64,
    pub name: Option<String>,
    pub known_brands: Option<Vec<String>>,
    pub known_colors: Option<Vec<String>>,
    pub known_categories: Option<Vec<String>>,
    pub default_currency: Option<String>,
    pub min_confidence: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtractFiltersRequest {
    pub profile_id: String,
    pub query: String,
    #[serde(default)]
    pub removed_chips: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FacetChip {
    pub chip_id: String,
    pub field: String,
    pub operator: String,
    pub value: serde_json::Value,
    pub display_label: String,
    pub confidence: f64,
    pub removable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ExtractedFiltersResult {
    pub profile_id: String,
    pub original_query: String,
    pub residual_query: String,
    pub filter_expression: String,
    pub structured_filters: serde_json::Value,
    pub chips: Vec<FacetChip>,
    pub parse_latency_us: u64,
    pub query_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CloudEventRecord {
    pub specversion: String,
    pub id: String,
    pub source: String,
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
struct DegradedRecord {
    enabled: bool,
    updated_at_ms: u64,
}

pub struct NlFilterStore {
    env: Env<WithoutTls>,
    profiles: Database<'static, Str, Str>,
    idempotency: Database<'static, Str, Str>,
    degraded: Database<'static, Str, Str>,
    events: Database<'static, Str, Str>,
    meta: Database<'static, Str, Str>,
}

impl NlFilterStore {
    pub fn open(path: &Path) -> Result<Self, NlFilterError> {
        fs::create_dir_all(path).map_err(|e| NlFilterError::Storage(e.to_string()))?;

        let env = unsafe {
            EnvOpenOptions::new()
                .read_txn_without_tls()
                .map_size(MAX_MAP_SIZE)
                .max_dbs(MAX_DBS)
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
                Ok(CommitOrAbort::<_, ()>::Commit((profiles, idempotency, degraded, events, meta)))
            })
            .map_err(|e| NlFilterError::Storage(format!("lmdb init failed: {e:?}")))?
        else {
            return Err(NlFilterError::Storage("aborted db init".to_string()));
        };

        let mut wtxn = env.write_txn()?;
        match meta.get(&wtxn, META_SCHEMA_VERSION_KEY)? {
            Some(existing) if existing != SCHEMA_VERSION => {
                return Err(NlFilterError::Storage(format!(
                    "incompatible schema version: expected {SCHEMA_VERSION}, found {existing}"
                )));
            }
            Some(_) => {}
            None => {
                meta.put(&mut wtxn, META_SCHEMA_VERSION_KEY, SCHEMA_VERSION)?;
            }
        }
        wtxn.commit()?;

        Ok(Self { env, profiles, idempotency, degraded, events, meta })
    }

    pub fn schema_version(&self) -> Result<String, NlFilterError> {
        let rtxn = self.env.read_txn()?;
        let version = self.meta.get(&rtxn, META_SCHEMA_VERSION_KEY)?.unwrap_or(SCHEMA_VERSION);
        Ok(version.to_string())
    }

    pub fn create_profile(
        &self,
        tenant_id: &str,
        actor: &str,
        idempotency_key: Option<&str>,
        req: CreateFilterProfileRequest,
    ) -> Result<(FilterProfile, bool), NlFilterError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(actor, "actor")?;
        validate_profile_fields(&req.name, &req.default_currency, req.min_confidence)?;

        let normalized_idemp = match idempotency_key {
            Some(k) => {
                let trimmed = k.trim();
                if trimmed.is_empty() {
                    return Err(NlFilterError::Validation(
                        "idempotency_key cannot be empty".to_string(),
                    ));
                }
                Some(trimmed)
            }
            None => None,
        };

        let request_hash = sha256_hex(&serde_json::to_vec(&req)?);
        let mut wtxn = self.env.write_txn()?;

        if let Some(key) = normalized_idemp {
            let idemp_db_key = composite_key(tenant_id, key);
            if let Some(existing_json) = self.idempotency.get(&wtxn, &idemp_db_key)? {
                let record: IdempotencyRecord = serde_json::from_str(existing_json)?;
                if record.request_hash != request_hash {
                    return Err(NlFilterError::Validation(
                        "idempotency key reused with different request payload".to_string(),
                    ));
                }
                let profile_key = composite_key(tenant_id, &record.profile_id);
                if let Some(profile_json) = self.profiles.get(&wtxn, &profile_key)? {
                    let profile: FilterProfile = serde_json::from_str(profile_json)?;
                    return Ok((profile, true));
                }
                return Err(NlFilterError::NotFound(format!(
                    "profile {} for idempotency key no longer exists",
                    record.profile_id
                )));
            }
        }

        let known_brands = normalize_terms(&req.known_brands);
        let known_colors = normalize_terms(&req.known_colors);
        let known_categories = normalize_terms(&req.known_categories);
        let default_currency = req.default_currency.trim().to_uppercase();
        let schema_fingerprint = compute_schema_fingerprint(
            &known_brands,
            &known_colors,
            &known_categories,
            &default_currency,
            req.min_confidence,
        )?;
        let now_ms = now_epoch_ms();
        let id = Uuid::new_v4().to_string();

        let profile = FilterProfile {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            name: req.name.trim().to_string(),
            known_brands,
            known_colors,
            known_categories,
            default_currency,
            min_confidence: req.min_confidence,
            version: 1,
            schema_fingerprint,
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
        };

        let profile_key = composite_key(tenant_id, &id);
        let profile_json = serde_json::to_string(&profile)?;
        self.profiles.put(&mut wtxn, &profile_key, &profile_json)?;

        if let Some(key) = normalized_idemp {
            let idemp_db_key = composite_key(tenant_id, key);
            let record = IdempotencyRecord { profile_id: id.clone(), request_hash };
            self.idempotency.put(&mut wtxn, &idemp_db_key, &serde_json::to_string(&record)?)?;
        }

        append_event(
            &self.events,
            &mut wtxn,
            tenant_id,
            "com.granola.nl_filter.profile.created",
            &id,
            serde_json::json!({
                "actor": actor,
                "name": profile.name,
                "version": profile.version,
                "schema_fingerprint": profile.schema_fingerprint,
            }),
            now_ms,
        )?;

        wtxn.commit()?;
        Ok((profile, false))
    }

    pub fn list_profiles(&self, tenant_id: &str) -> Result<Vec<FilterProfile>, NlFilterError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        let rtxn = self.env.read_txn()?;
        let prefix = tenant_prefix(tenant_id);
        let mut out = Vec::new();
        for item in self.profiles.prefix_iter(&rtxn, &prefix)? {
            let (_key, val) = item?;
            let profile: FilterProfile = serde_json::from_str(val)?;
            out.push(profile);
        }
        Ok(out)
    }

    pub fn get_profile(&self, tenant_id: &str, id: &str) -> Result<FilterProfile, NlFilterError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(id, "id")?;
        let rtxn = self.env.read_txn()?;
        let key = composite_key(tenant_id, id);
        let raw = self
            .profiles
            .get(&rtxn, &key)?
            .ok_or_else(|| NlFilterError::NotFound(format!("profile {id}")))?;
        Ok(serde_json::from_str(raw)?)
    }

    pub fn update_profile(
        &self,
        tenant_id: &str,
        actor: &str,
        id: &str,
        req: UpdateFilterProfileRequest,
    ) -> Result<FilterProfile, NlFilterError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(actor, "actor")?;
        validate_non_empty(id, "id")?;

        let mut wtxn = self.env.write_txn()?;
        let key = composite_key(tenant_id, id);
        let raw = self
            .profiles
            .get(&wtxn, &key)?
            .ok_or_else(|| NlFilterError::NotFound(format!("profile {id}")))?;
        let mut profile: FilterProfile = serde_json::from_str(raw)?;

        if profile.version != req.expected_version {
            return Err(NlFilterError::VersionConflict {
                expected: req.expected_version,
                actual: profile.version,
            });
        }

        if let Some(name) = req.name {
            profile.name = name.trim().to_string();
        }
        if let Some(known_brands) = req.known_brands {
            profile.known_brands = normalize_terms(&known_brands);
        }
        if let Some(known_colors) = req.known_colors {
            profile.known_colors = normalize_terms(&known_colors);
        }
        if let Some(known_categories) = req.known_categories {
            profile.known_categories = normalize_terms(&known_categories);
        }
        if let Some(default_currency) = req.default_currency {
            profile.default_currency = default_currency.trim().to_uppercase();
        }
        if let Some(min_confidence) = req.min_confidence {
            profile.min_confidence = min_confidence;
        }

        validate_profile_fields(&profile.name, &profile.default_currency, profile.min_confidence)?;

        profile.version += 1;
        profile.updated_at_ms = now_epoch_ms();
        profile.schema_fingerprint = compute_schema_fingerprint(
            &profile.known_brands,
            &profile.known_colors,
            &profile.known_categories,
            &profile.default_currency,
            profile.min_confidence,
        )?;

        self.profiles.put(&mut wtxn, &key, &serde_json::to_string(&profile)?)?;

        append_event(
            &self.events,
            &mut wtxn,
            tenant_id,
            "com.granola.nl_filter.profile.updated",
            id,
            serde_json::json!({
                "actor": actor,
                "version": profile.version,
                "schema_fingerprint": profile.schema_fingerprint,
            }),
            profile.updated_at_ms,
        )?;

        wtxn.commit()?;
        Ok(profile)
    }

    pub fn delete_profile(
        &self,
        tenant_id: &str,
        actor: &str,
        id: &str,
    ) -> Result<bool, NlFilterError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(actor, "actor")?;
        validate_non_empty(id, "id")?;

        let mut wtxn = self.env.write_txn()?;
        let key = composite_key(tenant_id, id);
        let existed = self.profiles.delete(&mut wtxn, &key)?;
        if !existed {
            return Ok(false);
        }

        // Cascading delete of idempotency records pointing to this profile so it cannot resurrect.
        let prefix = tenant_prefix(tenant_id);
        let mut stale_keys = Vec::new();
        for item in self.idempotency.prefix_iter(&wtxn, &prefix)? {
            let (idemp_key, val) = item?;
            let record: IdempotencyRecord = serde_json::from_str(val)?;
            if record.profile_id == id {
                stale_keys.push(idemp_key.to_string());
            }
        }
        for stale_key in stale_keys {
            self.idempotency.delete(&mut wtxn, &stale_key)?;
        }

        append_event(
            &self.events,
            &mut wtxn,
            tenant_id,
            "com.granola.nl_filter.profile.deleted",
            id,
            serde_json::json!({
                "actor": actor,
                "profile_id": id,
            }),
            now_epoch_ms(),
        )?;

        wtxn.commit()?;
        Ok(true)
    }

    pub fn extract_filters(
        &self,
        tenant_id: &str,
        actor: &str,
        req: ExtractFiltersRequest,
    ) -> Result<ExtractedFiltersResult, NlFilterError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(actor, "actor")?;
        validate_non_empty(&req.profile_id, "profile_id")?;
        validate_non_empty(&req.query, "query")?;

        let started = Instant::now();
        let rtxn = self.env.read_txn()?;
        if is_degraded_in_txn(&self.degraded, &rtxn, tenant_id)? {
            return Err(NlFilterError::DegradedMode(tenant_id.to_string()));
        }

        let profile_key = composite_key(tenant_id, &req.profile_id);
        let raw_profile = self
            .profiles
            .get(&rtxn, &profile_key)?
            .ok_or_else(|| NlFilterError::NotFound(format!("profile {}", req.profile_id)))?;
        let profile: FilterProfile = serde_json::from_str(raw_profile)?;
        drop(rtxn);

        let removed: HashSet<&str> = req.removed_chips.iter().map(String::as_str).collect();
        let (all_chips, residual_query) = parse_query_filters(&req.query, &profile);

        let chips: Vec<FacetChip> = all_chips
            .into_iter()
            .filter(|chip| {
                chip.confidence >= profile.min_confidence
                    && !removed.contains(chip.chip_id.as_str())
            })
            .collect();

        let filter_expression = build_filter_expression(&chips);
        let structured_filters = build_structured_filters(&chips);
        let query_hash = sha256_hex(req.query.trim().as_bytes());
        let parse_latency_us = started.elapsed().as_micros() as u64;

        let result = ExtractedFiltersResult {
            profile_id: profile.id.clone(),
            original_query: req.query.clone(),
            residual_query,
            filter_expression,
            structured_filters,
            chips,
            parse_latency_us,
            query_hash,
        };

        let mut wtxn = self.env.write_txn()?;
        append_event(
            &self.events,
            &mut wtxn,
            tenant_id,
            "com.granola.nl_filter.query.extracted",
            &profile.id,
            serde_json::json!({
                "actor": actor,
                "query_hash": result.query_hash,
                "chip_count": result.chips.len(),
                "removed_count": req.removed_chips.len(),
                "parse_latency_us": result.parse_latency_us,
            }),
            now_epoch_ms(),
        )?;
        wtxn.commit()?;

        Ok(result)
    }

    pub fn set_degraded_mode(
        &self,
        tenant_id: &str,
        actor: &str,
        enabled: bool,
    ) -> Result<bool, NlFilterError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(actor, "actor")?;

        let now_ms = now_epoch_ms();
        let mut wtxn = self.env.write_txn()?;
        let key = composite_key(tenant_id, "state");
        let record = DegradedRecord { enabled, updated_at_ms: now_ms };
        self.degraded.put(&mut wtxn, &key, &serde_json::to_string(&record)?)?;

        append_event(
            &self.events,
            &mut wtxn,
            tenant_id,
            "com.granola.nl_filter.degraded_mode.changed",
            tenant_id,
            serde_json::json!({
                "actor": actor,
                "enabled": enabled,
            }),
            now_ms,
        )?;
        wtxn.commit()?;
        Ok(enabled)
    }

    pub fn is_degraded(&self, tenant_id: &str) -> Result<bool, NlFilterError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        let rtxn = self.env.read_txn()?;
        is_degraded_in_txn(&self.degraded, &rtxn, tenant_id)
    }

    pub fn list_events(&self, tenant_id: &str) -> Result<Vec<CloudEventRecord>, NlFilterError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        let rtxn = self.env.read_txn()?;
        let prefix = tenant_prefix(tenant_id);
        let mut out = Vec::new();
        for item in self.events.prefix_iter(&rtxn, &prefix)? {
            let (_key, val) = item?;
            let event: CloudEventRecord = serde_json::from_str(val)?;
            out.push(event);
        }
        Ok(out)
    }
}

fn is_degraded_in_txn(
    degraded_db: &Database<'static, Str, Str>,
    rtxn: &heed::RoTxn<'_>,
    tenant_id: &str,
) -> Result<bool, NlFilterError> {
    let key = composite_key(tenant_id, "state");
    match degraded_db.get(rtxn, &key)? {
        Some(raw) => {
            let record: DegradedRecord = serde_json::from_str(raw)?;
            Ok(record.enabled)
        }
        None => Ok(false),
    }
}

fn append_event(
    events_db: &Database<'static, Str, Str>,
    wtxn: &mut heed::RwTxn<'_>,
    tenant_id: &str,
    event_type: &str,
    subject: &str,
    data: serde_json::Value,
    time_ms: u64,
) -> Result<(), NlFilterError> {
    let id = Uuid::new_v4().to_string();
    let event = CloudEventRecord {
        specversion: "1.0".to_string(),
        id: id.clone(),
        source: EVENT_SOURCE.to_string(),
        event_type: event_type.to_string(),
        subject: subject.to_string(),
        tenant_id: tenant_id.to_string(),
        time_ms,
        data,
    };
    let key = composite_key(tenant_id, &format!("{time_ms:020}-{id}"));
    events_db.put(wtxn, &key, &serde_json::to_string(&event)?)?;
    Ok(())
}

fn tenant_prefix(tenant_id: &str) -> String {
    format!("{tenant_id}::")
}

fn composite_key(tenant_id: &str, id: &str) -> String {
    format!("{tenant_id}::{id}")
}

fn validate_non_empty(value: &str, field: &str) -> Result<(), NlFilterError> {
    if value.trim().is_empty() {
        return Err(NlFilterError::Validation(format!("{field} cannot be empty")));
    }
    Ok(())
}

fn validate_profile_fields(
    name: &str,
    default_currency: &str,
    min_confidence: f64,
) -> Result<(), NlFilterError> {
    validate_non_empty(name, "name")?;
    validate_non_empty(default_currency, "default_currency")?;
    if !min_confidence.is_finite() || !(0.0..=1.0).contains(&min_confidence) {
        return Err(NlFilterError::Validation(
            "min_confidence must be between 0.0 and 1.0".to_string(),
        ));
    }
    Ok(())
}

fn normalize_terms(items: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for item in items {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lower = trimmed.to_lowercase();
        if seen.insert(lower) {
            out.push(trimmed.to_string());
        }
    }
    out
}

fn compute_schema_fingerprint(
    known_brands: &[String],
    known_colors: &[String],
    known_categories: &[String],
    default_currency: &str,
    min_confidence: f64,
) -> Result<String, NlFilterError> {
    let payload = serde_json::json!({
        "known_brands": known_brands,
        "known_colors": known_colors,
        "known_categories": known_categories,
        "default_currency": default_currency,
        "min_confidence": min_confidence,
    });
    Ok(sha256_hex(&serde_json::to_vec(&payload)?))
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn now_epoch_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

fn strip_token_punctuation(token: &str) -> &str {
    token.trim_matches(|c: char| matches!(c, ',' | '.' | ';' | ':' | '!' | '?' | '(' | ')'))
}

fn parse_number(token: &str) -> Option<f64> {
    let cleaned =
        strip_token_punctuation(token).trim_start_matches(['$', '€', '£', '¥']).replace(',', "");
    if cleaned.is_empty() {
        return None;
    }
    let val = cleaned.parse::<f64>().ok()?;
    if val.is_finite() {
        Some(val)
    } else {
        None
    }
}

fn number_to_json(v: f64) -> serde_json::Value {
    if (v - v.round()).abs() < 1e-9 && v >= i64::MIN as f64 && v <= i64::MAX as f64 {
        serde_json::json!(v.round() as i64)
    } else {
        serde_json::json!(v)
    }
}

fn format_number(v: f64) -> String {
    if (v - v.round()).abs() < 1e-9 && v >= i64::MIN as f64 && v <= i64::MAX as f64 {
        format!("{}", v.round() as i64)
    } else {
        format!("{v}")
    }
}

fn op_slug(op: &str) -> &'static str {
    match op {
        "=" => "eq",
        "<=" => "lte",
        ">=" => "gte",
        "<" => "lt",
        ">" => "gt",
        _ => "op",
    }
}

fn make_chip_id(field: &str, operator: &str, value_str: &str) -> String {
    let slug: String = value_str
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    let slug = slug.trim_matches('_');
    format!("{field}_{}_{slug}", op_slug(operator))
}

fn parse_query_filters(query: &str, profile: &FilterProfile) -> (Vec<FacetChip>, String) {
    let raw_tokens: Vec<&str> = query.split_whitespace().collect();
    let lower_tokens: Vec<String> =
        raw_tokens.iter().map(|t| strip_token_punctuation(t).to_lowercase()).collect();
    let mut consumed = vec![false; raw_tokens.len()];
    let mut chips = Vec::new();
    let currency = &profile.default_currency;

    // 1. Price range: "between $50 and $150"
    let mut i = 0;
    while i + 3 < raw_tokens.len() {
        if !consumed[i]
            && !consumed[i + 1]
            && !consumed[i + 2]
            && !consumed[i + 3]
            && lower_tokens[i] == "between"
            && lower_tokens[i + 2] == "and"
        {
            if let (Some(a), Some(b)) =
                (parse_number(raw_tokens[i + 1]), parse_number(raw_tokens[i + 3]))
            {
                let (low, high) = if a <= b { (a, b) } else { (b, a) };
                let low_str = format_number(low);
                let high_str = format_number(high);
                chips.push(FacetChip {
                    chip_id: make_chip_id("price", ">=", &low_str),
                    field: "price".to_string(),
                    operator: ">=".to_string(),
                    value: number_to_json(low),
                    display_label: format!("Price >= {low_str} {currency}"),
                    confidence: 0.98,
                    removable: true,
                });
                chips.push(FacetChip {
                    chip_id: make_chip_id("price", "<=", &high_str),
                    field: "price".to_string(),
                    operator: "<=".to_string(),
                    value: number_to_json(high),
                    display_label: format!("Price <= {high_str} {currency}"),
                    confidence: 0.98,
                    removable: true,
                });
                consumed[i] = true;
                consumed[i + 1] = true;
                consumed[i + 2] = true;
                consumed[i + 3] = true;
                i += 4;
                continue;
            }
        }
        i += 1;
    }

    // 2. Single price bounds: "under $100", "below 50", "over $200", "above 75"
    i = 0;
    while i + 1 < raw_tokens.len() {
        if !consumed[i] && !consumed[i + 1] {
            let op = match lower_tokens[i].as_str() {
                "under" | "below" => Some("<="),
                "over" | "above" => Some(">="),
                _ => None,
            };
            if let Some(operator) = op {
                if let Some(bound) = parse_number(raw_tokens[i + 1]) {
                    let bound_str = format_number(bound);
                    chips.push(FacetChip {
                        chip_id: make_chip_id("price", operator, &bound_str),
                        field: "price".to_string(),
                        operator: operator.to_string(),
                        value: number_to_json(bound),
                        display_label: format!("Price {operator} {bound_str} {currency}"),
                        confidence: 0.96,
                        removable: true,
                    });
                    consumed[i] = true;
                    consumed[i + 1] = true;
                    i += 2;
                    continue;
                }
            }
        }
        i += 1;
    }

    // 3. Rating: "rating >= 4", "rating > 4", "rating <= 3", "rating < 3", "rating = 5"
    i = 0;
    while i + 2 < raw_tokens.len() {
        if !consumed[i] && !consumed[i + 1] && !consumed[i + 2] && lower_tokens[i] == "rating" {
            let op = match lower_tokens[i + 1].as_str() {
                ">=" | ">" | "<=" | "<" | "=" => Some(lower_tokens[i + 1].as_str()),
                _ => None,
            };
            if let Some(operator) = op {
                if let Some(val) = parse_number(raw_tokens[i + 2]) {
                    let val_str = format_number(val);
                    chips.push(FacetChip {
                        chip_id: make_chip_id("rating", operator, &val_str),
                        field: "rating".to_string(),
                        operator: operator.to_string(),
                        value: number_to_json(val),
                        display_label: format!("Rating {operator} {val_str}"),
                        confidence: 0.97,
                        removable: true,
                    });
                    consumed[i] = true;
                    consumed[i + 1] = true;
                    consumed[i + 2] = true;
                    i += 3;
                    continue;
                }
            }
        }
        i += 1;
    }

    // 4. Stars: "4+ stars", "4.5+ stars", "4 stars"
    i = 0;
    while i + 1 < raw_tokens.len() {
        if !consumed[i]
            && !consumed[i + 1]
            && matches!(lower_tokens[i + 1].as_str(), "star" | "stars")
        {
            let num_tok = strip_token_punctuation(raw_tokens[i]);
            let (is_plus, num_part) = match num_tok.strip_suffix('+') {
                Some(rest) => (true, rest),
                None => (false, num_tok),
            };
            if let Some(val) = parse_number(num_part) {
                let operator = if is_plus { ">=" } else { "=" };
                let val_str = format_number(val);
                chips.push(FacetChip {
                    chip_id: make_chip_id("rating", operator, &val_str),
                    field: "rating".to_string(),
                    operator: operator.to_string(),
                    value: number_to_json(val),
                    display_label: format!("Rating {operator} {val_str}"),
                    confidence: 0.94,
                    removable: true,
                });
                consumed[i] = true;
                consumed[i + 1] = true;
                i += 2;
                continue;
            }
        }
        i += 1;
    }

    // 5. Numeric size: "size 10"
    i = 0;
    while i + 1 < raw_tokens.len() {
        if !consumed[i] && !consumed[i + 1] && lower_tokens[i] == "size" {
            if let Some(val) = parse_number(raw_tokens[i + 1]) {
                let val_str = format_number(val);
                chips.push(FacetChip {
                    chip_id: make_chip_id("size", "=", &val_str),
                    field: "size".to_string(),
                    operator: "=".to_string(),
                    value: number_to_json(val),
                    display_label: format!("Size {val_str}"),
                    confidence: 0.95,
                    removable: true,
                });
                consumed[i] = true;
                consumed[i + 1] = true;
                i += 2;
                continue;
            }
        }
        i += 1;
    }

    // 6. Dictionary matching: colors, brands, categories (longest phrase first).
    match_dictionary_terms(
        &lower_tokens,
        &mut consumed,
        &profile.known_colors,
        "color",
        "Color",
        0.93,
        &mut chips,
    );
    match_dictionary_terms(
        &lower_tokens,
        &mut consumed,
        &profile.known_brands,
        "brand",
        "Brand",
        0.95,
        &mut chips,
    );
    match_dictionary_terms(
        &lower_tokens,
        &mut consumed,
        &profile.known_categories,
        "category",
        "Category",
        0.92,
        &mut chips,
    );

    let residual_query = raw_tokens
        .iter()
        .enumerate()
        .filter_map(|(idx, tok)| if consumed[idx] { None } else { Some(*tok) })
        .collect::<Vec<_>>()
        .join(" ");

    (chips, residual_query)
}

fn match_dictionary_terms(
    lower_tokens: &[String],
    consumed: &mut [bool],
    dictionary: &[String],
    field: &str,
    label_prefix: &str,
    confidence: f64,
    chips: &mut Vec<FacetChip>,
) {
    let mut phrases: Vec<(Vec<String>, &str)> = dictionary
        .iter()
        .map(|entry| {
            let parts: Vec<String> = entry
                .split_whitespace()
                .map(|p| strip_token_punctuation(p).to_lowercase())
                .filter(|p| !p.is_empty())
                .collect();
            (parts, entry.as_str())
        })
        .filter(|(parts, _)| !parts.is_empty())
        .collect();

    phrases.sort_by_key(|a| std::cmp::Reverse(a.0.len()));

    for (parts, canonical) in phrases {
        let len = parts.len();
        if len > lower_tokens.len() {
            continue;
        }
        let mut idx = 0;
        while idx + len <= lower_tokens.len() {
            let free = consumed[idx..idx + len].iter().all(|&c| !c);
            let matches = free && lower_tokens[idx..idx + len] == parts[..];
            if matches {
                for slot in &mut consumed[idx..idx + len] {
                    *slot = true;
                }
                let chip_id = make_chip_id(field, "=", canonical);
                if !chips.iter().any(|c| c.chip_id == chip_id) {
                    chips.push(FacetChip {
                        chip_id,
                        field: field.to_string(),
                        operator: "=".to_string(),
                        value: serde_json::Value::String(canonical.to_string()),
                        display_label: format!("{label_prefix}: {canonical}"),
                        confidence,
                        removable: true,
                    });
                }
                idx += len;
            } else {
                idx += 1;
            }
        }
    }
}

fn build_filter_expression(chips: &[FacetChip]) -> String {
    chips
        .iter()
        .map(|chip| {
            let val_str = match &chip.value {
                serde_json::Value::String(s) => format!("\"{s}\""),
                other => other.to_string(),
            };
            format!("{} {} {val_str}", chip.field, chip.operator)
        })
        .collect::<Vec<_>>()
        .join(" AND ")
}

fn build_structured_filters(chips: &[FacetChip]) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    for chip in chips {
        let key = op_slug(&chip.operator).to_string();
        if chip.operator == "=" {
            let entry = map
                .entry(chip.field.clone())
                .or_insert_with(|| serde_json::Value::Array(Vec::new()));
            if let serde_json::Value::Array(arr) = entry {
                arr.push(chip.value.clone());
            }
        } else {
            let entry = map
                .entry(chip.field.clone())
                .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));
            if let serde_json::Value::Object(obj) = entry {
                obj.insert(key, chip.value.clone());
            }
        }
    }
    serde_json::Value::Object(map)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn sample_req() -> CreateFilterProfileRequest {
        CreateFilterProfileRequest {
            name: "Retail Search".to_string(),
            known_brands: vec!["Nike".to_string(), "Adidas".to_string()],
            known_colors: vec!["red".to_string(), "blue".to_string()],
            known_categories: vec!["running shoes".to_string(), "shoes".to_string()],
            default_currency: "USD".to_string(),
            min_confidence: 0.7,
        }
    }

    fn open_store() -> (tempfile::TempDir, NlFilterStore) {
        let dir = tempdir().unwrap();
        let store = NlFilterStore::open(dir.path()).unwrap();
        (dir, store)
    }

    #[test]
    fn crud_lifecycle_and_schema_version() {
        let (_dir, store) = open_store();
        assert_eq!(store.schema_version().unwrap(), "v1");

        let (created, replayed) =
            store.create_profile("tenant-a", "alice", None, sample_req()).unwrap();
        assert!(!replayed);
        assert_eq!(created.version, 1);
        assert_eq!(created.schema_fingerprint.len(), 64);

        let fetched = store.get_profile("tenant-a", &created.id).unwrap();
        assert_eq!(fetched, created);

        let listed = store.list_profiles("tenant-a").unwrap();
        assert_eq!(listed.len(), 1);

        let updated = store
            .update_profile(
                "tenant-a",
                "alice",
                &created.id,
                UpdateFilterProfileRequest {
                    expected_version: 1,
                    name: Some("Retail Search v2".to_string()),
                    default_currency: Some("eur".to_string()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(updated.version, 2);
        assert_eq!(updated.name, "Retail Search v2");
        assert_eq!(updated.default_currency, "EUR");
        assert_ne!(updated.schema_fingerprint, created.schema_fingerprint);

        assert!(store.delete_profile("tenant-a", "alice", &created.id).unwrap());
        assert!(!store.delete_profile("tenant-a", "alice", &created.id).unwrap());
        assert!(matches!(
            store.get_profile("tenant-a", &created.id),
            Err(NlFilterError::NotFound(_))
        ));

        let events = store.list_events("tenant-a").unwrap();
        assert_eq!(events.len(), 3);
        assert_eq!(events[0].specversion, "1.0");
    }

    #[test]
    fn idempotency_replays_and_rejects_mismatched_payload() {
        let (_dir, store) = open_store();
        let req = sample_req();

        let (first, replayed1) =
            store.create_profile("tenant-a", "alice", Some("idem-1"), req.clone()).unwrap();
        let (second, replayed2) =
            store.create_profile("tenant-a", "alice", Some("idem-1"), req).unwrap();
        assert!(!replayed1);
        assert!(replayed2);
        assert_eq!(first.id, second.id);

        let mut different = sample_req();
        different.name = "Different".to_string();
        assert!(matches!(
            store.create_profile("tenant-a", "alice", Some("idem-1"), different),
            Err(NlFilterError::Validation(_))
        ));
    }

    #[test]
    fn version_conflict_returns_error() {
        let (_dir, store) = open_store();
        let (profile, _) = store.create_profile("tenant-a", "alice", None, sample_req()).unwrap();

        let err = store
            .update_profile(
                "tenant-a",
                "alice",
                &profile.id,
                UpdateFilterProfileRequest {
                    expected_version: 99,
                    name: Some("Stale Update".to_string()),
                    ..Default::default()
                },
            )
            .unwrap_err();

        assert!(matches!(err, NlFilterError::VersionConflict { expected: 99, actual: 1 }));
    }

    #[test]
    fn tenant_isolation_enforced() {
        let (_dir, store) = open_store();
        let (profile_a, _) = store.create_profile("tenant-a", "alice", None, sample_req()).unwrap();

        assert!(store.list_profiles("tenant-b").unwrap().is_empty());
        assert!(matches!(
            store.get_profile("tenant-b", &profile_a.id),
            Err(NlFilterError::NotFound(_))
        ));
        assert!(store.list_events("tenant-b").unwrap().is_empty());
        assert!(!store.delete_profile("tenant-b", "bob", &profile_a.id).unwrap());
        assert!(store.get_profile("tenant-a", &profile_a.id).is_ok());
    }

    #[test]
    fn degraded_mode_blocks_extraction_per_tenant() {
        let (_dir, store) = open_store();
        let (profile_a, _) = store.create_profile("tenant-a", "alice", None, sample_req()).unwrap();
        let (profile_b, _) = store.create_profile("tenant-b", "bob", None, sample_req()).unwrap();

        assert!(!store.is_degraded("tenant-a").unwrap());
        assert!(store.set_degraded_mode("tenant-a", "ops", true).unwrap());
        assert!(store.is_degraded("tenant-a").unwrap());
        assert!(!store.is_degraded("tenant-b").unwrap());

        let err = store
            .extract_filters(
                "tenant-a",
                "alice",
                ExtractFiltersRequest {
                    profile_id: profile_a.id.clone(),
                    query: "red Nike shoes under $100".to_string(),
                    removed_chips: vec![],
                },
            )
            .unwrap_err();
        assert!(matches!(err, NlFilterError::DegradedMode(_)));

        let ok = store
            .extract_filters(
                "tenant-b",
                "bob",
                ExtractFiltersRequest {
                    profile_id: profile_b.id,
                    query: "blue shoes".to_string(),
                    removed_chips: vec![],
                },
            )
            .unwrap();
        assert_eq!(ok.chips.len(), 2);

        store.set_degraded_mode("tenant-a", "ops", false).unwrap();
        assert!(store
            .extract_filters(
                "tenant-a",
                "alice",
                ExtractFiltersRequest {
                    profile_id: profile_a.id,
                    query: "red shoes".to_string(),
                    removed_chips: vec![],
                },
            )
            .is_ok());
    }

    #[test]
    fn cascading_delete_prevents_idempotency_resurrection() {
        let (_dir, store) = open_store();
        let req = sample_req();

        let (profile, replayed) =
            store.create_profile("tenant-a", "alice", Some("idem-del"), req.clone()).unwrap();
        assert!(!replayed);

        assert!(store.delete_profile("tenant-a", "alice", &profile.id).unwrap());

        // Reusing the idempotency key creates a fresh profile instead of resurrecting the deleted ID.
        let (recreated, replayed_after_delete) =
            store.create_profile("tenant-a", "alice", Some("idem-del"), req).unwrap();
        assert!(!replayed_after_delete);
        assert_ne!(recreated.id, profile.id);
    }

    #[test]
    fn extract_nl_filters_with_color_brand_category_price_size() {
        let (_dir, store) = open_store();
        let (profile, _) = store.create_profile("tenant-a", "alice", None, sample_req()).unwrap();

        let res = store
            .extract_filters(
                "tenant-a",
                "alice",
                ExtractFiltersRequest {
                    profile_id: profile.id,
                    query: "red Nike running shoes under $100 size 10".to_string(),
                    removed_chips: vec![],
                },
            )
            .unwrap();

        assert_eq!(res.residual_query, "");
        assert_eq!(res.chips.len(), 5);
        assert_eq!(res.query_hash.len(), 64);
        assert!(res.filter_expression.contains("price <= 100"));
        assert!(res.filter_expression.contains("size = 10"));
        assert!(res.filter_expression.contains("color = \"red\""));
        assert!(res.filter_expression.contains("brand = \"Nike\""));
        assert!(res.filter_expression.contains("category = \"running shoes\""));
        assert_eq!(res.structured_filters["price"]["lte"], serde_json::json!(100));
        assert_eq!(res.structured_filters["size"][0], serde_json::json!(10));
    }

    #[test]
    fn extract_range_and_rating_and_residual_query() {
        let (_dir, store) = open_store();
        let (profile, _) = store.create_profile("tenant-a", "alice", None, sample_req()).unwrap();

        let res = store
            .extract_filters(
                "tenant-a",
                "alice",
                ExtractFiltersRequest {
                    profile_id: profile.id,
                    query: "waterproof trail between $50 and $150 4+ stars".to_string(),
                    removed_chips: vec![],
                },
            )
            .unwrap();

        assert_eq!(res.residual_query, "waterproof trail");
        assert_eq!(res.structured_filters["price"]["gte"], serde_json::json!(50));
        assert_eq!(res.structured_filters["price"]["lte"], serde_json::json!(150));
        assert_eq!(res.structured_filters["rating"]["gte"], serde_json::json!(4));
    }

    #[test]
    fn extract_respects_removed_chips() {
        let (_dir, store) = open_store();
        let (profile, _) = store.create_profile("tenant-a", "alice", None, sample_req()).unwrap();

        let initial = store
            .extract_filters(
                "tenant-a",
                "alice",
                ExtractFiltersRequest {
                    profile_id: profile.id.clone(),
                    query: "red Nike shoes over $200 rating >= 4".to_string(),
                    removed_chips: vec![],
                },
            )
            .unwrap();
        let color_chip_id =
            initial.chips.iter().find(|c| c.field == "color").unwrap().chip_id.clone();

        let filtered = store
            .extract_filters(
                "tenant-a",
                "alice",
                ExtractFiltersRequest {
                    profile_id: profile.id,
                    query: "red Nike shoes over $200 rating >= 4".to_string(),
                    removed_chips: vec![color_chip_id.clone()],
                },
            )
            .unwrap();

        assert_eq!(filtered.chips.len(), initial.chips.len() - 1);
        assert!(filtered.chips.iter().all(|c| c.chip_id != color_chip_id));
        assert!(!filtered.filter_expression.contains("color ="));
    }
}
