//! R24-F69: Embedded Local WASM & Mobile Edge Search SDK.
//!
//! ACID LMDB-backed store for edge SDK build profiles, bundle size budget
//! enforcement, deterministic offline inverted-index bundle compilation with
//! SHA-256 digests, local BM25-style query scoring, per-tenant degraded-mode
//! gating, optimistic locking, idempotency, and immutable CloudEvents 1.0 logs.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use heed::{types::Str, CommitOrAbort, Database, Env, EnvOpenOptions, WithoutTls};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub const FEATURE_ID: &str = "R24-F69";
pub const EVENT_SOURCE: &str = "granola://wasm-edge-sdk/r24-f69";

const DB_PROFILES: &str = "granola_wasm_edge_sdk_f69_profiles";
const DB_IDEMP: &str = "granola_wasm_edge_sdk_f69_idemp";
const DB_BUNDLES: &str = "granola_wasm_edge_sdk_f69_bundles";
const DB_EVENTS: &str = "granola_wasm_edge_sdk_f69_events";
const DB_DEGRADED: &str = "granola_wasm_edge_sdk_f69_degraded";

const BASE_BUNDLE_KB: u32 = 420;
const DEFAULT_MAX_BUNDLE_KB: u32 = 2048;
const ALLOWED_PLATFORMS: &[&str] = &["wasm32", "ios-uniffi", "android-uniffi", "desktop-native"];

const BM25_K1: f64 = 1.2;
const BM25_B: f64 = 0.75;
const TITLE_TERM_WEIGHT: usize = 2;

#[derive(Debug, Error)]
pub enum WasmEdgeSdkError {
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("version conflict: expected {expected}, actual {actual}")]
    VersionConflict { expected: u64, actual: u64 },
    #[error("budget exceeded: {0}")]
    BudgetExceeded(String),
    #[error("degraded: {0}")]
    Degraded(String),
    #[error("storage error: {0}")]
    Storage(String),
}

impl From<heed::Error> for WasmEdgeSdkError {
    fn from(err: heed::Error) -> Self {
        Self::Storage(err.to_string())
    }
}

impl From<serde_json::Error> for WasmEdgeSdkError {
    fn from(err: serde_json::Error) -> Self {
        Self::Storage(format!("serialization error: {err}"))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EdgeSdkProfile {
    pub id: String,
    pub tenant_id: String,
    pub name: String,
    pub target_platform: String,
    pub feature_flags: Vec<String>,
    pub max_bundle_kb: u32,
    pub estimated_bundle_kb: u32,
    pub on_device_only: bool,
    pub active: bool,
    pub version: u64,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateEdgeSdkProfileRequest {
    pub name: String,
    pub target_platform: String,
    pub feature_flags: Vec<String>,
    pub max_bundle_kb: Option<u32>,
    pub on_device_only: Option<bool>,
    pub active: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateEdgeSdkProfileRequest {
    pub expected_version: u64,
    pub name: Option<String>,
    pub feature_flags: Option<Vec<String>>,
    pub max_bundle_kb: Option<u32>,
    pub active: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalEdgeDoc {
    pub doc_id: String,
    pub title: String,
    pub body: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BuildOfflineBundleRequest {
    pub documents: Vec<LocalEdgeDoc>,
    pub sample_query: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalSearchHit {
    pub doc_id: String,
    pub title: String,
    pub score: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BuildOfflineBundleResponse {
    pub profile_id: String,
    pub target_platform: String,
    pub estimated_bundle_kb: u32,
    pub within_budget: bool,
    pub doc_count: usize,
    pub bundle_sha256: String,
    pub sample_hits: Vec<LocalSearchHit>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WasmSdkCloudEvent {
    pub specversion: String,
    pub id: String,
    pub source: String,
    pub event_type: String,
    pub tenant_id: String,
    pub subject: String,
    pub time_ms: i64,
    pub data: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WasmSdkDegradedState {
    pub tenant_id: String,
    pub degraded: bool,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredBundleManifest {
    profile_id: String,
    target_platform: String,
    estimated_bundle_kb: u32,
    doc_count: usize,
    bundle_sha256: String,
    built_at_ms: i64,
}

#[derive(Debug, Clone, Serialize)]
struct CanonicalPosting {
    doc_id: String,
    tf: usize,
}

#[derive(Debug, Clone, Serialize)]
struct CanonicalOfflineBundle {
    profile_id: String,
    target_platform: String,
    feature_flags: Vec<String>,
    on_device_only: bool,
    doc_count: usize,
    documents: Vec<LocalEdgeDoc>,
    inverted_index: BTreeMap<String, Vec<CanonicalPosting>>,
}

pub struct WasmEdgeSdkStore {
    env: Env<WithoutTls>,
    profiles: Database<'static, Str, Str>,
    idemp: Database<'static, Str, Str>,
    bundles: Database<'static, Str, Str>,
    events: Database<'static, Str, Str>,
    degraded: Database<'static, Str, Str>,
}

impl WasmEdgeSdkStore {
    pub fn open<P: AsRef<Path>>(dir: P) -> Result<Self, WasmEdgeSdkError> {
        let path = dir.as_ref();
        fs::create_dir_all(path)
            .map_err(|e| WasmEdgeSdkError::Storage(format!("failed to create dir: {e}")))?;

        let env = unsafe {
            EnvOpenOptions::new()
                .read_txn_without_tls()
                .map_size(64 * 1024 * 1024)
                .max_dbs(8)
                .open(path)?
        };

        let wtxn = env.write_txn()?;
        let CommitOrAbort::Commit((profiles, idemp, bundles, events, degraded)) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, heed::Error> {
                let profiles = dbo.create_database::<Str, Str>(wtxn, Some(DB_PROFILES))?;
                let idemp = dbo.create_database::<Str, Str>(wtxn, Some(DB_IDEMP))?;
                let bundles = dbo.create_database::<Str, Str>(wtxn, Some(DB_BUNDLES))?;
                let events = dbo.create_database::<Str, Str>(wtxn, Some(DB_EVENTS))?;
                let degraded = dbo.create_database::<Str, Str>(wtxn, Some(DB_DEGRADED))?;
                Ok(CommitOrAbort::<_, ()>::Commit((profiles, idemp, bundles, events, degraded)))
            })?
        else {
            return Err(WasmEdgeSdkError::Storage("aborted db init".into()));
        };

        Ok(Self { env, profiles, idemp, bundles, events, degraded })
    }

    pub fn list_profiles(&self, tenant_id: &str) -> Result<Vec<EdgeSdkProfile>, WasmEdgeSdkError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        let rtxn = self.env.read_txn()?;
        let prefix = format!("{tenant_id}::");
        let mut out = Vec::new();
        for item in self.profiles.prefix_iter(&rtxn, &prefix)? {
            let (_key, val) = item?;
            let profile: EdgeSdkProfile = serde_json::from_str(val)?;
            out.push(profile);
        }
        out.sort_by(|a, b| a.created_at_ms.cmp(&b.created_at_ms).then_with(|| a.id.cmp(&b.id)));
        Ok(out)
    }

    pub fn get_profile(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<EdgeSdkProfile, WasmEdgeSdkError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(id, "id")?;
        let rtxn = self.env.read_txn()?;
        let key = tenant_key(tenant_id, id);
        let raw = self
            .profiles
            .get(&rtxn, &key)?
            .ok_or_else(|| WasmEdgeSdkError::NotFound(format!("profile {id}")))?;
        Ok(serde_json::from_str(raw)?)
    }

    pub fn create_profile(
        &self,
        tenant_id: &str,
        actor: &str,
        idempotency_key: Option<&str>,
        req: CreateEdgeSdkProfileRequest,
    ) -> Result<EdgeSdkProfile, WasmEdgeSdkError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(actor, "actor")?;
        let name = req.name.trim();
        validate_non_empty(name, "name")?;
        let target_platform = normalize_platform(&req.target_platform)?;
        let feature_flags = normalize_feature_flags(req.feature_flags);
        let max_bundle_kb = req.max_bundle_kb.unwrap_or(DEFAULT_MAX_BUNDLE_KB);
        if max_bundle_kb == 0 {
            return Err(WasmEdgeSdkError::InvalidInput("max_bundle_kb must be > 0".to_string()));
        }
        let estimated_bundle_kb = estimate_bundle_kb(&feature_flags);
        if estimated_bundle_kb > max_bundle_kb {
            return Err(WasmEdgeSdkError::BudgetExceeded(format!(
                "estimated bundle {estimated_bundle_kb}KB exceeds max_bundle_kb {max_bundle_kb}KB"
            )));
        }

        let mut wtxn = self.env.write_txn()?;
        self.ensure_not_degraded(&wtxn, tenant_id)?;

        let normalized_idemp = idempotency_key.map(str::trim).filter(|k| !k.is_empty());
        if let Some(ikey_raw) = normalized_idemp {
            let ikey = tenant_key(tenant_id, ikey_raw);
            if let Some(existing_id) = self.idemp.get(&wtxn, &ikey)? {
                let pkey = tenant_key(tenant_id, existing_id);
                if let Some(raw) = self.profiles.get(&wtxn, &pkey)? {
                    return Ok(serde_json::from_str(raw)?);
                }
            }
        }

        let now = now_ms();
        let id = Uuid::new_v4().to_string();
        let profile = EdgeSdkProfile {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            name: name.to_string(),
            target_platform,
            feature_flags,
            max_bundle_kb,
            estimated_bundle_kb,
            on_device_only: req.on_device_only.unwrap_or(true),
            active: req.active.unwrap_or(true),
            version: 1,
            created_at_ms: now,
            updated_at_ms: now,
        };

        let pkey = tenant_key(tenant_id, &id);
        let serialized = serde_json::to_string(&profile)?;
        self.profiles.put(&mut wtxn, &pkey, &serialized)?;

        if let Some(ikey_raw) = normalized_idemp {
            let ikey = tenant_key(tenant_id, ikey_raw);
            self.idemp.put(&mut wtxn, &ikey, &id)?;
        }

        self.append_event(
            &mut wtxn,
            tenant_id,
            "granola.wasm_edge_sdk.profile.created",
            &id,
            serde_json::json!({
                "actor": actor,
                "target_platform": profile.target_platform,
                "estimated_bundle_kb": profile.estimated_bundle_kb,
                "max_bundle_kb": profile.max_bundle_kb,
                "on_device_only": profile.on_device_only,
                "version": profile.version,
            }),
        )?;

        wtxn.commit()?;
        Ok(profile)
    }

    pub fn update_profile(
        &self,
        tenant_id: &str,
        actor: &str,
        id: &str,
        req: UpdateEdgeSdkProfileRequest,
    ) -> Result<EdgeSdkProfile, WasmEdgeSdkError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(actor, "actor")?;
        validate_non_empty(id, "id")?;

        let mut wtxn = self.env.write_txn()?;
        self.ensure_not_degraded(&wtxn, tenant_id)?;

        let pkey = tenant_key(tenant_id, id);
        let raw = self
            .profiles
            .get(&wtxn, &pkey)?
            .ok_or_else(|| WasmEdgeSdkError::NotFound(format!("profile {id}")))?;
        let mut profile: EdgeSdkProfile = serde_json::from_str(raw)?;

        if profile.version != req.expected_version {
            return Err(WasmEdgeSdkError::VersionConflict {
                expected: req.expected_version,
                actual: profile.version,
            });
        }

        if let Some(name) = req.name {
            let trimmed = name.trim();
            validate_non_empty(trimmed, "name")?;
            profile.name = trimmed.to_string();
        }
        if let Some(flags) = req.feature_flags {
            profile.feature_flags = normalize_feature_flags(flags);
        }
        if let Some(max_kb) = req.max_bundle_kb {
            if max_kb == 0 {
                return Err(WasmEdgeSdkError::InvalidInput(
                    "max_bundle_kb must be > 0".to_string(),
                ));
            }
            profile.max_bundle_kb = max_kb;
        }
        if let Some(active) = req.active {
            profile.active = active;
        }

        let estimated_bundle_kb = estimate_bundle_kb(&profile.feature_flags);
        if estimated_bundle_kb > profile.max_bundle_kb {
            return Err(WasmEdgeSdkError::BudgetExceeded(format!(
                "estimated bundle {estimated_bundle_kb}KB exceeds max_bundle_kb {}KB",
                profile.max_bundle_kb
            )));
        }
        profile.estimated_bundle_kb = estimated_bundle_kb;
        profile.version += 1;
        profile.updated_at_ms = now_ms();

        let serialized = serde_json::to_string(&profile)?;
        self.profiles.put(&mut wtxn, &pkey, &serialized)?;

        self.append_event(
            &mut wtxn,
            tenant_id,
            "granola.wasm_edge_sdk.profile.updated",
            id,
            serde_json::json!({
                "actor": actor,
                "estimated_bundle_kb": profile.estimated_bundle_kb,
                "max_bundle_kb": profile.max_bundle_kb,
                "active": profile.active,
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
    ) -> Result<(), WasmEdgeSdkError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(actor, "actor")?;
        validate_non_empty(id, "id")?;

        let mut wtxn = self.env.write_txn()?;
        self.ensure_not_degraded(&wtxn, tenant_id)?;

        let pkey = tenant_key(tenant_id, id);
        if !self.profiles.delete(&mut wtxn, &pkey)? {
            return Err(WasmEdgeSdkError::NotFound(format!("profile {id}")));
        }

        // Cascade delete bundle manifest and any idempotency mappings referencing this profile.
        self.bundles.delete(&mut wtxn, &pkey)?;
        let prefix = format!("{tenant_id}::");
        let idemp_keys_to_delete: Vec<String> = self
            .idemp
            .prefix_iter(&wtxn, &prefix)?
            .filter_map(|item| {
                let (k, v) = item.ok()?;
                if v == id {
                    Some(k.to_string())
                } else {
                    None
                }
            })
            .collect();
        for k in idemp_keys_to_delete {
            self.idemp.delete(&mut wtxn, &k)?;
        }

        self.append_event(
            &mut wtxn,
            tenant_id,
            "granola.wasm_edge_sdk.profile.deleted",
            id,
            serde_json::json!({ "actor": actor }),
        )?;

        wtxn.commit()?;
        Ok(())
    }

    pub fn build_offline_bundle(
        &self,
        tenant_id: &str,
        actor: &str,
        id: &str,
        req: BuildOfflineBundleRequest,
    ) -> Result<BuildOfflineBundleResponse, WasmEdgeSdkError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(actor, "actor")?;
        validate_non_empty(id, "id")?;

        for doc in &req.documents {
            validate_non_empty(doc.doc_id.trim(), "doc_id")?;
        }

        let mut wtxn = self.env.write_txn()?;
        self.ensure_not_degraded(&wtxn, tenant_id)?;

        let pkey = tenant_key(tenant_id, id);
        let raw = self
            .profiles
            .get(&wtxn, &pkey)?
            .ok_or_else(|| WasmEdgeSdkError::NotFound(format!("profile {id}")))?;
        let profile: EdgeSdkProfile = serde_json::from_str(raw)?;

        let mut docs = req.documents;
        docs.sort_by(|a, b| a.doc_id.cmp(&b.doc_id));

        let (inverted_index, doc_lengths, total_len) = build_inverted_index(&docs);

        let canonical_bundle = CanonicalOfflineBundle {
            profile_id: profile.id.clone(),
            target_platform: profile.target_platform.clone(),
            feature_flags: profile.feature_flags.clone(),
            on_device_only: profile.on_device_only,
            doc_count: docs.len(),
            documents: docs.clone(),
            inverted_index: inverted_index.clone(),
        };
        let bundle_bytes = serde_json::to_vec(&canonical_bundle)?;
        let bundle_sha256 = sha256_hex(&bundle_bytes);

        let within_budget = profile.estimated_bundle_kb <= profile.max_bundle_kb;
        let sample_hits = match req.sample_query.as_deref().map(str::trim) {
            Some(query) if !query.is_empty() => {
                score_bm25_local(&docs, &inverted_index, &doc_lengths, total_len, query)
            }
            _ => Vec::new(),
        };

        let manifest = StoredBundleManifest {
            profile_id: profile.id.clone(),
            target_platform: profile.target_platform.clone(),
            estimated_bundle_kb: profile.estimated_bundle_kb,
            doc_count: docs.len(),
            bundle_sha256: bundle_sha256.clone(),
            built_at_ms: now_ms(),
        };
        let manifest_json = serde_json::to_string(&manifest)?;
        self.bundles.put(&mut wtxn, &pkey, &manifest_json)?;

        self.append_event(
            &mut wtxn,
            tenant_id,
            "granola.wasm_edge_sdk.bundle.built",
            id,
            serde_json::json!({
                "actor": actor,
                "target_platform": profile.target_platform,
                "doc_count": docs.len(),
                "estimated_bundle_kb": profile.estimated_bundle_kb,
                "within_budget": within_budget,
                "bundle_sha256": bundle_sha256,
            }),
        )?;

        wtxn.commit()?;

        Ok(BuildOfflineBundleResponse {
            profile_id: profile.id,
            target_platform: profile.target_platform,
            estimated_bundle_kb: profile.estimated_bundle_kb,
            within_budget,
            doc_count: docs.len(),
            bundle_sha256,
            sample_hits,
        })
    }

    pub fn list_events(&self, tenant_id: &str) -> Result<Vec<WasmSdkCloudEvent>, WasmEdgeSdkError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        let rtxn = self.env.read_txn()?;
        let prefix = format!("{tenant_id}::");
        let mut out = Vec::new();
        for item in self.events.prefix_iter(&rtxn, &prefix)? {
            let (_key, val) = item?;
            let evt: WasmSdkCloudEvent = serde_json::from_str(val)?;
            out.push(evt);
        }
        out.sort_by(|a, b| a.time_ms.cmp(&b.time_ms).then_with(|| a.id.cmp(&b.id)));
        Ok(out)
    }

    pub fn set_degraded(
        &self,
        tenant_id: &str,
        actor: &str,
        degraded: bool,
    ) -> Result<WasmSdkDegradedState, WasmEdgeSdkError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(actor, "actor")?;

        let mut wtxn = self.env.write_txn()?;
        let now = now_ms();
        let state =
            WasmSdkDegradedState { tenant_id: tenant_id.to_string(), degraded, updated_at_ms: now };
        let key = tenant_key(tenant_id, "state");
        let serialized = serde_json::to_string(&state)?;
        self.degraded.put(&mut wtxn, &key, &serialized)?;

        self.append_event(
            &mut wtxn,
            tenant_id,
            "granola.wasm_edge_sdk.degraded.changed",
            tenant_id,
            serde_json::json!({
                "actor": actor,
                "degraded": degraded,
            }),
        )?;

        wtxn.commit()?;
        Ok(state)
    }

    pub fn is_degraded(&self, tenant_id: &str) -> Result<bool, WasmEdgeSdkError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        let rtxn = self.env.read_txn()?;
        self.read_degraded(&rtxn, tenant_id)
    }

    fn read_degraded(
        &self,
        txn: &heed::RoTxn<'_>,
        tenant_id: &str,
    ) -> Result<bool, WasmEdgeSdkError> {
        let key = tenant_key(tenant_id, "state");
        match self.degraded.get(txn, &key)? {
            Some(raw) => {
                let state: WasmSdkDegradedState = serde_json::from_str(raw)?;
                Ok(state.degraded)
            }
            None => Ok(false),
        }
    }

    fn ensure_not_degraded(
        &self,
        txn: &heed::RoTxn<'_>,
        tenant_id: &str,
    ) -> Result<(), WasmEdgeSdkError> {
        if self.read_degraded(txn, tenant_id)? {
            return Err(WasmEdgeSdkError::Degraded(format!(
                "tenant {tenant_id} is in degraded mode"
            )));
        }
        Ok(())
    }

    fn append_event(
        &self,
        wtxn: &mut heed::RwTxn<'_>,
        tenant_id: &str,
        event_type: &str,
        subject: &str,
        data: serde_json::Value,
    ) -> Result<(), WasmEdgeSdkError> {
        let time_ms = now_ms();
        let id = Uuid::new_v4().to_string();
        let event = WasmSdkCloudEvent {
            specversion: "1.0".to_string(),
            id: id.clone(),
            source: EVENT_SOURCE.to_string(),
            event_type: event_type.to_string(),
            tenant_id: tenant_id.to_string(),
            subject: subject.to_string(),
            time_ms,
            data,
        };
        let key = format!("{tenant_id}::{time_ms:020}::{id}");
        let serialized = serde_json::to_string(&event)?;
        self.events.put(wtxn, &key, &serialized)?;
        Ok(())
    }
}

fn validate_non_empty(value: &str, field: &str) -> Result<(), WasmEdgeSdkError> {
    if value.trim().is_empty() {
        return Err(WasmEdgeSdkError::InvalidInput(format!("{field} must not be empty")));
    }
    Ok(())
}

fn tenant_key(tenant_id: &str, id: &str) -> String {
    format!("{tenant_id}::{id}")
}

fn now_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

fn normalize_platform(raw: &str) -> Result<String, WasmEdgeSdkError> {
    let platform = raw.trim().to_ascii_lowercase();
    if ALLOWED_PLATFORMS.contains(&platform.as_str()) {
        Ok(platform)
    } else {
        Err(WasmEdgeSdkError::InvalidInput(format!(
            "unsupported target_platform '{raw}'; expected one of: {}",
            ALLOWED_PLATFORMS.join(", ")
        )))
    }
}

fn normalize_feature_flags(flags: Vec<String>) -> Vec<String> {
    let unique: BTreeSet<String> = flags
        .into_iter()
        .map(|f| f.trim().to_ascii_lowercase())
        .filter(|f| !f.is_empty())
        .collect();
    unique.into_iter().collect()
}

fn feature_flag_weight_kb(flag: &str) -> u32 {
    match flag {
        "bm25" => 64,
        "compression-lz4" => 72,
        "synonyms" => 88,
        "prefix-search" => 96,
        "stemming" => 104,
        "geo" => 112,
        "typo-tolerance" => 128,
        "facets" => 140,
        "simd" => 150,
        "offline-sync" => 160,
        "encryption" => 180,
        "uniffi-bridge" => 220,
        "vector-bq" => 640,
        "vector-hnsw" => 1024,
        _ => 96,
    }
}

fn estimate_bundle_kb(feature_flags: &[String]) -> u32 {
    feature_flags
        .iter()
        .fold(BASE_BUNDLE_KB, |acc, flag| acc.saturating_add(feature_flag_weight_kb(flag)))
}

fn tokenize(text: &str) -> Vec<String> {
    text.to_ascii_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .filter(|t| !t.is_empty())
        .map(str::to_string)
        .collect()
}

fn build_inverted_index(
    docs: &[LocalEdgeDoc],
) -> (BTreeMap<String, Vec<CanonicalPosting>>, BTreeMap<String, usize>, usize) {
    let mut index: BTreeMap<String, BTreeMap<String, usize>> = BTreeMap::new();
    let mut doc_lengths: BTreeMap<String, usize> = BTreeMap::new();
    let mut total_len = 0usize;

    for doc in docs {
        let title_tokens = tokenize(&doc.title);
        let body_tokens = tokenize(&doc.body);
        let weighted_len = title_tokens.len() * TITLE_TERM_WEIGHT + body_tokens.len();
        doc_lengths.insert(doc.doc_id.clone(), weighted_len);
        total_len += weighted_len;

        for tok in title_tokens {
            *index.entry(tok).or_default().entry(doc.doc_id.clone()).or_insert(0) +=
                TITLE_TERM_WEIGHT;
        }
        for tok in body_tokens {
            *index.entry(tok).or_default().entry(doc.doc_id.clone()).or_insert(0) += 1;
        }
    }

    let canonical_index = index
        .into_iter()
        .map(|(term, postings_map)| {
            let postings = postings_map
                .into_iter()
                .map(|(doc_id, tf)| CanonicalPosting { doc_id, tf })
                .collect();
            (term, postings)
        })
        .collect();

    (canonical_index, doc_lengths, total_len)
}

fn score_bm25_local(
    docs: &[LocalEdgeDoc],
    inverted_index: &BTreeMap<String, Vec<CanonicalPosting>>,
    doc_lengths: &BTreeMap<String, usize>,
    total_len: usize,
    query: &str,
) -> Vec<LocalSearchHit> {
    if docs.is_empty() {
        return Vec::new();
    }
    let query_terms: BTreeSet<String> = tokenize(query).into_iter().collect();
    if query_terms.is_empty() {
        return Vec::new();
    }

    let n = docs.len() as f64;
    let avgdl = (total_len as f64 / n).max(1.0);
    let title_by_id: BTreeMap<&str, &str> =
        docs.iter().map(|d| (d.doc_id.as_str(), d.title.as_str())).collect();

    let mut scores: BTreeMap<String, f64> = BTreeMap::new();
    for term in query_terms {
        if let Some(postings) = inverted_index.get(&term) {
            let df = postings.len() as f64;
            let idf = ((n - df + 0.5) / (df + 0.5) + 1.0).ln();
            for posting in postings {
                let tf = posting.tf as f64;
                let dl = *doc_lengths.get(&posting.doc_id).unwrap_or(&0) as f64;
                let denom = tf + BM25_K1 * (1.0 - BM25_B + BM25_B * (dl / avgdl));
                let contribution = idf * ((tf * (BM25_K1 + 1.0)) / denom);
                *scores.entry(posting.doc_id.clone()).or_insert(0.0) += contribution;
            }
        }
    }

    let mut hits: Vec<LocalSearchHit> = scores
        .into_iter()
        .map(|(doc_id, score)| LocalSearchHit {
            title: title_by_id.get(doc_id.as_str()).copied().unwrap_or_default().to_string(),
            doc_id,
            score: (score * 10_000.0).round() / 10_000.0,
        })
        .collect();

    hits.sort_by(|a, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.doc_id.cmp(&b.doc_id))
    });
    hits
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn sample_create_req(
        name: &str,
        platform: &str,
        flags: Vec<&str>,
    ) -> CreateEdgeSdkProfileRequest {
        CreateEdgeSdkProfileRequest {
            name: name.to_string(),
            target_platform: platform.to_string(),
            feature_flags: flags.into_iter().map(str::to_string).collect(),
            max_bundle_kb: None,
            on_device_only: Some(true),
            active: Some(true),
        }
    }

    #[test]
    fn crud_lifecycle() {
        let dir = tempdir().expect("tempdir");
        let store = WasmEdgeSdkStore::open(dir.path()).expect("open");

        let created = store
            .create_profile(
                "tenant-a",
                "alice",
                None,
                sample_create_req("Mobile Lite", "ios-uniffi", vec!["bm25", "prefix-search"]),
            )
            .expect("create");
        assert_eq!(created.version, 1);
        assert_eq!(created.estimated_bundle_kb, 420 + 64 + 96);
        assert_eq!(created.max_bundle_kb, 2048);

        let fetched = store.get_profile("tenant-a", &created.id).expect("get");
        assert_eq!(fetched.name, "Mobile Lite");

        let listed = store.list_profiles("tenant-a").expect("list");
        assert_eq!(listed.len(), 1);

        let updated = store
            .update_profile(
                "tenant-a",
                "alice",
                &created.id,
                UpdateEdgeSdkProfileRequest {
                    expected_version: 1,
                    name: Some("Mobile Standard".to_string()),
                    feature_flags: Some(vec!["bm25".to_string(), "typo-tolerance".to_string()]),
                    max_bundle_kb: Some(1024),
                    active: Some(false),
                },
            )
            .expect("update");
        assert_eq!(updated.version, 2);
        assert_eq!(updated.name, "Mobile Standard");
        assert_eq!(updated.estimated_bundle_kb, 420 + 64 + 128);
        assert!(!updated.active);

        store.delete_profile("tenant-a", "alice", &created.id).expect("delete");
        assert!(matches!(
            store.get_profile("tenant-a", &created.id),
            Err(WasmEdgeSdkError::NotFound(_))
        ));
    }

    #[test]
    fn create_is_idempotent() {
        let dir = tempdir().expect("tempdir");
        let store = WasmEdgeSdkStore::open(dir.path()).expect("open");

        let p1 = store
            .create_profile(
                "tenant-a",
                "alice",
                Some("idem-001"),
                sample_create_req("Edge WASM", "wasm32", vec!["bm25"]),
            )
            .expect("first create");
        let p2 = store
            .create_profile(
                "tenant-a",
                "alice",
                Some("idem-001"),
                sample_create_req("Edge WASM", "wasm32", vec!["bm25"]),
            )
            .expect("second create");

        assert_eq!(p1.id, p2.id);
        assert_eq!(store.list_profiles("tenant-a").expect("list").len(), 1);
    }

    #[test]
    fn update_enforces_optimistic_lock_version_conflict() {
        let dir = tempdir().expect("tempdir");
        let store = WasmEdgeSdkStore::open(dir.path()).expect("open");

        let created = store
            .create_profile(
                "tenant-a",
                "alice",
                None,
                sample_create_req("Desktop", "desktop-native", vec!["bm25"]),
            )
            .expect("create");

        let err = store
            .update_profile(
                "tenant-a",
                "alice",
                &created.id,
                UpdateEdgeSdkProfileRequest {
                    expected_version: 9,
                    name: Some("Conflict".to_string()),
                    feature_flags: None,
                    max_bundle_kb: None,
                    active: None,
                },
            )
            .expect_err("should conflict");
        assert!(matches!(err, WasmEdgeSdkError::VersionConflict { expected: 9, actual: 1 }));
    }

    #[test]
    fn rejects_unsupported_target_platform() {
        let dir = tempdir().expect("tempdir");
        let store = WasmEdgeSdkStore::open(dir.path()).expect("open");

        let err = store
            .create_profile(
                "tenant-a",
                "alice",
                None,
                sample_create_req("Bad", "avr-8bit", vec!["bm25"]),
            )
            .expect_err("invalid platform");
        assert!(matches!(err, WasmEdgeSdkError::InvalidInput(_)));
    }

    #[test]
    fn enforces_bundle_size_budget_under_2mb() {
        let dir = tempdir().expect("tempdir");
        let store = WasmEdgeSdkStore::open(dir.path()).expect("open");

        let err = store
            .create_profile(
                "tenant-a",
                "alice",
                None,
                sample_create_req(
                    "Too Large",
                    "wasm32",
                    vec!["vector-hnsw", "vector-bq", "uniffi-bridge"],
                ),
            )
            .expect_err("should exceed 2048KB budget");
        assert!(matches!(err, WasmEdgeSdkError::BudgetExceeded(_)));

        // Custom tighter budget also enforced on update.
        let ok = store
            .create_profile(
                "tenant-a",
                "alice",
                None,
                CreateEdgeSdkProfileRequest {
                    name: "Tight".to_string(),
                    target_platform: "android-uniffi".to_string(),
                    feature_flags: vec!["bm25".to_string()],
                    max_bundle_kb: Some(500),
                    on_device_only: Some(true),
                    active: Some(true),
                },
            )
            .expect("within 500KB");
        assert_eq!(ok.estimated_bundle_kb, 484);

        let update_err = store
            .update_profile(
                "tenant-a",
                "alice",
                &ok.id,
                UpdateEdgeSdkProfileRequest {
                    expected_version: 1,
                    name: None,
                    feature_flags: Some(vec!["vector-bq".to_string()]),
                    max_bundle_kb: None,
                    active: None,
                },
            )
            .expect_err("update exceeds 500KB");
        assert!(matches!(update_err, WasmEdgeSdkError::BudgetExceeded(_)));
    }

    #[test]
    fn build_offline_bundle_hashes_deterministically_and_ranks_hits() {
        let dir = tempdir().expect("tempdir");
        let store = WasmEdgeSdkStore::open(dir.path()).expect("open");

        let profile = store
            .create_profile(
                "tenant-a",
                "alice",
                None,
                sample_create_req("PWA", "wasm32", vec!["bm25", "typo-tolerance"]),
            )
            .expect("create");

        let req_a = BuildOfflineBundleRequest {
            documents: vec![
                LocalEdgeDoc {
                    doc_id: "d2".to_string(),
                    title: "Rust Basics".to_string(),
                    body: "Memory safety and zero cost abstractions.".to_string(),
                },
                LocalEdgeDoc {
                    doc_id: "d1".to_string(),
                    title: "Offline Search with Rust WASM".to_string(),
                    body: "Embedded local WASM search engine runs offline with BM25.".to_string(),
                },
                LocalEdgeDoc {
                    doc_id: "d3".to_string(),
                    title: "Mobile Notes".to_string(),
                    body: "Simple grocery list with apples and bananas.".to_string(),
                },
            ],
            sample_query: Some("wasm offline search".to_string()),
        };

        // Reversed document input order should produce identical SHA-256.
        let mut req_b = req_a.clone();
        req_b.documents.reverse();

        let res_a =
            store.build_offline_bundle("tenant-a", "alice", &profile.id, req_a).expect("b1");
        let res_b =
            store.build_offline_bundle("tenant-a", "alice", &profile.id, req_b).expect("b2");

        assert_eq!(res_a.bundle_sha256.len(), 64);
        assert_eq!(res_a.bundle_sha256, res_b.bundle_sha256);
        assert!(res_a.within_budget);
        assert_eq!(res_a.doc_count, 3);
        assert!(!res_a.sample_hits.is_empty());
        assert_eq!(res_a.sample_hits[0].doc_id, "d1");
        assert!(res_a.sample_hits[0].score > 0.0);
    }

    #[test]
    fn degraded_mode_blocks_mutations_and_bundle_builds() {
        let dir = tempdir().expect("tempdir");
        let store = WasmEdgeSdkStore::open(dir.path()).expect("open");

        let profile = store
            .create_profile(
                "tenant-a",
                "alice",
                None,
                sample_create_req("Edge", "wasm32", vec!["bm25"]),
            )
            .expect("create");

        assert!(!store.is_degraded("tenant-a").expect("not degraded"));
        let state = store.set_degraded("tenant-a", "ops", true).expect("set degraded");
        assert!(state.degraded);
        assert!(store.is_degraded("tenant-a").expect("is degraded"));

        assert!(matches!(
            store.create_profile(
                "tenant-a",
                "alice",
                None,
                sample_create_req("Blocked", "wasm32", vec!["bm25"]),
            ),
            Err(WasmEdgeSdkError::Degraded(_))
        ));
        assert!(matches!(
            store.build_offline_bundle(
                "tenant-a",
                "alice",
                &profile.id,
                BuildOfflineBundleRequest { documents: vec![], sample_query: None },
            ),
            Err(WasmEdgeSdkError::Degraded(_))
        ));

        store.set_degraded("tenant-a", "ops", false).expect("clear degraded");
        assert!(!store.is_degraded("tenant-a").expect("recovered"));
    }

    #[test]
    fn delete_cascades_bundle_and_idempotency_and_isolates_tenants() {
        let dir = tempdir().expect("tempdir");
        let store = WasmEdgeSdkStore::open(dir.path()).expect("open");

        let pa = store
            .create_profile(
                "tenant-a",
                "alice",
                Some("shared-idem"),
                sample_create_req("Tenant A", "wasm32", vec!["bm25"]),
            )
            .expect("create a");
        let pb = store
            .create_profile(
                "tenant-b",
                "bob",
                Some("shared-idem"),
                sample_create_req("Tenant B", "ios-uniffi", vec!["bm25"]),
            )
            .expect("create b");

        store
            .build_offline_bundle(
                "tenant-a",
                "alice",
                &pa.id,
                BuildOfflineBundleRequest {
                    documents: vec![LocalEdgeDoc {
                        doc_id: "1".to_string(),
                        title: "Alpha".to_string(),
                        body: "Tenant A data".to_string(),
                    }],
                    sample_query: Some("alpha".to_string()),
                },
            )
            .expect("bundle a");

        // Cross-tenant reads fail.
        assert!(matches!(
            store.get_profile("tenant-b", &pa.id),
            Err(WasmEdgeSdkError::NotFound(_))
        ));
        assert_eq!(store.list_profiles("tenant-a").expect("list a").len(), 1);
        assert_eq!(store.list_profiles("tenant-b").expect("list b").len(), 1);

        // Cascade delete tenant-a profile removes its bundle manifest & idempotency key.
        store.delete_profile("tenant-a", "alice", &pa.id).expect("delete a");
        let rtxn = store.env.read_txn().expect("rtxn");
        assert!(store.bundles.get(&rtxn, &tenant_key("tenant-a", &pa.id)).expect("get").is_none());
        assert!(store
            .idemp
            .get(&rtxn, &tenant_key("tenant-a", "shared-idem"))
            .expect("get")
            .is_none());
        drop(rtxn);

        // Tenant B profile and events remain intact.
        assert_eq!(store.get_profile("tenant-b", &pb.id).expect("get b").id, pb.id);
        let events_a = store.list_events("tenant-a").expect("events a");
        let events_b = store.list_events("tenant-b").expect("events b");
        assert_eq!(events_a.len(), 3); // created, bundle.built, deleted
        assert_eq!(events_b.len(), 1); // created
    }
}
