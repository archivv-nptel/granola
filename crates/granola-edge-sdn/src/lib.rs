//! R24-F62: Geo-Distributed Edge Search Delivery Network.
//!
//! ACID LMDB-backed edge region configuration and delta replication store with
//! regional data residency enforcement, SHA-256 payload digests, HMAC-SHA256
//! read-your-writes (RYW) tokens verified in constant time, optimistic locking,
//! idempotency deduplication, per-tenant degraded-mode toggles, cascading
//! deletes without resurrection, and immutable CloudEvents 1.0 audit envelopes.

use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use heed::{types::Str, CommitOrAbort, Database, Env, EnvOpenOptions, WithoutTls};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

pub const FEATURE_ID: &str = "R24-F62";
pub const CLOUD_EVENT_SOURCE: &str = "granola.edge-sdn.f62";
pub const CLOUD_EVENT_TYPE_PREFIX: &str = "com.strataiq.r24.edge_sdn";
pub const TOKEN_VERSION: &str = "v1";

const DB_CONFIGS: &str = "configs";
const DB_DELTAS: &str = "deltas";
const DB_IDEMPOTENCY: &str = "idempotency";
const DB_EVENTS: &str = "events";
const DB_DEGRADED: &str = "degraded";

const DEFAULT_TARGET_P95_MS: u32 = 50;
const DEFAULT_MAX_LAG_MS: u32 = 2_000;
const MAX_ALLOWED_REGIONS: usize = 64;
const MAX_NAME_LEN: usize = 128;

#[derive(Debug, Error)]
pub enum EdgeSdnError {
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("resource not found: {0}")]
    NotFound(String),
    #[error("version conflict: expected {expected}, actual {actual}")]
    VersionConflict { expected: u64, actual: u64 },
    #[error("rate limited")]
    RateLimited,
    #[error("tenant degraded: {0}")]
    Degraded(String),
    #[error("data residency violation: {0}")]
    ResidencyViolation(String),
    #[error("invalid read-your-writes token: {0}")]
    InvalidToken(String),
    #[error("storage error: {0}")]
    Storage(String),
}

impl From<heed::Error> for EdgeSdnError {
    fn from(err: heed::Error) -> Self {
        Self::Storage(err.to_string())
    }
}

impl From<serde_json::Error> for EdgeSdnError {
    fn from(err: serde_json::Error) -> Self {
        Self::Storage(format!("serialization error: {err}"))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EdgeRegionConfig {
    pub id: String,
    pub tenant_id: String,
    pub name: String,
    pub primary_region: String,
    pub allowed_regions: Vec<String>,
    pub target_p95_ms: u32,
    pub max_lag_ms: u32,
    pub nats_subject: String,
    pub active: bool,
    pub current_seq: u64,
    pub version: u64,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateEdgeRegionRequest {
    pub name: String,
    pub primary_region: String,
    pub allowed_regions: Vec<String>,
    pub target_p95_ms: Option<u32>,
    pub max_lag_ms: Option<u32>,
    pub nats_subject: Option<String>,
    pub active: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateEdgeRegionRequest {
    pub expected_version: u64,
    pub name: Option<String>,
    pub allowed_regions: Option<Vec<String>>,
    pub target_p95_ms: Option<u32>,
    pub max_lag_ms: Option<u32>,
    pub active: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EdgeDeltaEvent {
    pub seq: u64,
    pub region: String,
    pub index_uid: String,
    pub operation: String,
    pub payload_sha256: String,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncEdgeDeltaRequest {
    pub region: String,
    pub index_uid: String,
    pub operation: String,
    pub payload_json: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncEdgeDeltaResponse {
    pub config_id: String,
    pub delta: EdgeDeltaEvent,
    pub read_your_writes_token: String,
    pub region_allowed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyRywTokenRequest {
    pub token: String,
    pub expected_region: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VerifyRywTokenResponse {
    pub valid: bool,
    pub region: String,
    pub min_seq: u64,
    pub caught_up: bool,
    pub current_seq: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EdgeSdnCloudEvent {
    pub specversion: String,
    pub id: String,
    pub source: String,
    pub event_type: String,
    pub tenant_id: String,
    pub subject: String,
    pub time_ms: i64,
    pub data: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EdgeSdnDegradedState {
    pub tenant_id: String,
    pub degraded: bool,
    pub updated_at_ms: i64,
}

pub struct EdgeSdnStore {
    env: Env<WithoutTls>,
    configs: Database<'static, Str, Str>,
    deltas: Database<'static, Str, Str>,
    idempotency: Database<'static, Str, Str>,
    events: Database<'static, Str, Str>,
    degraded: Database<'static, Str, Str>,
}

impl EdgeSdnStore {
    pub fn open<P: AsRef<Path>>(dir: P) -> Result<Self, EdgeSdnError> {
        let dir = dir.as_ref();
        fs::create_dir_all(dir).map_err(|e| EdgeSdnError::Storage(e.to_string()))?;

        let env = unsafe {
            EnvOpenOptions::new()
                .read_txn_without_tls()
                .map_size(64 * 1024 * 1024)
                .max_dbs(8)
                .open(dir)?
        };

        let wtxn = env.write_txn()?;
        let CommitOrAbort::Commit((configs, deltas, idempotency, events, degraded)) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, heed::Error> {
                let configs = dbo.create_database::<Str, Str>(wtxn, Some(DB_CONFIGS))?;
                let deltas = dbo.create_database::<Str, Str>(wtxn, Some(DB_DELTAS))?;
                let idempotency = dbo.create_database::<Str, Str>(wtxn, Some(DB_IDEMPOTENCY))?;
                let events = dbo.create_database::<Str, Str>(wtxn, Some(DB_EVENTS))?;
                let degraded = dbo.create_database::<Str, Str>(wtxn, Some(DB_DEGRADED))?;
                Ok(CommitOrAbort::<_, ()>::Commit((configs, deltas, idempotency, events, degraded)))
            })
            .map_err(|e| EdgeSdnError::Storage(format!("lmdb init failed: {e:?}")))?
        else {
            return Err(EdgeSdnError::Storage("lmdb init aborted".to_string()));
        };

        Ok(Self { env, configs, deltas, idempotency, events, degraded })
    }

    pub fn list_configs(&self, tenant_id: &str) -> Result<Vec<EdgeRegionConfig>, EdgeSdnError> {
        validate_tenant_id(tenant_id)?;
        let prefix = tenant_prefix(tenant_id);
        let rtxn = self.env.read_txn()?;
        let mut results = Vec::new();
        for item in self.configs.prefix_iter(&rtxn, &prefix)? {
            let (_key, val) = item?;
            let config: EdgeRegionConfig = serde_json::from_str(val)?;
            results.push(config);
        }
        Ok(results)
    }

    pub fn get_config(&self, tenant_id: &str, id: &str) -> Result<EdgeRegionConfig, EdgeSdnError> {
        validate_tenant_id(tenant_id)?;
        validate_non_empty("id", id)?;
        let key = tenant_key(tenant_id, id);
        let rtxn = self.env.read_txn()?;
        let raw = self
            .configs
            .get(&rtxn, &key)?
            .ok_or_else(|| EdgeSdnError::NotFound(format!("edge region config {id} not found")))?;
        Ok(serde_json::from_str(raw)?)
    }

    pub fn create_config(
        &self,
        tenant_id: &str,
        actor: &str,
        idempotency_key: Option<&str>,
        req: CreateEdgeRegionRequest,
    ) -> Result<EdgeRegionConfig, EdgeSdnError> {
        validate_tenant_id(tenant_id)?;
        validate_non_empty("actor", actor)?;
        let name = validate_name(&req.name)?;
        let primary_region = normalize_region(&req.primary_region)?;
        let allowed_regions = normalize_allowed_regions(&req.allowed_regions, &primary_region)?;
        let target_p95_ms = req.target_p95_ms.unwrap_or(DEFAULT_TARGET_P95_MS);
        let max_lag_ms = req.max_lag_ms.unwrap_or(DEFAULT_MAX_LAG_MS);
        validate_thresholds(target_p95_ms, max_lag_ms)?;

        let mut wtxn = self.env.write_txn()?;
        if let Some(key) = idempotency_key.map(str::trim).filter(|k| !k.is_empty()) {
            let ikey = tenant_key(tenant_id, key);
            if let Some(existing_id) = self.idempotency.get(&wtxn, &ikey)? {
                let ckey = tenant_key(tenant_id, existing_id);
                if let Some(raw) = self.configs.get(&wtxn, &ckey)? {
                    return Ok(serde_json::from_str(raw)?);
                }
            }
        }

        let now_ms = now_unix_ms();
        let id = Uuid::new_v4().to_string();
        let nats_subject =
            match req.nats_subject.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(subject) => subject.to_string(),
                None => format!("strataiq.edge.{tenant_id}.{id}.deltas"),
            };

        let config = EdgeRegionConfig {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            name,
            primary_region,
            allowed_regions,
            target_p95_ms,
            max_lag_ms,
            nats_subject,
            active: req.active.unwrap_or(true),
            current_seq: 0,
            version: 1,
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
        };

        let ckey = tenant_key(tenant_id, &id);
        let serialized = serde_json::to_string(&config)?;
        self.configs.put(&mut wtxn, &ckey, &serialized)?;

        if let Some(key) = idempotency_key.map(str::trim).filter(|k| !k.is_empty()) {
            let ikey = tenant_key(tenant_id, key);
            self.idempotency.put(&mut wtxn, &ikey, &id)?;
        }

        self.append_event(
            &mut wtxn,
            tenant_id,
            "config.created",
            &id,
            now_ms,
            serde_json::json!({
                "actor": actor,
                "config_id": id,
                "primary_region": config.primary_region,
                "allowed_regions": config.allowed_regions,
                "version": config.version,
            }),
        )?;

        wtxn.commit()?;
        Ok(config)
    }

    pub fn update_config(
        &self,
        tenant_id: &str,
        actor: &str,
        id: &str,
        req: UpdateEdgeRegionRequest,
    ) -> Result<EdgeRegionConfig, EdgeSdnError> {
        validate_tenant_id(tenant_id)?;
        validate_non_empty("actor", actor)?;
        validate_non_empty("id", id)?;

        let mut wtxn = self.env.write_txn()?;
        let ckey = tenant_key(tenant_id, id);
        let raw = self
            .configs
            .get(&wtxn, &ckey)?
            .ok_or_else(|| EdgeSdnError::NotFound(format!("edge region config {id} not found")))?;
        let mut config: EdgeRegionConfig = serde_json::from_str(raw)?;

        if config.version != req.expected_version {
            return Err(EdgeSdnError::VersionConflict {
                expected: req.expected_version,
                actual: config.version,
            });
        }

        if let Some(name) = req.name {
            config.name = validate_name(&name)?;
        }
        if let Some(allowed) = req.allowed_regions {
            config.allowed_regions = normalize_allowed_regions(&allowed, &config.primary_region)?;
        }
        if let Some(target_p95_ms) = req.target_p95_ms {
            config.target_p95_ms = target_p95_ms;
        }
        if let Some(max_lag_ms) = req.max_lag_ms {
            config.max_lag_ms = max_lag_ms;
        }
        validate_thresholds(config.target_p95_ms, config.max_lag_ms)?;

        if let Some(active) = req.active {
            config.active = active;
        }

        let now_ms = now_unix_ms();
        config.version = config.version.saturating_add(1);
        config.updated_at_ms = now_ms;

        let serialized = serde_json::to_string(&config)?;
        self.configs.put(&mut wtxn, &ckey, &serialized)?;

        self.append_event(
            &mut wtxn,
            tenant_id,
            "config.updated",
            id,
            now_ms,
            serde_json::json!({
                "actor": actor,
                "config_id": id,
                "version": config.version,
                "active": config.active,
                "allowed_regions": config.allowed_regions,
            }),
        )?;

        wtxn.commit()?;
        Ok(config)
    }

    pub fn delete_config(
        &self,
        tenant_id: &str,
        actor: &str,
        id: &str,
    ) -> Result<(), EdgeSdnError> {
        validate_tenant_id(tenant_id)?;
        validate_non_empty("actor", actor)?;
        validate_non_empty("id", id)?;

        let mut wtxn = self.env.write_txn()?;
        let ckey = tenant_key(tenant_id, id);
        if self.configs.get(&wtxn, &ckey)?.is_none() {
            return Err(EdgeSdnError::NotFound(format!("edge region config {id} not found")));
        }

        self.configs.delete(&mut wtxn, &ckey)?;

        // Cascading delete of all delta entries belonging to this config.
        let dprefix = delta_prefix(tenant_id, id);
        let delta_keys: Vec<String> = self
            .deltas
            .prefix_iter(&wtxn, &dprefix)?
            .map(|res| res.map(|(k, _)| k.to_string()))
            .collect::<Result<Vec<_>, _>>()?;
        for dkey in delta_keys {
            self.deltas.delete(&mut wtxn, &dkey)?;
        }

        // Cascading delete of idempotency references pointing to this config to prevent resurrection.
        let iprefix = tenant_prefix(tenant_id);
        let idem_keys: Vec<String> = self
            .idempotency
            .prefix_iter(&wtxn, &iprefix)?
            .filter_map(|res| match res {
                Ok((k, v)) if v == id => Some(Ok(k.to_string())),
                Ok(_) => None,
                Err(e) => Some(Err(e)),
            })
            .collect::<Result<Vec<_>, _>>()?;
        for ikey in idem_keys {
            self.idempotency.delete(&mut wtxn, &ikey)?;
        }

        let now_ms = now_unix_ms();
        self.append_event(
            &mut wtxn,
            tenant_id,
            "config.deleted",
            id,
            now_ms,
            serde_json::json!({
                "actor": actor,
                "config_id": id,
            }),
        )?;

        wtxn.commit()?;
        Ok(())
    }

    pub fn sync_delta(
        &self,
        tenant_id: &str,
        actor: &str,
        id: &str,
        signing_secret: &[u8],
        req: SyncEdgeDeltaRequest,
    ) -> Result<SyncEdgeDeltaResponse, EdgeSdnError> {
        validate_tenant_id(tenant_id)?;
        validate_non_empty("actor", actor)?;
        validate_non_empty("id", id)?;
        if signing_secret.is_empty() {
            return Err(EdgeSdnError::InvalidInput("signing_secret must not be empty".to_string()));
        }
        let region = normalize_region(&req.region)?;
        let index_uid = validate_non_empty("index_uid", &req.index_uid)?.to_string();
        let operation = validate_non_empty("operation", &req.operation)?.to_string();

        let mut wtxn = self.env.write_txn()?;
        if self.is_degraded_in_txn(&wtxn, tenant_id)? {
            return Err(EdgeSdnError::Degraded(format!(
                "edge delta sync disabled while tenant {tenant_id} is degraded"
            )));
        }

        let ckey = tenant_key(tenant_id, id);
        let raw = self
            .configs
            .get(&wtxn, &ckey)?
            .ok_or_else(|| EdgeSdnError::NotFound(format!("edge region config {id} not found")))?;
        let mut config: EdgeRegionConfig = serde_json::from_str(raw)?;

        if !config.active {
            return Err(EdgeSdnError::InvalidInput(format!("edge region config {id} is inactive")));
        }

        if !config.allowed_regions.iter().any(|r| r == &region) {
            return Err(EdgeSdnError::ResidencyViolation(format!(
                "region '{region}' is not in allowed_regions for config {id}"
            )));
        }

        let payload_bytes = serde_json::to_vec(&req.payload_json)?;
        let payload_sha256 = sha256_hex(&payload_bytes);

        let now_ms = now_unix_ms();
        let next_seq = config.current_seq.saturating_add(1);
        config.current_seq = next_seq;
        config.updated_at_ms = now_ms;

        let delta = EdgeDeltaEvent {
            seq: next_seq,
            region: region.clone(),
            index_uid,
            operation,
            payload_sha256: payload_sha256.clone(),
            created_at_ms: now_ms,
        };

        let dkey = delta_key(tenant_id, id, next_seq);
        let delta_json = serde_json::to_string(&delta)?;
        self.deltas.put(&mut wtxn, &dkey, &delta_json)?;

        let config_json = serde_json::to_string(&config)?;
        self.configs.put(&mut wtxn, &ckey, &config_json)?;

        let token = mint_ryw_token(id, &region, next_seq, signing_secret)?;

        self.append_event(
            &mut wtxn,
            tenant_id,
            "delta.synced",
            id,
            now_ms,
            serde_json::json!({
                "actor": actor,
                "config_id": id,
                "seq": next_seq,
                "region": region,
                "index_uid": delta.index_uid,
                "operation": delta.operation,
                "payload_sha256": payload_sha256,
            }),
        )?;

        wtxn.commit()?;

        Ok(SyncEdgeDeltaResponse {
            config_id: id.to_string(),
            delta,
            read_your_writes_token: token,
            region_allowed: true,
        })
    }

    pub fn verify_ryw_token(
        &self,
        tenant_id: &str,
        id: &str,
        signing_secret: &[u8],
        req: VerifyRywTokenRequest,
    ) -> Result<VerifyRywTokenResponse, EdgeSdnError> {
        validate_tenant_id(tenant_id)?;
        validate_non_empty("id", id)?;
        if signing_secret.is_empty() {
            return Err(EdgeSdnError::InvalidInput("signing_secret must not be empty".to_string()));
        }
        let expected_region = normalize_region(&req.expected_region)?;
        let token = req.token.trim();

        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() != 5 || parts[0] != TOKEN_VERSION {
            return Err(EdgeSdnError::InvalidToken("malformed token format".to_string()));
        }

        let token_config_id = parts[1];
        let token_region = parts[2];
        let seq_str = parts[3];
        let mac_hex = parts[4];

        if token_config_id != id {
            return Err(EdgeSdnError::InvalidToken("token config_id mismatch".to_string()));
        }
        if token_region != expected_region {
            return Err(EdgeSdnError::InvalidToken("token region mismatch".to_string()));
        }

        let min_seq: u64 = seq_str
            .parse()
            .map_err(|_| EdgeSdnError::InvalidToken("invalid sequence number".to_string()))?;

        let provided_mac = hex::decode(mac_hex)
            .map_err(|_| EdgeSdnError::InvalidToken("invalid hex signature".to_string()))?;
        let signing_input = format!("{TOKEN_VERSION}.{token_config_id}.{token_region}.{min_seq}");
        let expected_mac = compute_hmac_sha256(signing_secret, signing_input.as_bytes())?;

        if !constant_time_eq(&expected_mac, &provided_mac) {
            return Err(EdgeSdnError::InvalidToken("signature verification failed".to_string()));
        }

        let config = self.get_config(tenant_id, id)?;
        let caught_up = config.current_seq >= min_seq;

        Ok(VerifyRywTokenResponse {
            valid: true,
            region: token_region.to_string(),
            min_seq,
            caught_up,
            current_seq: config.current_seq,
        })
    }

    pub fn list_events(&self, tenant_id: &str) -> Result<Vec<EdgeSdnCloudEvent>, EdgeSdnError> {
        validate_tenant_id(tenant_id)?;
        let prefix = tenant_prefix(tenant_id);
        let rtxn = self.env.read_txn()?;
        let mut results = Vec::new();
        for item in self.events.prefix_iter(&rtxn, &prefix)? {
            let (_key, val) = item?;
            let event: EdgeSdnCloudEvent = serde_json::from_str(val)?;
            results.push(event);
        }
        Ok(results)
    }

    pub fn set_degraded(
        &self,
        tenant_id: &str,
        actor: &str,
        degraded: bool,
    ) -> Result<EdgeSdnDegradedState, EdgeSdnError> {
        validate_tenant_id(tenant_id)?;
        validate_non_empty("actor", actor)?;
        let now_ms = now_unix_ms();
        let state = EdgeSdnDegradedState {
            tenant_id: tenant_id.to_string(),
            degraded,
            updated_at_ms: now_ms,
        };

        let mut wtxn = self.env.write_txn()?;
        let dkey = tenant_key(tenant_id, "state");
        let serialized = serde_json::to_string(&state)?;
        self.degraded.put(&mut wtxn, &dkey, &serialized)?;

        self.append_event(
            &mut wtxn,
            tenant_id,
            "degraded.updated",
            tenant_id,
            now_ms,
            serde_json::json!({
                "actor": actor,
                "degraded": degraded,
            }),
        )?;

        wtxn.commit()?;
        Ok(state)
    }

    pub fn is_degraded(&self, tenant_id: &str) -> Result<bool, EdgeSdnError> {
        validate_tenant_id(tenant_id)?;
        let rtxn = self.env.read_txn()?;
        self.is_degraded_in_txn(&rtxn, tenant_id)
    }

    fn is_degraded_in_txn(
        &self,
        txn: &heed::RoTxn<'_>,
        tenant_id: &str,
    ) -> Result<bool, EdgeSdnError> {
        let dkey = tenant_key(tenant_id, "state");
        match self.degraded.get(txn, &dkey)? {
            Some(raw) => {
                let state: EdgeSdnDegradedState = serde_json::from_str(raw)?;
                Ok(state.degraded)
            }
            None => Ok(false),
        }
    }

    fn append_event(
        &self,
        wtxn: &mut heed::RwTxn<'_>,
        tenant_id: &str,
        event_suffix: &str,
        subject: &str,
        time_ms: i64,
        data: serde_json::Value,
    ) -> Result<(), EdgeSdnError> {
        let event_id = Uuid::new_v4().to_string();
        let event = EdgeSdnCloudEvent {
            specversion: "1.0".to_string(),
            id: event_id.clone(),
            source: CLOUD_EVENT_SOURCE.to_string(),
            event_type: format!("{CLOUD_EVENT_TYPE_PREFIX}.{event_suffix}"),
            tenant_id: tenant_id.to_string(),
            subject: subject.to_string(),
            time_ms,
            data,
        };
        let ekey = format!("{tenant_id}::{time_ms:020}::{event_id}");
        let serialized = serde_json::to_string(&event)?;
        self.events.put(wtxn, &ekey, &serialized)?;
        Ok(())
    }
}

fn tenant_prefix(tenant_id: &str) -> String {
    format!("{tenant_id}::")
}

fn tenant_key(tenant_id: &str, id: &str) -> String {
    format!("{tenant_id}::{id}")
}

fn delta_prefix(tenant_id: &str, config_id: &str) -> String {
    format!("{tenant_id}::{config_id}::")
}

fn delta_key(tenant_id: &str, config_id: &str, seq: u64) -> String {
    format!("{tenant_id}::{config_id}::{seq:020}")
}

fn validate_tenant_id(tenant_id: &str) -> Result<(), EdgeSdnError> {
    let trimmed = tenant_id.trim();
    if trimmed.is_empty() {
        return Err(EdgeSdnError::InvalidInput("tenant_id must not be empty".to_string()));
    }
    if trimmed.contains("::") {
        return Err(EdgeSdnError::InvalidInput("tenant_id must not contain '::'".to_string()));
    }
    Ok(())
}

fn validate_non_empty<'a>(field: &str, value: &'a str) -> Result<&'a str, EdgeSdnError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(EdgeSdnError::InvalidInput(format!("{field} must not be empty")));
    }
    Ok(trimmed)
}

fn validate_name(name: &str) -> Result<String, EdgeSdnError> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(EdgeSdnError::InvalidInput("name must not be empty".to_string()));
    }
    if trimmed.len() > MAX_NAME_LEN {
        return Err(EdgeSdnError::InvalidInput(format!(
            "name length {} exceeds max {MAX_NAME_LEN}",
            trimmed.len()
        )));
    }
    Ok(trimmed.to_string())
}

fn normalize_region(region: &str) -> Result<String, EdgeSdnError> {
    let normalized = region.trim().to_ascii_lowercase();
    if normalized.is_empty() {
        return Err(EdgeSdnError::InvalidInput("region must not be empty".to_string()));
    }
    if normalized.contains('.') || normalized.contains("::") {
        return Err(EdgeSdnError::InvalidInput(format!(
            "region '{normalized}' contains invalid delimiter"
        )));
    }
    Ok(normalized)
}

fn normalize_allowed_regions(
    regions: &[String],
    primary_region: &str,
) -> Result<Vec<String>, EdgeSdnError> {
    if regions.is_empty() {
        return Err(EdgeSdnError::InvalidInput("allowed_regions must not be empty".to_string()));
    }
    if regions.len() > MAX_ALLOWED_REGIONS {
        return Err(EdgeSdnError::InvalidInput(format!(
            "allowed_regions count {} exceeds max {MAX_ALLOWED_REGIONS}",
            regions.len()
        )));
    }

    let mut out = Vec::with_capacity(regions.len());
    for raw in regions {
        let r = normalize_region(raw)?;
        if !out.contains(&r) {
            out.push(r);
        }
    }
    if !out.iter().any(|r| r == primary_region) {
        return Err(EdgeSdnError::InvalidInput(format!(
            "primary_region '{primary_region}' must be included in allowed_regions"
        )));
    }
    Ok(out)
}

fn validate_thresholds(target_p95_ms: u32, max_lag_ms: u32) -> Result<(), EdgeSdnError> {
    if target_p95_ms == 0 {
        return Err(EdgeSdnError::InvalidInput("target_p95_ms must be greater than 0".to_string()));
    }
    if max_lag_ms == 0 {
        return Err(EdgeSdnError::InvalidInput("max_lag_ms must be greater than 0".to_string()));
    }
    Ok(())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn compute_hmac_sha256(secret: &[u8], payload: &[u8]) -> Result<Vec<u8>, EdgeSdnError> {
    let mut mac = HmacSha256::new_from_slice(secret)
        .map_err(|e| EdgeSdnError::InvalidInput(format!("invalid signing key: {e}")))?;
    mac.update(payload);
    Ok(mac.finalize().into_bytes().to_vec())
}

fn mint_ryw_token(
    config_id: &str,
    region: &str,
    seq: u64,
    signing_secret: &[u8],
) -> Result<String, EdgeSdnError> {
    let signing_input = format!("{TOKEN_VERSION}.{config_id}.{region}.{seq}");
    let mac = compute_hmac_sha256(signing_secret, signing_input.as_bytes())?;
    Ok(format!("{signing_input}.{}", hex::encode(mac)))
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= std::hint::black_box(*x ^ *y);
    }
    std::hint::black_box(diff) == 0
}

fn now_unix_ms() -> i64 {
    let duration = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    i64::try_from(duration.as_millis()).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    const TEST_SECRET: &[u8] = b"unit-test-hmac-secret-key-2026";

    fn open_store() -> (TempDir, EdgeSdnStore) {
        let dir = TempDir::new().expect("create temp dir");
        let store = EdgeSdnStore::open(dir.path()).expect("open EdgeSdnStore");
        (dir, store)
    }

    fn base_create_req(name: &str) -> CreateEdgeRegionRequest {
        CreateEdgeRegionRequest {
            name: name.to_string(),
            primary_region: "us-east-1".to_string(),
            allowed_regions: vec!["us-east-1".to_string(), "eu-west-1".to_string()],
            target_p95_ms: Some(40),
            max_lag_ms: Some(1500),
            nats_subject: None,
            active: Some(true),
        }
    }

    #[test]
    fn crud_lifecycle_and_cloud_events() {
        let (_dir, store) = open_store();

        let created = store
            .create_config("tenant-a", "actor-1", None, base_create_req("Global Edge"))
            .expect("create config");
        assert_eq!(created.version, 1);
        assert_eq!(created.current_seq, 0);
        assert_eq!(created.primary_region, "us-east-1");
        assert!(created.active);

        let fetched = store.get_config("tenant-a", &created.id).expect("get config");
        assert_eq!(fetched, created);

        let list = store.list_configs("tenant-a").expect("list configs");
        assert_eq!(list.len(), 1);

        let updated = store
            .update_config(
                "tenant-a",
                "actor-2",
                &created.id,
                UpdateEdgeRegionRequest {
                    expected_version: 1,
                    name: Some("Global Edge v2".to_string()),
                    allowed_regions: Some(vec![
                        "us-east-1".to_string(),
                        "eu-west-1".to_string(),
                        "ap-south-1".to_string(),
                    ]),
                    target_p95_ms: Some(35),
                    max_lag_ms: Some(1000),
                    active: Some(true),
                },
            )
            .expect("update config");
        assert_eq!(updated.version, 2);
        assert_eq!(updated.name, "Global Edge v2");
        assert_eq!(updated.allowed_regions.len(), 3);

        store.delete_config("tenant-a", "actor-2", &created.id).expect("delete config");
        assert!(matches!(
            store.get_config("tenant-a", &created.id),
            Err(EdgeSdnError::NotFound(_))
        ));

        let events = store.list_events("tenant-a").expect("list events");
        assert_eq!(events.len(), 3);
        let types: Vec<&str> = events.iter().map(|e| e.event_type.as_str()).collect();
        assert!(types.contains(&"com.strataiq.r24.edge_sdn.config.created"));
        assert!(types.contains(&"com.strataiq.r24.edge_sdn.config.updated"));
        assert!(types.contains(&"com.strataiq.r24.edge_sdn.config.deleted"));
    }

    #[test]
    fn create_idempotency_returns_same_config() {
        let (_dir, store) = open_store();

        let first = store
            .create_config("tenant-a", "actor-1", Some("idem-001"), base_create_req("Edge One"))
            .expect("first create");
        let second = store
            .create_config("tenant-a", "actor-1", Some("idem-001"), base_create_req("Edge Two"))
            .expect("second idempotent create");

        assert_eq!(first.id, second.id);
        assert_eq!(first.name, second.name);
        assert_eq!(store.list_configs("tenant-a").expect("list").len(), 1);
    }

    #[test]
    fn update_optimistic_lock_conflict() {
        let (_dir, store) = open_store();

        let created = store
            .create_config("tenant-a", "actor-1", None, base_create_req("Edge Lock"))
            .expect("create");

        let err = store
            .update_config(
                "tenant-a",
                "actor-1",
                &created.id,
                UpdateEdgeRegionRequest {
                    expected_version: 99,
                    name: Some("Stale".to_string()),
                    allowed_regions: None,
                    target_p95_ms: None,
                    max_lag_ms: None,
                    active: None,
                },
            )
            .expect_err("expected version conflict");

        assert!(matches!(err, EdgeSdnError::VersionConflict { expected: 99, actual: 1 }));
    }

    #[test]
    fn sync_delta_enforces_data_residency() {
        let (_dir, store) = open_store();

        let created = store
            .create_config("tenant-a", "actor-1", None, base_create_req("EU/US Only"))
            .expect("create");

        let err = store
            .sync_delta(
                "tenant-a",
                "actor-1",
                &created.id,
                TEST_SECRET,
                SyncEdgeDeltaRequest {
                    region: "ap-northeast-1".to_string(),
                    index_uid: "products".to_string(),
                    operation: "upsert".to_string(),
                    payload_json: serde_json::json!({ "id": 1 }),
                },
            )
            .expect_err("expected residency violation");

        assert!(matches!(err, EdgeSdnError::ResidencyViolation(_)));
        let after = store.get_config("tenant-a", &created.id).expect("get config");
        assert_eq!(after.current_seq, 0);
    }

    #[test]
    fn ryw_token_sign_verify_and_tamper_detection() {
        let (_dir, store) = open_store();

        let created = store
            .create_config("tenant-a", "actor-1", None, base_create_req("RYW Edge"))
            .expect("create");

        let payload = serde_json::json!({ "doc_id": "d-42", "title": "Widget" });
        let expected_sha = sha256_hex(&serde_json::to_vec(&payload).expect("serialize payload"));

        let sync_res = store
            .sync_delta(
                "tenant-a",
                "actor-1",
                &created.id,
                TEST_SECRET,
                SyncEdgeDeltaRequest {
                    region: "EU-WEST-1".to_string(),
                    index_uid: "catalog".to_string(),
                    operation: "upsert".to_string(),
                    payload_json: payload,
                },
            )
            .expect("sync delta");

        assert_eq!(sync_res.delta.seq, 1);
        assert_eq!(sync_res.delta.region, "eu-west-1");
        assert_eq!(sync_res.delta.payload_sha256, expected_sha);
        assert!(sync_res.region_allowed);
        assert!(sync_res
            .read_your_writes_token
            .starts_with(&format!("v1.{}.eu-west-1.1.", created.id)));

        let verify_ok = store
            .verify_ryw_token(
                "tenant-a",
                &created.id,
                TEST_SECRET,
                VerifyRywTokenRequest {
                    token: sync_res.read_your_writes_token.clone(),
                    expected_region: "eu-west-1".to_string(),
                },
            )
            .expect("verify valid token");
        assert!(verify_ok.valid);
        assert!(verify_ok.caught_up);
        assert_eq!(verify_ok.min_seq, 1);
        assert_eq!(verify_ok.current_seq, 1);

        // Tampered MAC fails verification.
        let mut tampered = sync_res.read_your_writes_token.clone();
        let last = tampered.pop().expect("non-empty token");
        tampered.push(if last == '0' { '1' } else { '0' });
        let err = store
            .verify_ryw_token(
                "tenant-a",
                &created.id,
                TEST_SECRET,
                VerifyRywTokenRequest { token: tampered, expected_region: "eu-west-1".to_string() },
            )
            .expect_err("tampered token must fail");
        assert!(matches!(err, EdgeSdnError::InvalidToken(_)));

        // Wrong secret fails verification.
        let err = store
            .verify_ryw_token(
                "tenant-a",
                &created.id,
                b"wrong-secret-key",
                VerifyRywTokenRequest {
                    token: sync_res.read_your_writes_token.clone(),
                    expected_region: "eu-west-1".to_string(),
                },
            )
            .expect_err("wrong secret must fail");
        assert!(matches!(err, EdgeSdnError::InvalidToken(_)));

        // Region mismatch fails verification.
        let err = store
            .verify_ryw_token(
                "tenant-a",
                &created.id,
                TEST_SECRET,
                VerifyRywTokenRequest {
                    token: sync_res.read_your_writes_token,
                    expected_region: "us-east-1".to_string(),
                },
            )
            .expect_err("region mismatch must fail");
        assert!(matches!(err, EdgeSdnError::InvalidToken(_)));
    }

    #[test]
    fn degraded_mode_blocks_sync_until_cleared() {
        let (_dir, store) = open_store();

        let created = store
            .create_config("tenant-a", "actor-1", None, base_create_req("Degradable Edge"))
            .expect("create");
        assert!(!store.is_degraded("tenant-a").expect("not degraded"));

        let state = store.set_degraded("tenant-a", "sre-1", true).expect("set degraded");
        assert!(state.degraded);
        assert!(store.is_degraded("tenant-a").expect("is degraded"));

        let err = store
            .sync_delta(
                "tenant-a",
                "actor-1",
                &created.id,
                TEST_SECRET,
                SyncEdgeDeltaRequest {
                    region: "us-east-1".to_string(),
                    index_uid: "docs".to_string(),
                    operation: "upsert".to_string(),
                    payload_json: serde_json::json!({ "ok": true }),
                },
            )
            .expect_err("expected degraded error");
        assert!(matches!(err, EdgeSdnError::Degraded(_)));

        store.set_degraded("tenant-a", "sre-1", false).expect("clear degraded");
        let sync_res = store
            .sync_delta(
                "tenant-a",
                "actor-1",
                &created.id,
                TEST_SECRET,
                SyncEdgeDeltaRequest {
                    region: "us-east-1".to_string(),
                    index_uid: "docs".to_string(),
                    operation: "upsert".to_string(),
                    payload_json: serde_json::json!({ "ok": true }),
                },
            )
            .expect("sync succeeds after recovery");
        assert_eq!(sync_res.delta.seq, 1);
    }

    #[test]
    fn cascading_delete_removes_deltas_and_prevents_resurrection() {
        let (_dir, store) = open_store();

        let first = store
            .create_config("tenant-a", "actor-1", Some("idem-del"), base_create_req("Temp Edge"))
            .expect("create");

        store
            .sync_delta(
                "tenant-a",
                "actor-1",
                &first.id,
                TEST_SECRET,
                SyncEdgeDeltaRequest {
                    region: "us-east-1".to_string(),
                    index_uid: "idx".to_string(),
                    operation: "upsert".to_string(),
                    payload_json: serde_json::json!({ "n": 1 }),
                },
            )
            .expect("sync delta");

        store.delete_config("tenant-a", "actor-1", &first.id).expect("delete config");

        // Verify delta entries are purged directly from LMDB.
        {
            let rtxn = store.env.read_txn().expect("read txn");
            let dprefix = delta_prefix("tenant-a", &first.id);
            let remaining_deltas =
                store.deltas.prefix_iter(&rtxn, &dprefix).expect("iter deltas").count();
            assert_eq!(remaining_deltas, 0);
        }

        // Recreating with the same idempotency key must produce a brand-new config (no resurrection).
        let recreated = store
            .create_config("tenant-a", "actor-1", Some("idem-del"), base_create_req("New Edge"))
            .expect("recreate");
        assert_ne!(recreated.id, first.id);
        assert_eq!(recreated.current_seq, 0);
    }

    #[test]
    fn tenant_isolation_enforced_across_operations() {
        let (_dir, store) = open_store();

        let a = store
            .create_config("tenant-a", "actor-a", Some("shared-idem"), base_create_req("Tenant A"))
            .expect("create tenant a");
        let b = store
            .create_config("tenant-b", "actor-b", Some("shared-idem"), base_create_req("Tenant B"))
            .expect("create tenant b");

        assert_ne!(a.id, b.id);
        assert_eq!(store.list_configs("tenant-a").expect("list a").len(), 1);
        assert_eq!(store.list_configs("tenant-b").expect("list b").len(), 1);
        assert!(matches!(store.get_config("tenant-b", &a.id), Err(EdgeSdnError::NotFound(_))));

        store.set_degraded("tenant-a", "sre", true).expect("degrade a");
        assert!(store.is_degraded("tenant-a").expect("a degraded"));
        assert!(!store.is_degraded("tenant-b").expect("b unaffected"));

        assert_eq!(store.list_events("tenant-b").expect("events b").len(), 1);
        assert_eq!(store.list_events("tenant-a").expect("events a").len(), 2);
    }
}
