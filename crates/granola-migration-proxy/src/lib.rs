//! Drop-In Algolia & Elasticsearch Migration Proxy (`R24-F61`, `Part of #7`).
//!
//! Provides ACID LMDB-backed migration proxy profiles, real HMAC-SHA256 drop-in
//! source-key fingerprinting, deterministic translation of Algolia InstantSearch
//! and Elasticsearch Query DSL JSON payloads into canonical Granola search requests,
//! and explicit compatibility gap reports for unsupported edge DSL clauses.

use std::collections::HashMap;
use std::hint::black_box;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use heed::types::Str;
use heed::{CommitOrAbort, Database, Env, EnvOpenOptions, WithoutTls};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

fn now_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn hmac_sha256_hex(secret: &[u8], message: &[u8]) -> Result<String, MigrationProxyError> {
    if secret.len() < 16 {
        return Err(MigrationProxyError::InvalidInput(
            "signing secret must be at least 16 bytes".to_string(),
        ));
    }
    let mut mac = HmacSha256::new_from_slice(secret)
        .map_err(|e| MigrationProxyError::InvalidInput(format!("invalid HMAC secret: {e}")))?;
    mac.update(message);
    Ok(hex::encode(mac.finalize().into_bytes()))
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    black_box(diff) == 0
}

fn composite_key(tenant_id: &str, id: &str) -> String {
    format!("{tenant_id}::{id}")
}

fn tenant_prefix(tenant_id: &str) -> String {
    format!("{tenant_id}::")
}

#[derive(Debug, Error)]
pub enum MigrationProxyError {
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("version conflict: expected {expected}, actual {actual}")]
    VersionConflict { expected: u64, actual: u64 },
    #[error("service degraded for tenant: {0}")]
    Degraded(String),
    #[error("storage error: {0}")]
    Storage(String),
}

impl From<heed::Error> for MigrationProxyError {
    fn from(err: heed::Error) -> Self {
        Self::Storage(err.to_string())
    }
}

impl From<serde_json::Error> for MigrationProxyError {
    fn from(err: serde_json::Error) -> Self {
        Self::InvalidInput(format!("json error: {err}"))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigrationProfile {
    pub id: String,
    pub tenant_id: String,
    pub name: String,
    pub source_engine: String,
    pub target_index_uid: String,
    pub index_map: HashMap<String, String>,
    pub source_api_key_hmac: String,
    pub active: bool,
    pub translated_count: u64,
    pub version: u64,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateMigrationProfileRequest {
    pub name: String,
    pub source_engine: String,
    pub target_index_uid: String,
    #[serde(default)]
    pub index_map: HashMap<String, String>,
    #[serde(default)]
    pub source_api_key_hint: Option<String>,
    #[serde(default)]
    pub active: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateMigrationProfileRequest {
    pub expected_version: u64,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub target_index_uid: Option<String>,
    #[serde(default)]
    pub index_map: Option<HashMap<String, String>>,
    #[serde(default)]
    pub active: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TranslateQueryRequest {
    #[serde(default)]
    pub source_index: Option<String>,
    pub payload: Value,
    #[serde(default)]
    pub presented_source_key: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompatibilityGap {
    pub field: String,
    pub severity: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TranslateQueryResponse {
    pub profile_id: String,
    pub source_engine: String,
    pub resolved_target_index: String,
    pub granola_request: Value,
    pub compatibility_score: u8,
    pub unsupported_gaps: Vec<CompatibilityGap>,
    pub source_key_verified: Option<bool>,
    pub request_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigrationCloudEvent {
    pub specversion: String,
    pub id: String,
    pub source: String,
    pub event_type: String,
    pub tenant_id: String,
    pub subject: String,
    pub time_ms: i64,
    pub data: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigrationDegradedState {
    pub tenant_id: String,
    pub degraded: bool,
    pub updated_at_ms: i64,
}

pub struct MigrationProxyStore {
    env: Env<WithoutTls>,
    profiles: Database<'static, Str, Str>,
    idempotency: Database<'static, Str, Str>,
    events: Database<'static, Str, Str>,
    degraded: Database<'static, Str, Str>,
}

impl MigrationProxyStore {
    pub fn open<P: AsRef<Path>>(dir: P) -> Result<Self, MigrationProxyError> {
        std::fs::create_dir_all(dir.as_ref())
            .map_err(|e| MigrationProxyError::Storage(format!("create_dir_all failed: {e}")))?;
        let env = unsafe {
            EnvOpenOptions::new()
                .read_txn_without_tls()
                .map_size(64 * 1024 * 1024)
                .max_dbs(8)
                .open(dir.as_ref())?
        };
        let wtxn = env.write_txn()?;
        let CommitOrAbort::Commit((profiles, idempotency, events, degraded)) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, heed::Error> {
                let profiles = dbo.create_database::<Str, Str>(wtxn, Some("migration_profiles"))?;
                let idempotency =
                    dbo.create_database::<Str, Str>(wtxn, Some("migration_idempotency"))?;
                let events = dbo.create_database::<Str, Str>(wtxn, Some("migration_events"))?;
                let degraded = dbo.create_database::<Str, Str>(wtxn, Some("migration_degraded"))?;
                Ok(CommitOrAbort::<_, ()>::Commit((profiles, idempotency, events, degraded)))
            })?
        else {
            return Err(MigrationProxyError::Storage("aborted db init".into()));
        };
        Ok(Self { env, profiles, idempotency, events, degraded })
    }

    fn validate_engine(engine: &str) -> Result<String, MigrationProxyError> {
        let lower = engine.trim().to_ascii_lowercase();
        match lower.as_str() {
            "algolia" | "elasticsearch" => Ok(lower),
            _ => Err(MigrationProxyError::InvalidInput(
                "source_engine must be 'algolia' or 'elasticsearch'".to_string(),
            )),
        }
    }

    fn emit_event(
        &self,
        wtxn: &mut heed::RwTxn<'_>,
        tenant_id: &str,
        event_type: &str,
        subject: &str,
        data: Value,
    ) -> Result<(), MigrationProxyError> {
        let time_ms = now_ms();
        let id = Uuid::new_v4().to_string();
        let event = MigrationCloudEvent {
            specversion: "1.0".to_string(),
            id: id.clone(),
            source: "granola/migration-proxy".to_string(),
            event_type: event_type.to_string(),
            tenant_id: tenant_id.to_string(),
            subject: subject.to_string(),
            time_ms,
            data,
        };
        let key = format!("{tenant_id}::{time_ms:013}::{id}");
        let encoded = serde_json::to_string(&event)?;
        self.events.put(wtxn, &key, &encoded)?;
        Ok(())
    }

    pub fn list_profiles(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<MigrationProfile>, MigrationProxyError> {
        let rtxn = self.env.read_txn()?;
        let prefix = tenant_prefix(tenant_id);
        let mut out = Vec::new();
        for entry in self.profiles.prefix_iter(&rtxn, &prefix)? {
            let (_, val) = entry?;
            out.push(serde_json::from_str(val)?);
        }
        Ok(out)
    }

    pub fn get_profile(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<MigrationProfile, MigrationProxyError> {
        let rtxn = self.env.read_txn()?;
        let key = composite_key(tenant_id, id);
        let Some(val) = self.profiles.get(&rtxn, &key)? else {
            return Err(MigrationProxyError::NotFound(id.to_string()));
        };
        Ok(serde_json::from_str(val)?)
    }

    pub fn create_profile(
        &self,
        tenant_id: &str,
        actor: &str,
        signing_secret: &[u8],
        idempotency_key: Option<&str>,
        req: CreateMigrationProfileRequest,
    ) -> Result<MigrationProfile, MigrationProxyError> {
        let name = req.name.trim();
        let target = req.target_index_uid.trim();
        if name.is_empty() {
            return Err(MigrationProxyError::InvalidInput("name must not be empty".to_string()));
        }
        if target.is_empty() {
            return Err(MigrationProxyError::InvalidInput(
                "target_index_uid must not be empty".to_string(),
            ));
        }
        let source_engine = Self::validate_engine(&req.source_engine)?;
        let source_api_key_hmac = match req.source_api_key_hint.as_deref() {
            Some(hint) if !hint.trim().is_empty() => {
                hmac_sha256_hex(signing_secret, hint.trim().as_bytes())?
            }
            _ => String::new(),
        };

        let mut wtxn = self.env.write_txn()?;
        if let Some(idem) = idempotency_key.filter(|s| !s.trim().is_empty()) {
            let idem_key = composite_key(tenant_id, idem.trim());
            if let Some(existing_id) = self.idempotency.get(&wtxn, &idem_key)? {
                let pkey = composite_key(tenant_id, existing_id);
                if let Some(raw) = self.profiles.get(&wtxn, &pkey)? {
                    return Ok(serde_json::from_str(raw)?);
                }
            }
        }

        let id = format!("mig-{}", Uuid::new_v4().simple());
        let ts = now_ms();
        let profile = MigrationProfile {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            name: name.to_string(),
            source_engine,
            target_index_uid: target.to_string(),
            index_map: req.index_map,
            source_api_key_hmac,
            active: req.active.unwrap_or(true),
            translated_count: 0,
            version: 1,
            created_at_ms: ts,
            updated_at_ms: ts,
        };
        let pkey = composite_key(tenant_id, &id);
        self.profiles.put(&mut wtxn, &pkey, &serde_json::to_string(&profile)?)?;
        if let Some(idem) = idempotency_key.filter(|s| !s.trim().is_empty()) {
            let idem_key = composite_key(tenant_id, idem.trim());
            self.idempotency.put(&mut wtxn, &idem_key, &id)?;
        }
        self.emit_event(
            &mut wtxn,
            tenant_id,
            "granola.migration_proxy.created",
            &id,
            json!({ "actor": actor, "source_engine": profile.source_engine, "target_index_uid": profile.target_index_uid }),
        )?;
        wtxn.commit()?;
        Ok(profile)
    }

    pub fn update_profile(
        &self,
        tenant_id: &str,
        actor: &str,
        id: &str,
        req: UpdateMigrationProfileRequest,
    ) -> Result<MigrationProfile, MigrationProxyError> {
        let mut wtxn = self.env.write_txn()?;
        let pkey = composite_key(tenant_id, id);
        let Some(raw) = self.profiles.get(&wtxn, &pkey)? else {
            return Err(MigrationProxyError::NotFound(id.to_string()));
        };
        let mut profile: MigrationProfile = serde_json::from_str(raw)?;
        if profile.version != req.expected_version {
            return Err(MigrationProxyError::VersionConflict {
                expected: req.expected_version,
                actual: profile.version,
            });
        }
        if let Some(name) = req.name {
            let trimmed = name.trim();
            if trimmed.is_empty() {
                return Err(MigrationProxyError::InvalidInput(
                    "name must not be empty".to_string(),
                ));
            }
            profile.name = trimmed.to_string();
        }
        if let Some(target) = req.target_index_uid {
            let trimmed = target.trim();
            if trimmed.is_empty() {
                return Err(MigrationProxyError::InvalidInput(
                    "target_index_uid must not be empty".to_string(),
                ));
            }
            profile.target_index_uid = trimmed.to_string();
        }
        if let Some(map) = req.index_map {
            profile.index_map = map;
        }
        if let Some(active) = req.active {
            profile.active = active;
        }
        profile.version += 1;
        profile.updated_at_ms = now_ms();
        self.profiles.put(&mut wtxn, &pkey, &serde_json::to_string(&profile)?)?;
        self.emit_event(
            &mut wtxn,
            tenant_id,
            "granola.migration_proxy.updated",
            id,
            json!({ "actor": actor, "version": profile.version }),
        )?;
        wtxn.commit()?;
        Ok(profile)
    }

    pub fn delete_profile(
        &self,
        tenant_id: &str,
        actor: &str,
        id: &str,
    ) -> Result<(), MigrationProxyError> {
        let mut wtxn = self.env.write_txn()?;
        let pkey = composite_key(tenant_id, id);
        if self.profiles.get(&wtxn, &pkey)?.is_none() {
            return Err(MigrationProxyError::NotFound(id.to_string()));
        }
        self.profiles.delete(&mut wtxn, &pkey)?;
        let prefix = tenant_prefix(tenant_id);
        let mut stale_idem = Vec::new();
        for entry in self.idempotency.prefix_iter(&wtxn, &prefix)? {
            let (k, v) = entry?;
            if v == id {
                stale_idem.push(k.to_string());
            }
        }
        for k in stale_idem {
            self.idempotency.delete(&mut wtxn, &k)?;
        }
        self.emit_event(
            &mut wtxn,
            tenant_id,
            "granola.migration_proxy.deleted",
            id,
            json!({ "actor": actor }),
        )?;
        wtxn.commit()?;
        Ok(())
    }

    pub fn translate_query(
        &self,
        tenant_id: &str,
        actor: &str,
        id: &str,
        signing_secret: &[u8],
        req: TranslateQueryRequest,
    ) -> Result<TranslateQueryResponse, MigrationProxyError> {
        let mut wtxn = self.env.write_txn()?;
        let dkey = composite_key(tenant_id, "degraded");
        if let Some(raw_d) = self.degraded.get(&wtxn, &dkey)? {
            let state: MigrationDegradedState = serde_json::from_str(raw_d)?;
            if state.degraded {
                return Err(MigrationProxyError::Degraded(tenant_id.to_string()));
            }
        }
        let pkey = composite_key(tenant_id, id);
        let Some(raw) = self.profiles.get(&wtxn, &pkey)? else {
            return Err(MigrationProxyError::NotFound(id.to_string()));
        };
        let mut profile: MigrationProfile = serde_json::from_str(raw)?;
        if !profile.active {
            return Err(MigrationProxyError::Degraded(format!("profile {id} is inactive")));
        }

        let source_key_verified = if !profile.source_api_key_hmac.is_empty() {
            match req.presented_source_key.as_deref() {
                Some(k) => {
                    let computed = hmac_sha256_hex(signing_secret, k.trim().as_bytes())?;
                    Some(ct_eq(computed.as_bytes(), profile.source_api_key_hmac.as_bytes()))
                }
                None => Some(false),
            }
        } else {
            None
        };

        let resolved_target_index = req
            .source_index
            .as_deref()
            .and_then(|s| profile.index_map.get(s))
            .cloned()
            .unwrap_or_else(|| profile.target_index_uid.clone());

        let (granola_request, unsupported_gaps) = match profile.source_engine.as_str() {
            "algolia" => translate_algolia(&req.payload)?,
            "elasticsearch" => translate_elasticsearch(&req.payload)?,
            other => {
                return Err(MigrationProxyError::InvalidInput(format!(
                    "unsupported source_engine: {other}"
                )));
            }
        };

        let penalty = (unsupported_gaps.len() as u8).saturating_mul(15);
        let compatibility_score = 100u8.saturating_sub(penalty);
        let request_sha256 = sha256_hex(serde_json::to_string(&granola_request)?.as_bytes());

        profile.translated_count += 1;
        profile.updated_at_ms = now_ms();
        self.profiles.put(&mut wtxn, &pkey, &serde_json::to_string(&profile)?)?;
        self.emit_event(
            &mut wtxn,
            tenant_id,
            "granola.migration_proxy.translated",
            id,
            json!({
                "actor": actor,
                "source_engine": profile.source_engine,
                "compatibility_score": compatibility_score,
                "gap_count": unsupported_gaps.len()
            }),
        )?;
        wtxn.commit()?;

        Ok(TranslateQueryResponse {
            profile_id: id.to_string(),
            source_engine: profile.source_engine,
            resolved_target_index,
            granola_request,
            compatibility_score,
            unsupported_gaps,
            source_key_verified,
            request_sha256,
        })
    }

    pub fn list_events(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<MigrationCloudEvent>, MigrationProxyError> {
        let rtxn = self.env.read_txn()?;
        let prefix = tenant_prefix(tenant_id);
        let mut out = Vec::new();
        for entry in self.events.prefix_iter(&rtxn, &prefix)? {
            let (_, val) = entry?;
            out.push(serde_json::from_str(val)?);
        }
        Ok(out)
    }

    pub fn set_degraded(
        &self,
        tenant_id: &str,
        actor: &str,
        degraded: bool,
    ) -> Result<MigrationDegradedState, MigrationProxyError> {
        let mut wtxn = self.env.write_txn()?;
        let state = MigrationDegradedState {
            tenant_id: tenant_id.to_string(),
            degraded,
            updated_at_ms: now_ms(),
        };
        let key = composite_key(tenant_id, "degraded");
        self.degraded.put(&mut wtxn, &key, &serde_json::to_string(&state)?)?;
        self.emit_event(
            &mut wtxn,
            tenant_id,
            "granola.migration_proxy.degraded_changed",
            tenant_id,
            json!({ "actor": actor, "degraded": degraded }),
        )?;
        wtxn.commit()?;
        Ok(state)
    }

    pub fn is_degraded(&self, tenant_id: &str) -> Result<bool, MigrationProxyError> {
        let rtxn = self.env.read_txn()?;
        let key = composite_key(tenant_id, "degraded");
        match self.degraded.get(&rtxn, &key)? {
            Some(raw) => {
                let state: MigrationDegradedState = serde_json::from_str(raw)?;
                Ok(state.degraded)
            }
            None => Ok(false),
        }
    }
}

fn translate_algolia(
    payload: &Value,
) -> Result<(Value, Vec<CompatibilityGap>), MigrationProxyError> {
    let obj = payload.as_object().ok_or_else(|| {
        MigrationProxyError::InvalidInput("Algolia payload must be a JSON object".to_string())
    })?;
    let mut out = serde_json::Map::new();
    let mut gaps = Vec::new();

    if let Some(q) = obj.get("query").and_then(Value::as_str) {
        out.insert("q".to_string(), Value::String(q.to_string()));
    }
    if let Some(hits) = obj.get("hitsPerPage").and_then(Value::as_u64) {
        out.insert("limit".to_string(), Value::from(hits));
    }
    if let Some(page) = obj.get("page").and_then(Value::as_u64) {
        let limit = out.get("limit").and_then(Value::as_u64).unwrap_or(20);
        out.insert("offset".to_string(), Value::from(page * limit));
    }
    if let Some(filters) = obj.get("filters") {
        out.insert("filter".to_string(), filters.clone());
    }
    if let Some(facets) = obj.get("facets") {
        out.insert("facets".to_string(), facets.clone());
    }
    if let Some(attrs) = obj.get("attributesToRetrieve") {
        out.insert("attributesToRetrieve".to_string(), attrs.clone());
    }
    if obj.contains_key("aroundLatLng") {
        gaps.push(CompatibilityGap {
            field: "aroundLatLng".to_string(),
            severity: "warning".to_string(),
            reason: "convert aroundLatLng to Granola _geoRadius() filter".to_string(),
        });
    }
    if obj.contains_key("personalizationImpact") {
        gaps.push(CompatibilityGap {
            field: "personalizationImpact".to_string(),
            severity: "warning".to_string(),
            reason: "map personalizationImpact to Granola LTR profile".to_string(),
        });
    }
    Ok((Value::Object(out), gaps))
}

fn translate_elasticsearch(
    payload: &Value,
) -> Result<(Value, Vec<CompatibilityGap>), MigrationProxyError> {
    let obj = payload.as_object().ok_or_else(|| {
        MigrationProxyError::InvalidInput("Elasticsearch payload must be a JSON object".to_string())
    })?;
    let mut out = serde_json::Map::new();
    let mut gaps = Vec::new();

    if let Some(size) = obj.get("size").and_then(Value::as_u64) {
        out.insert("limit".to_string(), Value::from(size));
    }
    if let Some(from) = obj.get("from").and_then(Value::as_u64) {
        out.insert("offset".to_string(), Value::from(from));
    }
    if let Some(query) = obj.get("query").and_then(Value::as_object) {
        if let Some(multi) = query.get("multi_match").and_then(Value::as_object) {
            if let Some(q) = multi.get("query").and_then(Value::as_str) {
                out.insert("q".to_string(), Value::String(q.to_string()));
            }
            if let Some(fields) = multi.get("fields") {
                out.insert("attributesToSearchOn".to_string(), fields.clone());
            }
        } else if let Some(match_obj) = query.get("match").and_then(Value::as_object) {
            if let Some((_field, val)) = match_obj.iter().next() {
                if let Some(s) = val.as_str() {
                    out.insert("q".to_string(), Value::String(s.to_string()));
                } else if let Some(s) = val.get("query").and_then(Value::as_str) {
                    out.insert("q".to_string(), Value::String(s.to_string()));
                }
            }
        } else if query.contains_key("script_score") {
            gaps.push(CompatibilityGap {
                field: "query.script_score".to_string(),
                severity: "warning".to_string(),
                reason: "Painless script_score requires manual ranking rule migration".to_string(),
            });
        }
    }
    if obj.contains_key("aggs") || obj.contains_key("aggregations") {
        gaps.push(CompatibilityGap {
            field: "aggs".to_string(),
            severity: "warning".to_string(),
            reason: "nested Elasticsearch aggregations map partially to Granola facets".to_string(),
        });
    }
    Ok((Value::Object(out), gaps))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    const SECRET: &[u8] = b"granola-batch13-test-signing-secret-32b";

    #[test]
    fn crud_idempotency_and_optimistic_lock() {
        let dir = tempdir().unwrap();
        let store = MigrationProxyStore::open(dir.path()).unwrap();
        let req = CreateMigrationProfileRequest {
            name: "Algolia Prod Cutover".into(),
            source_engine: "algolia".into(),
            target_index_uid: "products".into(),
            index_map: HashMap::from([("prod_algolia".into(), "products_v2".into())]),
            source_api_key_hint: Some("alg-live-key".into()),
            active: Some(true),
        };
        let p1 = store.create_profile("t1", "alice", SECRET, Some("idem-1"), req.clone()).unwrap();
        let p2 = store.create_profile("t1", "alice", SECRET, Some("idem-1"), req).unwrap();
        assert_eq!(p1.id, p2.id);

        let updated = store
            .update_profile(
                "t1",
                "alice",
                &p1.id,
                UpdateMigrationProfileRequest {
                    expected_version: 1,
                    name: Some("Algolia Cutover v2".into()),
                    target_index_uid: None,
                    index_map: None,
                    active: Some(true),
                },
            )
            .unwrap();
        assert_eq!(updated.version, 2);

        let conflict = store.update_profile(
            "t1",
            "alice",
            &p1.id,
            UpdateMigrationProfileRequest {
                expected_version: 1,
                name: Some("stale".into()),
                target_index_uid: None,
                index_map: None,
                active: None,
            },
        );
        assert!(matches!(
            conflict,
            Err(MigrationProxyError::VersionConflict { expected: 1, actual: 2 })
        ));
    }

    #[test]
    fn translate_algolia_and_elasticsearch_with_gaps() {
        let dir = tempdir().unwrap();
        let store = MigrationProxyStore::open(dir.path()).unwrap();
        let alg = store
            .create_profile(
                "t1",
                "alice",
                SECRET,
                None,
                CreateMigrationProfileRequest {
                    name: "Algolia".into(),
                    source_engine: "algolia".into(),
                    target_index_uid: "docs".into(),
                    index_map: HashMap::from([("alg_docs".into(), "docs_prod".into())]),
                    source_api_key_hint: Some("secret-alg".into()),
                    active: Some(true),
                },
            )
            .unwrap();
        let res = store
            .translate_query(
                "t1",
                "alice",
                &alg.id,
                SECRET,
                TranslateQueryRequest {
                    source_index: Some("alg_docs".into()),
                    payload: json!({ "query": "rust search", "hitsPerPage": 10, "page": 2, "aroundLatLng": "30.9,75.8" }),
                    presented_source_key: Some("secret-alg".into()),
                },
            )
            .unwrap();
        assert_eq!(res.resolved_target_index, "docs_prod");
        assert_eq!(res.granola_request["q"], "rust search");
        assert_eq!(res.granola_request["limit"], 10);
        assert_eq!(res.granola_request["offset"], 20);
        assert_eq!(res.source_key_verified, Some(true));
        assert_eq!(res.unsupported_gaps.len(), 1);

        let es = store
            .create_profile(
                "t1",
                "alice",
                SECRET,
                None,
                CreateMigrationProfileRequest {
                    name: "ES".into(),
                    source_engine: "elasticsearch".into(),
                    target_index_uid: "logs".into(),
                    index_map: HashMap::new(),
                    source_api_key_hint: None,
                    active: Some(true),
                },
            )
            .unwrap();
        let es_res = store
            .translate_query(
                "t1",
                "alice",
                &es.id,
                SECRET,
                TranslateQueryRequest {
                    source_index: None,
                    payload: json!({ "size": 5, "from": 10, "query": { "multi_match": { "query": "timeout", "fields": ["msg"] } }, "aggs": {} }),
                    presented_source_key: None,
                },
            )
            .unwrap();
        assert_eq!(es_res.granola_request["q"], "timeout");
        assert_eq!(es_res.granola_request["limit"], 5);
        assert_eq!(es_res.unsupported_gaps.len(), 1);
    }

    #[test]
    fn degraded_mode_tenant_isolation_and_cascading_delete() {
        let dir = tempdir().unwrap();
        let store = MigrationProxyStore::open(dir.path()).unwrap();
        let p = store
            .create_profile(
                "t1",
                "alice",
                SECRET,
                Some("idem-del"),
                CreateMigrationProfileRequest {
                    name: "A".into(),
                    source_engine: "algolia".into(),
                    target_index_uid: "idx".into(),
                    index_map: HashMap::new(),
                    source_api_key_hint: None,
                    active: Some(true),
                },
            )
            .unwrap();
        assert!(store.get_profile("t2", &p.id).is_err());

        store.set_degraded("t1", "ops", true).unwrap();
        let blocked = store.translate_query(
            "t1",
            "alice",
            &p.id,
            SECRET,
            TranslateQueryRequest {
                source_index: None,
                payload: json!({ "query": "hello" }),
                presented_source_key: None,
            },
        );
        assert!(matches!(blocked, Err(MigrationProxyError::Degraded(_))));

        store.delete_profile("t1", "alice", &p.id).unwrap();
        assert!(store.get_profile("t1", &p.id).is_err());
        assert!(!store.list_events("t1").unwrap().is_empty());
    }

    #[test]
    fn rejects_invalid_engine() {
        let dir = tempdir().unwrap();
        let store = MigrationProxyStore::open(dir.path()).unwrap();
        let err = store.create_profile(
            "t1",
            "alice",
            SECRET,
            None,
            CreateMigrationProfileRequest {
                name: "Bad".into(),
                source_engine: "solr".into(),
                target_index_uid: "idx".into(),
                index_map: HashMap::new(),
                source_api_key_hint: None,
                active: Some(true),
            },
        );
        assert!(matches!(err, Err(MigrationProxyError::InvalidInput(_))));
    }
}
