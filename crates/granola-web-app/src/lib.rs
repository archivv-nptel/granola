//! Granola `R24-F38` — Standalone Web Application (`contracts.ui.webshell.npm.v1`).
//!
//! ACID LMDB (`heed 0.23.0`) persistence for tenant-scoped standalone web workspace
//! sessions with route and SSO provider validation, WCAG AA and `< 120s` onboarding
//! SLA tracking, deterministic SHA-256 preference digests, standalone shell bootstrap
//! hydration, `Idempotency-Key` deduplication, optimistic locking (`expected_version`
//! -> 409 Conflict), cascading deletes without resurrection, per-tenant degraded mode,
//! and an immutable CloudEvents 1.0 audit ledger.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use heed::types::{SerdeJson, Str};
use heed::{Database, Env, EnvOpenOptions, WithoutTls};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub const FEATURE_ID: &str = "R24-F38";
pub const CONTRACT_ID: &str = "contracts.ui.webshell.npm.v1";
pub const CLOUDEVENT_TYPE: &str = "com.strataiq.r24.standalone_web_application.v1";
pub const TABLE_NAME: &str = "granola_web_workspace_sessions_f38";

const MAX_LMDB_DBS: u32 = 8;
const LMDB_MAP_SIZE: usize = 64 * 1024 * 1024;
const ONBOARDING_SLA_SECONDS: u32 = 120;

pub const VALID_ROUTES: [&str; 6] =
    ["/clusters", "/indexes/:uid", "/workbench", "/chats", "/connectors", "/security"];

pub const VALID_SSO_PROVIDERS: [&str; 4] = ["oidc", "saml", "passkeys", "local_api_key"];

#[derive(Debug, Error)]
pub enum WebAppError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("web workspace session not found: {0}")]
    NotFound(String),
    #[error("version conflict: expected {expected}, actual {actual}")]
    VersionConflict { expected: u64, actual: u64 },
    #[error("storage error: {0}")]
    Storage(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CreateWebSessionInput {
    pub user_id: String,
    pub active_route: String,
    pub theme_token: String,
    pub sso_provider: String,
    pub wcag_aa_verified: bool,
    pub onboarding_seconds: u32,
    pub prefs: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateWebSessionInput {
    pub expected_version: u64,
    pub active_route: Option<String>,
    pub prefs: Option<BTreeMap<String, String>>,
    pub status: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BootstrapResult {
    pub session_id: String,
    pub tenant_id: String,
    pub standalone_mode: bool,
    pub routes: Vec<String>,
    pub feature_flags: BTreeMap<String, bool>,
    pub degraded_banner: bool,
    pub prefs_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WebWorkspaceSessionRecord {
    pub id: String,
    pub tenant_id: String,
    pub user_id: String,
    pub active_route: String,
    pub theme_token: String,
    pub sso_provider: String,
    pub wcag_aa_verified: bool,
    pub onboarding_seconds: u32,
    pub sla_met: bool,
    pub prefs: BTreeMap<String, String>,
    pub prefs_sha256: String,
    pub status: String,
    pub version: u64,
    pub created_by: String,
    pub updated_by: String,
    pub created_at: u64,
    pub updated_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CloudEventEnvelope {
    pub specversion: String,
    pub id: String,
    pub source: String,
    #[serde(rename = "type")]
    pub event_type: String,
    pub subject: String,
    pub time: String,
    pub datacontenttype: String,
    pub tenant_id: String,
    pub actor_id: String,
    pub contract_id: String,
    pub action: String,
    pub data: serde_json::Value,
}

pub struct WebAppStore {
    env: Env<WithoutTls>,
    sessions: Database<'static, Str, SerdeJson<WebWorkspaceSessionRecord>>,
    idempotency: Database<'static, Str, SerdeJson<String>>,
    events: Database<'static, Str, SerdeJson<CloudEventEnvelope>>,
    degraded: Database<'static, Str, SerdeJson<bool>>,
}

impl WebAppStore {
    pub fn open(path: &Path) -> Result<Self, WebAppError> {
        fs::create_dir_all(path).map_err(|e| WebAppError::Storage(e.to_string()))?;
        let mut options = EnvOpenOptions::new().read_txn_without_tls();
        options.map_size(LMDB_MAP_SIZE).max_dbs(MAX_LMDB_DBS);
        // SAFETY: Environment is owned exclusively by this store instance with WithoutTls enabled.
        let env = unsafe { options.open(path) }.map_err(|e| WebAppError::Storage(e.to_string()))?;
        let wtxn = env.write_txn().map_err(|e| WebAppError::Storage(e.to_string()))?;
        let heed::CommitOrAbort::Commit((sessions, idempotency, events, degraded)) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, heed::Error> {
                let sessions = dbo.create_database(wtxn, Some("granola_f38_sessions"))?;
                let idempotency = dbo.create_database(wtxn, Some("granola_f38_idempotency"))?;
                let events = dbo.create_database(wtxn, Some("granola_f38_events"))?;
                let degraded = dbo.create_database(wtxn, Some("granola_f38_degraded"))?;
                Ok(heed::CommitOrAbort::<_, ()>::Commit((sessions, idempotency, events, degraded)))
            })
            .map_err(|e| WebAppError::Storage(format!("lmdb init failed: {e:?}")))?
        else {
            return Err(WebAppError::Storage("lmdb init aborted".to_string()));
        };
        Ok(Self { env, sessions, idempotency, events, degraded })
    }

    fn now_secs() -> u64 {
        SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
    }

    fn tenant_key(tenant_id: &str, id: &str) -> String {
        format!("{tenant_id}\0{id}")
    }

    fn tenant_prefix(tenant_id: &str) -> String {
        format!("{tenant_id}\0")
    }

    fn validate_identifier(field: &str, value: &str) -> Result<(), WebAppError> {
        if value.trim().is_empty() {
            return Err(WebAppError::Validation(format!("{field} must not be empty")));
        }
        if value.contains('\0') {
            return Err(WebAppError::Validation(format!("{field} must not contain null bytes")));
        }
        Ok(())
    }

    fn validate_route(route: &str) -> Result<(), WebAppError> {
        if !VALID_ROUTES.contains(&route) {
            return Err(WebAppError::Validation(format!(
                "invalid active_route '{route}'; must be one of {}",
                VALID_ROUTES.join(", ")
            )));
        }
        Ok(())
    }

    fn validate_sso_provider(provider: &str) -> Result<(), WebAppError> {
        if !VALID_SSO_PROVIDERS.contains(&provider) {
            return Err(WebAppError::Validation(format!(
                "invalid sso_provider '{provider}'; must be one of {}",
                VALID_SSO_PROVIDERS.join(", ")
            )));
        }
        Ok(())
    }

    fn validate_status(status: &str) -> Result<(), WebAppError> {
        if !matches!(status, "active" | "idle" | "suspended" | "closed") {
            return Err(WebAppError::Validation(format!("invalid session status: {status}")));
        }
        Ok(())
    }

    fn compute_prefs_sha256(prefs: &BTreeMap<String, String>) -> String {
        let mut hasher = Sha256::new();
        for (k, v) in prefs {
            hasher.update((k.len() as u64).to_be_bytes());
            hasher.update(k.as_bytes());
            hasher.update(b"=");
            hasher.update((v.len() as u64).to_be_bytes());
            hasher.update(v.as_bytes());
            hasher.update(b";");
        }
        hex::encode(hasher.finalize())
    }

    fn build_event(
        tenant_id: &str,
        actor_id: &str,
        subject: &str,
        action: &str,
        data: serde_json::Value,
    ) -> CloudEventEnvelope {
        CloudEventEnvelope {
            specversion: "1.0".to_string(),
            id: Uuid::new_v4().to_string(),
            source: format!("/granola/{FEATURE_ID}"),
            event_type: CLOUDEVENT_TYPE.to_string(),
            subject: subject.to_string(),
            time: format!("{}", Self::now_secs()),
            datacontenttype: "application/json".to_string(),
            tenant_id: tenant_id.to_string(),
            actor_id: actor_id.to_string(),
            contract_id: CONTRACT_ID.to_string(),
            action: action.to_string(),
            data,
        }
    }

    fn append_event(
        &self,
        wtxn: &mut heed::RwTxn<'_>,
        event: &CloudEventEnvelope,
    ) -> Result<(), WebAppError> {
        let key = format!("{}\0{:020}\0{}", event.tenant_id, Self::now_secs(), event.id);
        self.events.put(wtxn, &key, event).map_err(|e| WebAppError::Storage(e.to_string()))
    }

    fn hydrate_feature_flags(record: &WebWorkspaceSessionRecord) -> BTreeMap<String, bool> {
        let mut flags = BTreeMap::new();
        flags.insert("standalone_webshell".to_string(), true);
        flags.insert("wcag_aa_high_contrast".to_string(), record.wcag_aa_verified);
        flags.insert("sso_federation".to_string(), record.sso_provider != "local_api_key");
        flags.insert("onboarding_sla_fast_path".to_string(), record.sla_met);
        flags.insert("query_workbench_v2".to_string(), true);
        flags
    }

    pub fn create_session(
        &self,
        tenant_id: &str,
        actor_id: &str,
        idempotency_key: Option<&str>,
        input: CreateWebSessionInput,
    ) -> Result<(WebWorkspaceSessionRecord, bool), WebAppError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("actor_id", actor_id)?;
        Self::validate_identifier("user_id", &input.user_id)?;
        Self::validate_identifier("theme_token", &input.theme_token)?;
        Self::validate_route(&input.active_route)?;
        Self::validate_sso_provider(&input.sso_provider)?;

        let mut wtxn = self.env.write_txn().map_err(|e| WebAppError::Storage(e.to_string()))?;

        if let Some(idem) = idempotency_key {
            Self::validate_identifier("idempotency_key", idem)?;
            let ikey = Self::tenant_key(tenant_id, idem);
            if let Some(existing_id) = self
                .idempotency
                .get(&wtxn, &ikey)
                .map_err(|e| WebAppError::Storage(e.to_string()))?
            {
                let skey = Self::tenant_key(tenant_id, &existing_id);
                if let Some(existing) = self
                    .sessions
                    .get(&wtxn, &skey)
                    .map_err(|e| WebAppError::Storage(e.to_string()))?
                {
                    return Ok((existing, true));
                }
            }
        }

        let now = Self::now_secs();
        let id = Uuid::new_v4().to_string();
        let prefs_sha256 = Self::compute_prefs_sha256(&input.prefs);
        let sla_met = input.onboarding_seconds < ONBOARDING_SLA_SECONDS && input.wcag_aa_verified;

        let record = WebWorkspaceSessionRecord {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            user_id: input.user_id,
            active_route: input.active_route,
            theme_token: input.theme_token,
            sso_provider: input.sso_provider,
            wcag_aa_verified: input.wcag_aa_verified,
            onboarding_seconds: input.onboarding_seconds,
            sla_met,
            prefs: input.prefs,
            prefs_sha256,
            status: "active".to_string(),
            version: 1,
            created_by: actor_id.to_string(),
            updated_by: actor_id.to_string(),
            created_at: now,
            updated_at: now,
        };

        let skey = Self::tenant_key(tenant_id, &id);
        self.sessions
            .put(&mut wtxn, &skey, &record)
            .map_err(|e| WebAppError::Storage(e.to_string()))?;

        if let Some(idem) = idempotency_key {
            let ikey = Self::tenant_key(tenant_id, idem);
            self.idempotency
                .put(&mut wtxn, &ikey, &id)
                .map_err(|e| WebAppError::Storage(e.to_string()))?;
        }

        let ev = Self::build_event(
            tenant_id,
            actor_id,
            &id,
            "web_session.created",
            serde_json::json!({
                "table": TABLE_NAME,
                "active_route": record.active_route,
                "sso_provider": record.sso_provider,
                "wcag_aa_verified": record.wcag_aa_verified,
                "onboarding_seconds": record.onboarding_seconds,
                "sla_met": record.sla_met,
                "prefs_sha256": record.prefs_sha256,
            }),
        );
        self.append_event(&mut wtxn, &ev)?;
        wtxn.commit().map_err(|e| WebAppError::Storage(e.to_string()))?;
        Ok((record, false))
    }

    pub fn get_session(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<WebWorkspaceSessionRecord, WebAppError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("id", id)?;
        let rtxn = self.env.read_txn().map_err(|e| WebAppError::Storage(e.to_string()))?;
        let skey = Self::tenant_key(tenant_id, id);
        self.sessions
            .get(&rtxn, &skey)
            .map_err(|e| WebAppError::Storage(e.to_string()))?
            .ok_or_else(|| WebAppError::NotFound(id.to_string()))
    }

    pub fn list_sessions(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<WebWorkspaceSessionRecord>, WebAppError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        let rtxn = self.env.read_txn().map_err(|e| WebAppError::Storage(e.to_string()))?;
        let prefix = Self::tenant_prefix(tenant_id);
        let mut out = Vec::new();
        let iter = self
            .sessions
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| WebAppError::Storage(e.to_string()))?;
        for item in iter {
            let (_, val) = item.map_err(|e| WebAppError::Storage(e.to_string()))?;
            out.push(val);
        }
        Ok(out)
    }

    pub fn update_session(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        input: UpdateWebSessionInput,
    ) -> Result<WebWorkspaceSessionRecord, WebAppError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("actor_id", actor_id)?;
        Self::validate_identifier("id", id)?;

        let mut wtxn = self.env.write_txn().map_err(|e| WebAppError::Storage(e.to_string()))?;
        let skey = Self::tenant_key(tenant_id, id);
        let mut record = self
            .sessions
            .get(&wtxn, &skey)
            .map_err(|e| WebAppError::Storage(e.to_string()))?
            .ok_or_else(|| WebAppError::NotFound(id.to_string()))?;

        if record.version != input.expected_version {
            return Err(WebAppError::VersionConflict {
                expected: input.expected_version,
                actual: record.version,
            });
        }

        if let Some(route) = input.active_route {
            Self::validate_route(&route)?;
            record.active_route = route;
        }
        if let Some(prefs) = input.prefs {
            record.prefs_sha256 = Self::compute_prefs_sha256(&prefs);
            record.prefs = prefs;
        }
        if let Some(status) = input.status {
            Self::validate_status(&status)?;
            record.status = status;
        }

        record.version += 1;
        record.updated_by = actor_id.to_string();
        record.updated_at = Self::now_secs();

        self.sessions
            .put(&mut wtxn, &skey, &record)
            .map_err(|e| WebAppError::Storage(e.to_string()))?;

        let ev = Self::build_event(
            tenant_id,
            actor_id,
            id,
            "web_session.updated",
            serde_json::json!({
                "active_route": record.active_route,
                "status": record.status,
                "version": record.version,
                "prefs_sha256": record.prefs_sha256,
            }),
        );
        self.append_event(&mut wtxn, &ev)?;
        wtxn.commit().map_err(|e| WebAppError::Storage(e.to_string()))?;
        Ok(record)
    }

    pub fn delete_session(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
    ) -> Result<(), WebAppError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("actor_id", actor_id)?;
        Self::validate_identifier("id", id)?;

        let mut wtxn = self.env.write_txn().map_err(|e| WebAppError::Storage(e.to_string()))?;
        let skey = Self::tenant_key(tenant_id, id);
        let existed = self
            .sessions
            .delete(&mut wtxn, &skey)
            .map_err(|e| WebAppError::Storage(e.to_string()))?;
        if !existed {
            return Err(WebAppError::NotFound(id.to_string()));
        }

        // Cascade delete idempotency pointers to prevent resurrection.
        let prefix = Self::tenant_prefix(tenant_id);
        let keys_to_remove: Vec<String> = {
            let iter = self
                .idempotency
                .prefix_iter(&wtxn, &prefix)
                .map_err(|e| WebAppError::Storage(e.to_string()))?;
            let mut found = Vec::new();
            for item in iter {
                let (k, v) = item.map_err(|e| WebAppError::Storage(e.to_string()))?;
                if v == id {
                    found.push(k.to_string());
                }
            }
            found
        };
        for k in keys_to_remove {
            self.idempotency
                .delete(&mut wtxn, &k)
                .map_err(|e| WebAppError::Storage(e.to_string()))?;
        }

        let ev = Self::build_event(
            tenant_id,
            actor_id,
            id,
            "web_session.deleted",
            serde_json::json!({ "deleted_id": id }),
        );
        self.append_event(&mut wtxn, &ev)?;
        wtxn.commit().map_err(|e| WebAppError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn bootstrap_session(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<BootstrapResult, WebAppError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("id", id)?;
        let rtxn = self.env.read_txn().map_err(|e| WebAppError::Storage(e.to_string()))?;
        let skey = Self::tenant_key(tenant_id, id);
        let record = self
            .sessions
            .get(&rtxn, &skey)
            .map_err(|e| WebAppError::Storage(e.to_string()))?
            .ok_or_else(|| WebAppError::NotFound(id.to_string()))?;
        let degraded_banner = self
            .degraded
            .get(&rtxn, tenant_id)
            .map_err(|e| WebAppError::Storage(e.to_string()))?
            .unwrap_or(false);
        let feature_flags = Self::hydrate_feature_flags(&record);
        Ok(BootstrapResult {
            session_id: record.id,
            tenant_id: record.tenant_id,
            standalone_mode: true,
            routes: VALID_ROUTES.iter().map(|r| (*r).to_string()).collect(),
            feature_flags,
            degraded_banner,
            prefs_sha256: record.prefs_sha256,
        })
    }

    pub fn set_degraded_mode(
        &self,
        tenant_id: &str,
        actor_id: &str,
        enabled: bool,
    ) -> Result<bool, WebAppError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("actor_id", actor_id)?;
        let mut wtxn = self.env.write_txn().map_err(|e| WebAppError::Storage(e.to_string()))?;
        self.degraded
            .put(&mut wtxn, tenant_id, &enabled)
            .map_err(|e| WebAppError::Storage(e.to_string()))?;
        let ev = Self::build_event(
            tenant_id,
            actor_id,
            tenant_id,
            "tenant.degraded_mode_updated",
            serde_json::json!({ "degraded": enabled }),
        );
        self.append_event(&mut wtxn, &ev)?;
        wtxn.commit().map_err(|e| WebAppError::Storage(e.to_string()))?;
        Ok(enabled)
    }

    pub fn is_degraded(&self, tenant_id: &str) -> Result<bool, WebAppError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        let rtxn = self.env.read_txn().map_err(|e| WebAppError::Storage(e.to_string()))?;
        Ok(self
            .degraded
            .get(&rtxn, tenant_id)
            .map_err(|e| WebAppError::Storage(e.to_string()))?
            .unwrap_or(false))
    }

    pub fn list_events(&self, tenant_id: &str) -> Result<Vec<CloudEventEnvelope>, WebAppError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        let rtxn = self.env.read_txn().map_err(|e| WebAppError::Storage(e.to_string()))?;
        let prefix = Self::tenant_prefix(tenant_id);
        let mut out = Vec::new();
        let iter = self
            .events
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| WebAppError::Storage(e.to_string()))?;
        for item in iter {
            let (_, ev) = item.map_err(|e| WebAppError::Storage(e.to_string()))?;
            out.push(ev);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn sample_input() -> CreateWebSessionInput {
        let mut prefs = BTreeMap::new();
        prefs.insert("density".to_string(), "compact".to_string());
        prefs.insert("locale".to_string(), "en-US".to_string());
        CreateWebSessionInput {
            user_id: "usr-001".to_string(),
            active_route: "/clusters".to_string(),
            theme_token: "strata-dark-v2".to_string(),
            sso_provider: "oidc".to_string(),
            wcag_aa_verified: true,
            onboarding_seconds: 45,
            prefs,
        }
    }

    #[test]
    fn constants_match_contract() {
        assert_eq!(FEATURE_ID, "R24-F38");
        assert_eq!(CONTRACT_ID, "contracts.ui.webshell.npm.v1");
        assert_eq!(CLOUDEVENT_TYPE, "com.strataiq.r24.standalone_web_application.v1");
        assert_eq!(TABLE_NAME, "granola_web_workspace_sessions_f38");
    }

    #[test]
    fn crud_lifecycle() {
        let dir = tempdir().expect("tempdir");
        let store = WebAppStore::open(dir.path()).expect("open store");

        let (created, replayed) =
            store.create_session("tenant-a", "actor-1", None, sample_input()).expect("create");
        assert!(!replayed);
        assert_eq!(created.version, 1);
        assert_eq!(created.status, "active");
        assert!(created.sla_met);

        let fetched = store.get_session("tenant-a", &created.id).expect("get");
        assert_eq!(fetched, created);

        let listed = store.list_sessions("tenant-a").expect("list");
        assert_eq!(listed.len(), 1);

        let mut new_prefs = BTreeMap::new();
        new_prefs.insert("density".to_string(), "comfortable".to_string());
        let updated = store
            .update_session(
                "tenant-a",
                "actor-2",
                &created.id,
                UpdateWebSessionInput {
                    expected_version: 1,
                    active_route: Some("/workbench".to_string()),
                    prefs: Some(new_prefs.clone()),
                    status: Some("idle".to_string()),
                },
            )
            .expect("update");
        assert_eq!(updated.version, 2);
        assert_eq!(updated.active_route, "/workbench");
        assert_eq!(updated.status, "idle");
        assert_eq!(updated.prefs, new_prefs);
        assert_ne!(updated.prefs_sha256, created.prefs_sha256);

        store.delete_session("tenant-a", "actor-2", &created.id).expect("delete");
        assert!(matches!(
            store.get_session("tenant-a", &created.id),
            Err(WebAppError::NotFound(_))
        ));
        assert!(store.list_sessions("tenant-a").expect("list after delete").is_empty());
    }

    #[test]
    fn route_validation_accepts_all_and_rejects_unknown() {
        let dir = tempdir().expect("tempdir");
        let store = WebAppStore::open(dir.path()).expect("open store");

        for route in VALID_ROUTES {
            let mut input = sample_input();
            input.active_route = route.to_string();
            let (rec, _) = store
                .create_session("tenant-a", "actor-1", None, input)
                .expect("valid route should succeed");
            assert_eq!(rec.active_route, route);
        }

        let mut bad = sample_input();
        bad.active_route = "/admin/secret".to_string();
        assert!(matches!(
            store.create_session("tenant-a", "actor-1", None, bad),
            Err(WebAppError::Validation(_))
        ));

        let (rec, _) =
            store.create_session("tenant-a", "actor-1", None, sample_input()).expect("create");
        assert!(matches!(
            store.update_session(
                "tenant-a",
                "actor-1",
                &rec.id,
                UpdateWebSessionInput {
                    expected_version: 1,
                    active_route: Some("/unknown".to_string()),
                    prefs: None,
                    status: None,
                }
            ),
            Err(WebAppError::Validation(_))
        ));
    }

    #[test]
    fn sso_provider_validation_accepts_all_and_rejects_unknown() {
        let dir = tempdir().expect("tempdir");
        let store = WebAppStore::open(dir.path()).expect("open store");

        for provider in VALID_SSO_PROVIDERS {
            let mut input = sample_input();
            input.sso_provider = provider.to_string();
            let (rec, _) = store
                .create_session("tenant-a", "actor-1", None, input)
                .expect("valid sso provider should succeed");
            assert_eq!(rec.sso_provider, provider);
        }

        let mut bad = sample_input();
        bad.sso_provider = "basic_auth".to_string();
        assert!(matches!(
            store.create_session("tenant-a", "actor-1", None, bad),
            Err(WebAppError::Validation(_))
        ));
    }

    #[test]
    fn wcag_aa_and_onboarding_sla_boundaries() {
        let dir = tempdir().expect("tempdir");
        let store = WebAppStore::open(dir.path()).expect("open store");

        let mut ok_input = sample_input();
        ok_input.onboarding_seconds = 119;
        ok_input.wcag_aa_verified = true;
        let (ok_rec, _) = store.create_session("t", "a", None, ok_input).expect("create");
        assert!(ok_rec.sla_met);

        let mut slow_input = sample_input();
        slow_input.onboarding_seconds = 120;
        slow_input.wcag_aa_verified = true;
        let (slow_rec, _) = store.create_session("t", "a", None, slow_input).expect("create");
        assert!(!slow_rec.sla_met);

        let mut no_wcag = sample_input();
        no_wcag.onboarding_seconds = 30;
        no_wcag.wcag_aa_verified = false;
        let (no_wcag_rec, _) = store.create_session("t", "a", None, no_wcag).expect("create");
        assert!(!no_wcag_rec.sla_met);
    }

    #[test]
    fn bootstrap_returns_standalone_mode_routes_flags_and_degraded_banner() {
        let dir = tempdir().expect("tempdir");
        let store = WebAppStore::open(dir.path()).expect("open store");

        let (rec, _) =
            store.create_session("tenant-a", "actor-1", None, sample_input()).expect("create");

        let boot_normal = store.bootstrap_session("tenant-a", &rec.id).expect("bootstrap");
        assert_eq!(boot_normal.session_id, rec.id);
        assert_eq!(boot_normal.tenant_id, "tenant-a");
        assert!(boot_normal.standalone_mode);
        assert_eq!(
            boot_normal.routes,
            VALID_ROUTES.iter().map(|r| (*r).to_string()).collect::<Vec<_>>()
        );
        assert!(!boot_normal.degraded_banner);
        assert_eq!(boot_normal.prefs_sha256, rec.prefs_sha256);
        assert_eq!(boot_normal.feature_flags.get("standalone_webshell"), Some(&true));
        assert_eq!(boot_normal.feature_flags.get("wcag_aa_high_contrast"), Some(&true));
        assert_eq!(boot_normal.feature_flags.get("sso_federation"), Some(&true));
        assert_eq!(boot_normal.feature_flags.get("onboarding_sla_fast_path"), Some(&true));

        store.set_degraded_mode("tenant-a", "ops-1", true).expect("set degraded");
        let boot_degraded = store.bootstrap_session("tenant-a", &rec.id).expect("bootstrap");
        assert!(boot_degraded.degraded_banner);
    }

    #[test]
    fn idempotency_deduplicates_retries() {
        let dir = tempdir().expect("tempdir");
        let store = WebAppStore::open(dir.path()).expect("open store");

        let (first, replayed1) = store
            .create_session("tenant-a", "actor-1", Some("idem-1"), sample_input())
            .expect("first create");
        let (second, replayed2) = store
            .create_session("tenant-a", "actor-1", Some("idem-1"), sample_input())
            .expect("second create");

        assert!(!replayed1);
        assert!(replayed2);
        assert_eq!(first.id, second.id);
        assert_eq!(store.list_sessions("tenant-a").expect("list").len(), 1);
    }

    #[test]
    fn optimistic_locking_returns_version_conflict() {
        let dir = tempdir().expect("tempdir");
        let store = WebAppStore::open(dir.path()).expect("open store");

        let (rec, _) =
            store.create_session("tenant-a", "actor-1", None, sample_input()).expect("create");
        let updated = store
            .update_session(
                "tenant-a",
                "actor-1",
                &rec.id,
                UpdateWebSessionInput {
                    expected_version: 1,
                    active_route: Some("/chats".to_string()),
                    prefs: None,
                    status: None,
                },
            )
            .expect("update v1 -> v2");
        assert_eq!(updated.version, 2);

        let err = store
            .update_session(
                "tenant-a",
                "actor-1",
                &rec.id,
                UpdateWebSessionInput {
                    expected_version: 1,
                    active_route: Some("/security".to_string()),
                    prefs: None,
                    status: None,
                },
            )
            .expect_err("stale expected_version must conflict");
        assert!(matches!(err, WebAppError::VersionConflict { expected: 1, actual: 2 }));
    }

    #[test]
    fn cross_tenant_isolation_enforced() {
        let dir = tempdir().expect("tempdir");
        let store = WebAppStore::open(dir.path()).expect("open store");

        let (rec_a, _) = store
            .create_session("tenant-a", "actor-a", Some("shared-key"), sample_input())
            .expect("create a");
        let (rec_b, replayed_b) = store
            .create_session("tenant-b", "actor-b", Some("shared-key"), sample_input())
            .expect("create b");

        assert!(!replayed_b);
        assert_ne!(rec_a.id, rec_b.id);
        assert!(matches!(store.get_session("tenant-b", &rec_a.id), Err(WebAppError::NotFound(_))));
        assert!(matches!(
            store.bootstrap_session("tenant-b", &rec_a.id),
            Err(WebAppError::NotFound(_))
        ));
        assert!(matches!(
            store.delete_session("tenant-b", "actor-b", &rec_a.id),
            Err(WebAppError::NotFound(_))
        ));
        assert_eq!(store.list_sessions("tenant-a").expect("list a").len(), 1);
        assert_eq!(store.list_sessions("tenant-b").expect("list b").len(), 1);
        assert_eq!(store.list_events("tenant-a").expect("events a").len(), 1);
        assert_eq!(store.list_events("tenant-b").expect("events b").len(), 1);
    }

    #[test]
    fn delete_cascades_idempotency_without_resurrection_and_preserves_events() {
        let dir = tempdir().expect("tempdir");
        let store = WebAppStore::open(dir.path()).expect("open store");

        let (first, _) = store
            .create_session("tenant-a", "actor-1", Some("idem-del"), sample_input())
            .expect("create");
        store.delete_session("tenant-a", "actor-1", &first.id).expect("delete");

        // Reusing the same idempotency key after delete must create a brand new record.
        let (recreated, replayed) = store
            .create_session("tenant-a", "actor-1", Some("idem-del"), sample_input())
            .expect("recreate");
        assert!(!replayed);
        assert_ne!(first.id, recreated.id);

        // Immutable audit ledger preserves created + deleted + recreated events.
        let events = store.list_events("tenant-a").expect("list events");
        assert_eq!(events.len(), 3);
        assert!(events.iter().any(|e| e.action == "web_session.created" && e.subject == first.id));
        assert!(events.iter().any(|e| e.action == "web_session.deleted" && e.subject == first.id));
        assert!(events
            .iter()
            .any(|e| e.action == "web_session.created" && e.subject == recreated.id));
    }

    #[test]
    fn per_tenant_degraded_mode_is_isolated() {
        let dir = tempdir().expect("tempdir");
        let store = WebAppStore::open(dir.path()).expect("open store");

        assert!(!store.is_degraded("tenant-a").expect("default a"));
        assert!(!store.is_degraded("tenant-b").expect("default b"));

        store.set_degraded_mode("tenant-a", "ops-1", true).expect("enable a");
        assert!(store.is_degraded("tenant-a").expect("degraded a"));
        assert!(!store.is_degraded("tenant-b").expect("b unaffected"));

        store.set_degraded_mode("tenant-a", "ops-1", false).expect("disable a");
        assert!(!store.is_degraded("tenant-a").expect("restored a"));
    }

    #[test]
    fn local_api_key_sets_sso_federation_flag_false_and_rejects_bad_status() {
        let dir = tempdir().expect("tempdir");
        let store = WebAppStore::open(dir.path()).expect("open store");

        let mut input = sample_input();
        input.sso_provider = "local_api_key".to_string();
        let (rec, _) = store.create_session("tenant-a", "actor-1", None, input).expect("create");
        let boot = store.bootstrap_session("tenant-a", &rec.id).expect("bootstrap");
        assert_eq!(boot.feature_flags.get("sso_federation"), Some(&false));

        assert!(matches!(
            store.update_session(
                "tenant-a",
                "actor-1",
                &rec.id,
                UpdateWebSessionInput {
                    expected_version: 1,
                    active_route: None,
                    prefs: None,
                    status: Some("invalid_status".to_string()),
                }
            ),
            Err(WebAppError::Validation(_))
        ));
    }
}
