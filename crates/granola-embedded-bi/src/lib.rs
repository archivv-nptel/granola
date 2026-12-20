//! Granola `R24-F23` — R37 Embedded Analytics & Executive Dashboards (`OWN-15`, `contracts.bi.embed.jwt.v1`).
//!
//! Provides ACID LMDB (`heed 0.23.0`) persistence for scheduled executive BI dashboards
//! (`granola_report_schedules_f23`), short-lived HS256 (HMAC-SHA256) signed embed JWT minting
//! and constant-time verification (never hardcoding signing secrets), optimistic locking,
//! `Idempotency-Key` deduplication, per-tenant `[SES-2]` degraded-mode flags, cascading deletes
//! without resurrection, and an immutable CloudEvents 1.0 audit ledger.

use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine as _;
use heed::types::{SerdeJson, Str};
use heed::{Database, Env, EnvOpenOptions, WithoutTls};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use thiserror::Error;
use uuid::Uuid;

pub const FEATURE_ID: &str = "R24-F23";
pub const CONTRACT_ID: &str = "contracts.bi.embed.jwt.v1";
pub const CLOUDEVENT_TYPE: &str = "com.strataiq.r24.r37_embedded_analytics_executive_dashboards.v1";
pub const TABLE_NAME: &str = "granola_report_schedules_f23";

const MAX_LMDB_DBS: u32 = 8;
const LMDB_MAP_SIZE: usize = 64 * 1024 * 1024;
const MAX_EMBED_TTL_SECS: u64 = 900;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Error)]
pub enum EmbeddedBiError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("report schedule not found: {0}")]
    NotFound(String),
    #[error("version conflict: expected {expected}, actual {actual}")]
    VersionConflict { expected: u64, actual: u64 },
    #[error("invalid embed token: {0}")]
    InvalidToken(String),
    #[error("storage error: {0}")]
    Storage(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateScheduleInput {
    pub dashboard_id: String,
    pub title: String,
    pub cron_expr: String,
    pub widget_ids: Vec<String>,
    #[serde(default = "default_embed_ttl")]
    pub embed_ttl_secs: u64,
}

fn default_embed_ttl() -> u64 {
    300
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateScheduleInput {
    pub expected_version: u64,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub cron_expr: Option<String>,
    #[serde(default)]
    pub widget_ids: Option<Vec<String>>,
    #[serde(default)]
    pub embed_ttl_secs: Option<u64>,
    #[serde(default)]
    pub status: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportScheduleRecord {
    pub id: String,
    pub tenant_id: String,
    pub dashboard_id: String,
    pub title: String,
    pub cron_expr: String,
    pub widget_ids: Vec<String>,
    pub embed_ttl_secs: u64,
    pub status: String,
    pub version: u64,
    pub created_by: String,
    pub created_at: u64,
    pub updated_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EmbedJwtClaims {
    pub iss: String,
    pub sub: String,
    pub tenant_id: String,
    pub schedule_id: String,
    pub dashboard_id: String,
    pub iat: u64,
    pub exp: u64,
    pub jti: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MintedEmbedToken {
    pub token: String,
    pub claims: EmbedJwtClaims,
    pub degraded: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudEventEnvelope {
    pub specversion: String,
    pub id: String,
    #[serde(rename = "type")]
    pub event_type: String,
    pub source: String,
    pub subject: String,
    pub time: u64,
    pub datacontenttype: String,
    pub tenant_id: String,
    pub data: serde_json::Value,
}

pub struct EmbeddedBiStore {
    env: Env<WithoutTls>,
    schedules: Database<'static, Str, SerdeJson<ReportScheduleRecord>>,
    idempotency: Database<'static, Str, SerdeJson<String>>,
    events: Database<'static, Str, SerdeJson<CloudEventEnvelope>>,
    degraded: Database<'static, Str, SerdeJson<bool>>,
}

impl EmbeddedBiStore {
    pub fn open(path: &Path) -> Result<Self, EmbeddedBiError> {
        fs::create_dir_all(path).map_err(|e| EmbeddedBiError::Storage(e.to_string()))?;
        let mut options = EnvOpenOptions::new().read_txn_without_tls();
        options.map_size(LMDB_MAP_SIZE).max_dbs(MAX_LMDB_DBS);
        // SAFETY: Environment is owned exclusively by this store instance with WithoutTls enabled.
        let env =
            unsafe { options.open(path) }.map_err(|e| EmbeddedBiError::Storage(e.to_string()))?;
        let wtxn = env.write_txn().map_err(|e| EmbeddedBiError::Storage(e.to_string()))?;
        let heed::CommitOrAbort::Commit((schedules, idempotency, events, degraded)) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, heed::Error> {
                let schedules = dbo.create_database(wtxn, Some("granola_f23_schedules"))?;
                let idempotency = dbo.create_database(wtxn, Some("granola_f23_idempotency"))?;
                let events = dbo.create_database(wtxn, Some("granola_f23_events"))?;
                let degraded = dbo.create_database(wtxn, Some("granola_f23_degraded"))?;
                Ok(heed::CommitOrAbort::<_, ()>::Commit((schedules, idempotency, events, degraded)))
            })
            .map_err(|e| EmbeddedBiError::Storage(format!("lmdb init failed: {e:?}")))?
        else {
            return Err(EmbeddedBiError::Storage("lmdb init aborted".to_string()));
        };
        Ok(Self { env, schedules, idempotency, events, degraded })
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

    fn validate_secret(signing_secret: &[u8]) -> Result<(), EmbeddedBiError> {
        if signing_secret.len() < 16 {
            return Err(EmbeddedBiError::Validation(
                "signing secret must be at least 16 bytes".to_string(),
            ));
        }
        Ok(())
    }

    fn make_event(
        tenant_id: &str,
        subject: &str,
        action: &str,
        actor_id: &str,
        details: serde_json::Value,
    ) -> CloudEventEnvelope {
        CloudEventEnvelope {
            specversion: "1.0".to_string(),
            id: Uuid::new_v4().to_string(),
            event_type: CLOUDEVENT_TYPE.to_string(),
            source: format!("/granola/{FEATURE_ID}/{CONTRACT_ID}"),
            subject: subject.to_string(),
            time: Self::now_secs(),
            datacontenttype: "application/json".to_string(),
            tenant_id: tenant_id.to_string(),
            data: serde_json::json!({
                "action": action,
                "actor_id": actor_id,
                "table": TABLE_NAME,
                "details": details
            }),
        }
    }

    pub fn create_schedule(
        &self,
        tenant_id: &str,
        actor_id: &str,
        input: CreateScheduleInput,
        idempotency_key: Option<&str>,
    ) -> Result<ReportScheduleRecord, EmbeddedBiError> {
        if tenant_id.trim().is_empty() || actor_id.trim().is_empty() {
            return Err(EmbeddedBiError::Validation("tenant_id and actor_id required".into()));
        }
        if input.dashboard_id.trim().is_empty()
            || input.title.trim().is_empty()
            || input.cron_expr.trim().is_empty()
        {
            return Err(EmbeddedBiError::Validation(
                "dashboard_id, title, and cron_expr are required".into(),
            ));
        }
        if input.widget_ids.is_empty() {
            return Err(EmbeddedBiError::Validation("at least one widget_id is required".into()));
        }
        if input.embed_ttl_secs == 0 || input.embed_ttl_secs > MAX_EMBED_TTL_SECS {
            return Err(EmbeddedBiError::Validation(format!(
                "embed_ttl_secs must be between 1 and {MAX_EMBED_TTL_SECS}"
            )));
        }

        let mut wtxn = self.env.write_txn().map_err(|e| EmbeddedBiError::Storage(e.to_string()))?;

        if let Some(idem) = idempotency_key.filter(|k| !k.trim().is_empty()) {
            let ikey = Self::tenant_key(tenant_id, idem);
            if let Some(existing_id) = self
                .idempotency
                .get(&wtxn, &ikey)
                .map_err(|e| EmbeddedBiError::Storage(e.to_string()))?
            {
                let skey = Self::tenant_key(tenant_id, &existing_id);
                if let Some(existing) = self
                    .schedules
                    .get(&wtxn, &skey)
                    .map_err(|e| EmbeddedBiError::Storage(e.to_string()))?
                {
                    return Ok(existing);
                }
            }
        }

        let id = format!("sched-{}", Uuid::new_v4());
        let now = Self::now_secs();
        let rec = ReportScheduleRecord {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            dashboard_id: input.dashboard_id.trim().to_string(),
            title: input.title.trim().to_string(),
            cron_expr: input.cron_expr.trim().to_string(),
            widget_ids: input.widget_ids,
            embed_ttl_secs: input.embed_ttl_secs,
            status: "active".to_string(),
            version: 1,
            created_by: actor_id.to_string(),
            created_at: now,
            updated_at: now,
        };

        let skey = Self::tenant_key(tenant_id, &id);
        self.schedules
            .put(&mut wtxn, &skey, &rec)
            .map_err(|e| EmbeddedBiError::Storage(e.to_string()))?;

        if let Some(idem) = idempotency_key.filter(|k| !k.trim().is_empty()) {
            let ikey = Self::tenant_key(tenant_id, idem);
            self.idempotency
                .put(&mut wtxn, &ikey, &id)
                .map_err(|e| EmbeddedBiError::Storage(e.to_string()))?;
        }

        let ev = Self::make_event(
            tenant_id,
            &id,
            "report_schedule.created",
            actor_id,
            serde_json::json!({ "dashboard_id": rec.dashboard_id, "version": rec.version }),
        );
        let ekey = Self::tenant_key(tenant_id, &ev.id);
        self.events
            .put(&mut wtxn, &ekey, &ev)
            .map_err(|e| EmbeddedBiError::Storage(e.to_string()))?;

        wtxn.commit().map_err(|e| EmbeddedBiError::Storage(e.to_string()))?;
        Ok(rec)
    }

    pub fn get_schedule(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<ReportScheduleRecord, EmbeddedBiError> {
        let rtxn = self.env.read_txn().map_err(|e| EmbeddedBiError::Storage(e.to_string()))?;
        let key = Self::tenant_key(tenant_id, id);
        self.schedules
            .get(&rtxn, &key)
            .map_err(|e| EmbeddedBiError::Storage(e.to_string()))?
            .ok_or_else(|| EmbeddedBiError::NotFound(id.to_string()))
    }

    pub fn list_schedules(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<ReportScheduleRecord>, EmbeddedBiError> {
        let rtxn = self.env.read_txn().map_err(|e| EmbeddedBiError::Storage(e.to_string()))?;
        let prefix = Self::tenant_prefix(tenant_id);
        let mut items = Vec::new();
        for item in self
            .schedules
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| EmbeddedBiError::Storage(e.to_string()))?
        {
            let (_, val) = item.map_err(|e| EmbeddedBiError::Storage(e.to_string()))?;
            items.push(val);
        }
        Ok(items)
    }

    pub fn update_schedule(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        input: UpdateScheduleInput,
    ) -> Result<ReportScheduleRecord, EmbeddedBiError> {
        let mut wtxn = self.env.write_txn().map_err(|e| EmbeddedBiError::Storage(e.to_string()))?;
        let key = Self::tenant_key(tenant_id, id);
        let mut existing = self
            .schedules
            .get(&wtxn, &key)
            .map_err(|e| EmbeddedBiError::Storage(e.to_string()))?
            .ok_or_else(|| EmbeddedBiError::NotFound(id.to_string()))?;

        if existing.version != input.expected_version {
            return Err(EmbeddedBiError::VersionConflict {
                expected: input.expected_version,
                actual: existing.version,
            });
        }
        if let Some(title) = input.title {
            if title.trim().is_empty() {
                return Err(EmbeddedBiError::Validation("title cannot be empty".into()));
            }
            existing.title = title.trim().to_string();
        }
        if let Some(cron) = input.cron_expr {
            if cron.trim().is_empty() {
                return Err(EmbeddedBiError::Validation("cron_expr cannot be empty".into()));
            }
            existing.cron_expr = cron.trim().to_string();
        }
        if let Some(widgets) = input.widget_ids {
            if widgets.is_empty() {
                return Err(EmbeddedBiError::Validation("widget_ids cannot be empty".into()));
            }
            existing.widget_ids = widgets;
        }
        if let Some(ttl) = input.embed_ttl_secs {
            if ttl == 0 || ttl > MAX_EMBED_TTL_SECS {
                return Err(EmbeddedBiError::Validation(format!(
                    "embed_ttl_secs must be between 1 and {MAX_EMBED_TTL_SECS}"
                )));
            }
            existing.embed_ttl_secs = ttl;
        }
        if let Some(status) = input.status {
            if !matches!(status.as_str(), "active" | "paused") {
                return Err(EmbeddedBiError::Validation(
                    "status must be 'active' or 'paused'".into(),
                ));
            }
            existing.status = status;
        }

        existing.version += 1;
        existing.updated_at = Self::now_secs();
        self.schedules
            .put(&mut wtxn, &key, &existing)
            .map_err(|e| EmbeddedBiError::Storage(e.to_string()))?;

        let ev = Self::make_event(
            tenant_id,
            id,
            "report_schedule.updated",
            actor_id,
            serde_json::json!({ "version": existing.version, "status": existing.status }),
        );
        let ekey = Self::tenant_key(tenant_id, &ev.id);
        self.events
            .put(&mut wtxn, &ekey, &ev)
            .map_err(|e| EmbeddedBiError::Storage(e.to_string()))?;

        wtxn.commit().map_err(|e| EmbeddedBiError::Storage(e.to_string()))?;
        Ok(existing)
    }

    pub fn delete_schedule(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
    ) -> Result<(), EmbeddedBiError> {
        let mut wtxn = self.env.write_txn().map_err(|e| EmbeddedBiError::Storage(e.to_string()))?;
        let key = Self::tenant_key(tenant_id, id);
        let existing = self
            .schedules
            .get(&wtxn, &key)
            .map_err(|e| EmbeddedBiError::Storage(e.to_string()))?
            .ok_or_else(|| EmbeddedBiError::NotFound(id.to_string()))?;

        self.schedules
            .delete(&mut wtxn, &key)
            .map_err(|e| EmbeddedBiError::Storage(e.to_string()))?;

        let prefix = Self::tenant_prefix(tenant_id);
        let mut stale = Vec::new();
        for item in self
            .idempotency
            .prefix_iter(&wtxn, &prefix)
            .map_err(|e| EmbeddedBiError::Storage(e.to_string()))?
        {
            let (k, v) = item.map_err(|e| EmbeddedBiError::Storage(e.to_string()))?;
            if v == id {
                stale.push(k.to_string());
            }
        }
        for k in stale {
            self.idempotency
                .delete(&mut wtxn, &k)
                .map_err(|e| EmbeddedBiError::Storage(e.to_string()))?;
        }

        let ev = Self::make_event(
            tenant_id,
            id,
            "report_schedule.deleted",
            actor_id,
            serde_json::json!({ "version": existing.version }),
        );
        let ekey = Self::tenant_key(tenant_id, &ev.id);
        self.events
            .put(&mut wtxn, &ekey, &ev)
            .map_err(|e| EmbeddedBiError::Storage(e.to_string()))?;

        wtxn.commit().map_err(|e| EmbeddedBiError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Mints a short-lived HS256 (HMAC-SHA256) signed embed JWT for a tenant dashboard schedule.
    pub fn mint_embed_jwt(
        &self,
        tenant_id: &str,
        actor_id: &str,
        schedule_id: &str,
        signing_secret: &[u8],
    ) -> Result<MintedEmbedToken, EmbeddedBiError> {
        Self::validate_secret(signing_secret)?;
        let sched = self.get_schedule(tenant_id, schedule_id)?;
        let degraded = self.is_degraded(tenant_id)?;
        let now = Self::now_secs();
        let claims = EmbedJwtClaims {
            iss: "granola-embedded-bi".to_string(),
            sub: actor_id.to_string(),
            tenant_id: tenant_id.to_string(),
            schedule_id: sched.id.clone(),
            dashboard_id: sched.dashboard_id.clone(),
            iat: now,
            exp: now + sched.embed_ttl_secs,
            jti: Uuid::new_v4().to_string(),
        };

        let header_b64 = B64URL.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
        let payload_json =
            serde_json::to_vec(&claims).map_err(|e| EmbeddedBiError::Storage(e.to_string()))?;
        let payload_b64 = B64URL.encode(payload_json);
        let signing_input = format!("{header_b64}.{payload_b64}");

        let mut mac = HmacSha256::new_from_slice(signing_secret)
            .map_err(|e| EmbeddedBiError::Validation(e.to_string()))?;
        mac.update(signing_input.as_bytes());
        let sig_b64 = B64URL.encode(mac.finalize().into_bytes());
        let token = format!("{signing_input}.{sig_b64}");

        let mut wtxn = self.env.write_txn().map_err(|e| EmbeddedBiError::Storage(e.to_string()))?;
        let ev = Self::make_event(
            tenant_id,
            schedule_id,
            "embed_jwt.minted",
            actor_id,
            serde_json::json!({ "jti": claims.jti, "exp": claims.exp, "degraded": degraded }),
        );
        let ekey = Self::tenant_key(tenant_id, &ev.id);
        self.events
            .put(&mut wtxn, &ekey, &ev)
            .map_err(|e| EmbeddedBiError::Storage(e.to_string()))?;
        wtxn.commit().map_err(|e| EmbeddedBiError::Storage(e.to_string()))?;

        Ok(MintedEmbedToken { token, claims, degraded })
    }

    /// Verifies an embed JWT signature in constant time and enforces expiration + tenant binding.
    pub fn verify_embed_jwt(
        token: &str,
        expected_tenant_id: &str,
        signing_secret: &[u8],
    ) -> Result<EmbedJwtClaims, EmbeddedBiError> {
        Self::validate_secret(signing_secret)?;
        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() != 3 {
            return Err(EmbeddedBiError::InvalidToken("malformed JWT structure".into()));
        }
        let signing_input = format!("{}.{}", parts[0], parts[1]);
        let sig_bytes = B64URL
            .decode(parts[2])
            .map_err(|_| EmbeddedBiError::InvalidToken("invalid base64url signature".into()))?;

        let mut mac = HmacSha256::new_from_slice(signing_secret)
            .map_err(|e| EmbeddedBiError::Validation(e.to_string()))?;
        mac.update(signing_input.as_bytes());
        mac.verify_slice(&sig_bytes)
            .map_err(|_| EmbeddedBiError::InvalidToken("signature verification failed".into()))?;

        let payload_bytes = B64URL
            .decode(parts[1])
            .map_err(|_| EmbeddedBiError::InvalidToken("invalid base64url payload".into()))?;
        let claims: EmbedJwtClaims = serde_json::from_slice(&payload_bytes)
            .map_err(|_| EmbeddedBiError::InvalidToken("invalid claims JSON".into()))?;

        if claims.tenant_id != expected_tenant_id {
            return Err(EmbeddedBiError::InvalidToken("token tenant_id mismatch".into()));
        }
        if Self::now_secs() > claims.exp {
            return Err(EmbeddedBiError::InvalidToken("token expired".into()));
        }
        Ok(claims)
    }

    pub fn set_degraded(&self, tenant_id: &str, degraded: bool) -> Result<(), EmbeddedBiError> {
        let mut wtxn = self.env.write_txn().map_err(|e| EmbeddedBiError::Storage(e.to_string()))?;
        self.degraded
            .put(&mut wtxn, tenant_id, &degraded)
            .map_err(|e| EmbeddedBiError::Storage(e.to_string()))?;
        wtxn.commit().map_err(|e| EmbeddedBiError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn is_degraded(&self, tenant_id: &str) -> Result<bool, EmbeddedBiError> {
        let rtxn = self.env.read_txn().map_err(|e| EmbeddedBiError::Storage(e.to_string()))?;
        Ok(self
            .degraded
            .get(&rtxn, tenant_id)
            .map_err(|e| EmbeddedBiError::Storage(e.to_string()))?
            .unwrap_or(false))
    }

    pub fn list_events(&self, tenant_id: &str) -> Result<Vec<CloudEventEnvelope>, EmbeddedBiError> {
        let rtxn = self.env.read_txn().map_err(|e| EmbeddedBiError::Storage(e.to_string()))?;
        let prefix = Self::tenant_prefix(tenant_id);
        let mut out = Vec::new();
        for item in self
            .events
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| EmbeddedBiError::Storage(e.to_string()))?
        {
            let (_, ev) = item.map_err(|e| EmbeddedBiError::Storage(e.to_string()))?;
            out.push(ev);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    const TEST_SECRET: &[u8] = b"granola-f23-test-embed-jwt-secret-32b!";

    #[test]
    fn creates_mints_and_verifies_embed_jwt() {
        let dir = tempdir().unwrap();
        let store = EmbeddedBiStore::open(dir.path()).unwrap();
        let sched = store
            .create_schedule(
                "tenant-bi",
                "alice",
                CreateScheduleInput {
                    dashboard_id: "exec-kpi-q4".into(),
                    title: "Executive Weekly".into(),
                    cron_expr: "0 8 * * 1".into(),
                    widget_ids: vec!["w-rev".into(), "w-nrr".into()],
                    embed_ttl_secs: 300,
                },
                None,
            )
            .unwrap();
        let minted = store.mint_embed_jwt("tenant-bi", "alice", &sched.id, TEST_SECRET).unwrap();
        let verified =
            EmbeddedBiStore::verify_embed_jwt(&minted.token, "tenant-bi", TEST_SECRET).unwrap();
        assert_eq!(verified.dashboard_id, "exec-kpi-q4");
        assert_eq!(verified.tenant_id, "tenant-bi");
    }

    #[test]
    fn rejects_tampered_and_cross_tenant_embed_jwt() {
        let dir = tempdir().unwrap();
        let store = EmbeddedBiStore::open(dir.path()).unwrap();
        let sched = store
            .create_schedule(
                "tenant-a",
                "alice",
                CreateScheduleInput {
                    dashboard_id: "dash-1".into(),
                    title: "Board Pack".into(),
                    cron_expr: "0 9 * * 1".into(),
                    widget_ids: vec!["w1".into()],
                    embed_ttl_secs: 120,
                },
                None,
            )
            .unwrap();
        let minted = store.mint_embed_jwt("tenant-a", "alice", &sched.id, TEST_SECRET).unwrap();
        assert!(matches!(
            EmbeddedBiStore::verify_embed_jwt(&minted.token, "tenant-b", TEST_SECRET),
            Err(EmbeddedBiError::InvalidToken(_))
        ));
        let tampered = format!("{}X", minted.token);
        assert!(matches!(
            EmbeddedBiStore::verify_embed_jwt(&tampered, "tenant-a", TEST_SECRET),
            Err(EmbeddedBiError::InvalidToken(_))
        ));
    }

    #[test]
    fn enforces_optimistic_locking_and_ttl_bounds() {
        let dir = tempdir().unwrap();
        let store = EmbeddedBiStore::open(dir.path()).unwrap();
        assert!(matches!(
            store.create_schedule(
                "tenant-a",
                "alice",
                CreateScheduleInput {
                    dashboard_id: "d1".into(),
                    title: "Too Long".into(),
                    cron_expr: "0 * * * *".into(),
                    widget_ids: vec!["w1".into()],
                    embed_ttl_secs: 3600,
                },
                None,
            ),
            Err(EmbeddedBiError::Validation(_))
        ));

        let sched = store
            .create_schedule(
                "tenant-a",
                "alice",
                CreateScheduleInput {
                    dashboard_id: "d1".into(),
                    title: "Valid".into(),
                    cron_expr: "0 * * * *".into(),
                    widget_ids: vec!["w1".into()],
                    embed_ttl_secs: 300,
                },
                None,
            )
            .unwrap();
        let updated = store
            .update_schedule(
                "tenant-a",
                "alice",
                &sched.id,
                UpdateScheduleInput {
                    expected_version: 1,
                    title: Some("Updated".into()),
                    cron_expr: None,
                    widget_ids: None,
                    embed_ttl_secs: Some(600),
                    status: Some("paused".into()),
                },
            )
            .unwrap();
        assert_eq!(updated.version, 2);

        let err = store
            .update_schedule(
                "tenant-a",
                "alice",
                &sched.id,
                UpdateScheduleInput {
                    expected_version: 1,
                    title: Some("Stale".into()),
                    cron_expr: None,
                    widget_ids: None,
                    embed_ttl_secs: None,
                    status: None,
                },
            )
            .unwrap_err();
        assert!(matches!(err, EmbeddedBiError::VersionConflict { expected: 1, actual: 2 }));
    }

    #[test]
    fn persists_deduplicates_isolates_and_preserves_events_on_delete() {
        let dir = tempdir().unwrap();
        let id = {
            let store = EmbeddedBiStore::open(dir.path()).unwrap();
            let a = store
                .create_schedule(
                    "tenant-1",
                    "alice",
                    CreateScheduleInput {
                        dashboard_id: "d1".into(),
                        title: "Daily".into(),
                        cron_expr: "0 7 * * *".into(),
                        widget_ids: vec!["w1".into()],
                        embed_ttl_secs: 180,
                    },
                    Some("idem-bi-1"),
                )
                .unwrap();
            let b = store
                .create_schedule(
                    "tenant-1",
                    "alice",
                    CreateScheduleInput {
                        dashboard_id: "d1".into(),
                        title: "Daily".into(),
                        cron_expr: "0 7 * * *".into(),
                        widget_ids: vec!["w1".into()],
                        embed_ttl_secs: 180,
                    },
                    Some("idem-bi-1"),
                )
                .unwrap();
            assert_eq!(a.id, b.id);
            a.id
        };
        let reopened = EmbeddedBiStore::open(dir.path()).unwrap();
        assert!(reopened.get_schedule("tenant-1", &id).is_ok());
        assert!(matches!(
            reopened.get_schedule("tenant-2", &id),
            Err(EmbeddedBiError::NotFound(_))
        ));

        reopened.set_degraded("tenant-1", true).unwrap();
        assert!(reopened.is_degraded("tenant-1").unwrap());
        assert!(!reopened.is_degraded("tenant-2").unwrap());

        reopened.delete_schedule("tenant-1", "alice", &id).unwrap();
        assert!(matches!(
            reopened.get_schedule("tenant-1", &id),
            Err(EmbeddedBiError::NotFound(_))
        ));
        let events = reopened.list_events("tenant-1").unwrap();
        assert!(events.iter().any(|e| e.data["action"] == "report_schedule.deleted"));
    }
}
