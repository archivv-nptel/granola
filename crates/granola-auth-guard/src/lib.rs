//! Fail-closed, LMDB-backed authentication, tenant isolation, RBAC, and
//! cryptographic envelope guard for Granola production routes.
//!
//! Guarantees:
//! - Persistent ACID LMDB (`heed`) storage for hashed API keys and tenant memberships.
//! - Zero hardcoded fallback signing secrets (`GRANOLA_SIGNING_SECRET` must be >= 32 bytes).
//! - Real cryptography: SHA-256 key digests, HMAC-SHA256 constant-time token verification,
//!   and `ring` AES-256-GCM authenticated encryption with CSPRNG 96-bit nonces.
//! - Strict `Authorization: Bearer <token>` parsing; never reads or trusts spoofable
//!   identity or role headers.
//! - Every error response carries `Cache-Control: no-store`.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use actix_web::http::header::RETRY_AFTER;
use actix_web::http::header::{AUTHORIZATION, CACHE_CONTROL};
use actix_web::http::StatusCode;
use actix_web::{HttpRequest, HttpResponse};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use heed::types::{SerdeJson, Str};
use heed::{CommitOrAbort, Database, Env, EnvOpenOptions, WithoutTls};
use hmac::{Hmac, Mac};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, NONCE_LEN};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub mod resilience;
pub use resilience::{
    CircuitStatus, GranolaResilienceGuard, RateLimitPolicy, RateLimitStatus, UsageLedgerEntry,
    DEFAULT_CIRCUIT_COOLDOWN_SECS, DEFAULT_CIRCUIT_FAILURE_THRESHOLD, DEFAULT_CIRCUIT_WINDOW_SECS,
};

type HmacSha256 = Hmac<Sha256>;

/// Environment variable supplying the master HMAC/AEAD signing key material.
pub const SIGNING_SECRET_ENV: &str = "GRANOLA_SIGNING_SECRET";
/// Minimum required byte length for signing key material.
pub const MIN_SIGNING_SECRET_LEN: usize = 32;

#[derive(Debug, Error)]
pub enum AuthGuardError {
    #[error("missing or weak signing secret: {0}")]
    MissingOrWeakSigningSecret(String),
    #[error("storage error: {0}")]
    Storage(String),
    #[error("cryptographic error: {0}")]
    Crypto(String),
    #[error("unauthorized: {0}")]
    Unauthorized(String),
    #[error("forbidden: {0}")]
    Forbidden(String),
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("rate limited: {message}")]
    RateLimited { retry_after_secs: u64, message: String },
    #[error("circuit breaker open for {feature_id} (retry after {retry_after_secs}s)")]
    CircuitBreakerOpen { feature_id: String, retry_after_secs: u64 },
}

impl From<heed::Error> for AuthGuardError {
    fn from(err: heed::Error) -> Self {
        Self::Storage(err.to_string())
    }
}

impl AuthGuardError {
    pub fn status_code(&self) -> StatusCode {
        match self {
            Self::Unauthorized(_) => StatusCode::UNAUTHORIZED,
            Self::Forbidden(_) => StatusCode::FORBIDDEN,
            Self::InvalidInput(_) => StatusCode::BAD_REQUEST,
            Self::RateLimited { .. } => StatusCode::TOO_MANY_REQUESTS,
            Self::CircuitBreakerOpen { .. } => StatusCode::SERVICE_UNAVAILABLE,
            Self::MissingOrWeakSigningSecret(_) | Self::Storage(_) | Self::Crypto(_) => {
                StatusCode::INTERNAL_SERVER_ERROR
            }
        }
    }

    /// Converts the auth error into a fail-closed JSON HTTP response with `Cache-Control: no-store`.
    pub fn to_http_response(&self) -> HttpResponse {
        let code = match self {
            Self::Unauthorized(_) => "unauthorized",
            Self::Forbidden(_) => "forbidden",
            Self::InvalidInput(_) => "invalid_input",
            Self::RateLimited { .. } => "rate_limited",
            Self::CircuitBreakerOpen { .. } => "circuit_breaker_open",
            Self::MissingOrWeakSigningSecret(_) => "auth_misconfigured",
            Self::Storage(_) => "auth_storage_error",
            Self::Crypto(_) => "auth_crypto_error",
        };
        let mut builder = HttpResponse::build(self.status_code());
        builder.insert_header((CACHE_CONTROL, "no-store"));
        if let Self::RateLimited { retry_after_secs, .. }
        | Self::CircuitBreakerOpen { retry_after_secs, .. } = self
        {
            builder.insert_header((RETRY_AFTER, retry_after_secs.to_string()));
        }
        builder.json(serde_json::json!({
            "error": code,
            "message": self.to_string(),
        }))
    }
}

/// Validated cryptographic signing and encryption configuration.
#[derive(Clone)]
pub struct SigningConfig {
    hmac_key: Vec<u8>,
    aead_key_bytes: [u8; 32],
}

impl std::fmt::Debug for SigningConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningConfig")
            .field("hmac_key", &"[REDACTED]")
            .field("aead_key_bytes", &"[REDACTED]")
            .finish()
    }
}

impl SigningConfig {
    /// Constructs a validated `SigningConfig` from raw secret bytes (>= 32 bytes).
    pub fn from_secret_bytes(secret: &[u8]) -> Result<Self, AuthGuardError> {
        if secret.len() < MIN_SIGNING_SECRET_LEN {
            return Err(AuthGuardError::MissingOrWeakSigningSecret(format!(
                "{SIGNING_SECRET_ENV} must be at least {MIN_SIGNING_SECRET_LEN} bytes"
            )));
        }
        let mut hasher = Sha256::new();
        hasher.update(b"granola:aead:v1:");
        hasher.update(secret);
        let derived = hasher.finalize();
        let mut aead_key_bytes = [0u8; 32];
        aead_key_bytes.copy_from_slice(&derived);

        Ok(Self { hmac_key: secret.to_vec(), aead_key_bytes })
    }

    /// Loads and validates `GRANOLA_SIGNING_SECRET` from the process environment (fail-closed).
    pub fn from_env() -> Result<Self, AuthGuardError> {
        let secret = std::env::var(SIGNING_SECRET_ENV).map_err(|_| {
            AuthGuardError::MissingOrWeakSigningSecret(format!("{SIGNING_SECRET_ENV} is not set"))
        })?;
        Self::from_secret_bytes(secret.as_bytes())
    }

    /// Computes a constant-time-verifiable HMAC-SHA256 tag.
    pub fn sign_bytes(&self, payload: &[u8]) -> Result<Vec<u8>, AuthGuardError> {
        let mut mac = HmacSha256::new_from_slice(&self.hmac_key)
            .map_err(|e| AuthGuardError::Crypto(e.to_string()))?;
        mac.update(payload);
        Ok(mac.finalize().into_bytes().to_vec())
    }

    /// Verifies an HMAC-SHA256 tag in constant time.
    pub fn verify_bytes(&self, payload: &[u8], tag: &[u8]) -> Result<(), AuthGuardError> {
        let mut mac = HmacSha256::new_from_slice(&self.hmac_key)
            .map_err(|e| AuthGuardError::Crypto(e.to_string()))?;
        mac.update(payload);
        mac.verify_slice(tag)
            .map_err(|_| AuthGuardError::Unauthorized("invalid token signature".to_string()))
    }

    /// Encrypts plaintext using AES-256-GCM with a fresh 96-bit CSPRNG nonce.
    /// Output format: `nonce (12 bytes) || ciphertext || tag (16 bytes)`.
    pub fn encrypt_aead(&self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, AuthGuardError> {
        let rng = SystemRandom::new();
        let mut nonce_bytes = [0u8; NONCE_LEN];
        rng.fill(&mut nonce_bytes)
            .map_err(|_| AuthGuardError::Crypto("failed to generate CSPRNG nonce".to_string()))?;

        let unbound = UnboundKey::new(&AES_256_GCM, &self.aead_key_bytes)
            .map_err(|_| AuthGuardError::Crypto("invalid AEAD key".to_string()))?;
        let key = LessSafeKey::new(unbound);
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);

        let mut in_out = plaintext.to_vec();
        key.seal_in_place_append_tag(nonce, Aad::from(aad), &mut in_out)
            .map_err(|_| AuthGuardError::Crypto("AEAD seal failed".to_string()))?;

        let mut out = Vec::with_capacity(NONCE_LEN + in_out.len());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&in_out);
        Ok(out)
    }

    /// Decrypts and authenticates an AES-256-GCM envelope produced by [`Self::encrypt_aead`].
    pub fn decrypt_aead(&self, aad: &[u8], envelope: &[u8]) -> Result<Vec<u8>, AuthGuardError> {
        if envelope.len() <= NONCE_LEN {
            return Err(AuthGuardError::Crypto("malformed AEAD envelope".to_string()));
        }
        let mut nonce_bytes = [0u8; NONCE_LEN];
        nonce_bytes.copy_from_slice(&envelope[..NONCE_LEN]);
        let mut ciphertext = envelope[NONCE_LEN..].to_vec();

        let unbound = UnboundKey::new(&AES_256_GCM, &self.aead_key_bytes)
            .map_err(|_| AuthGuardError::Crypto("invalid AEAD key".to_string()))?;
        let key = LessSafeKey::new(unbound);
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);

        let plain = key
            .open_in_place(nonce, Aad::from(aad), &mut ciphertext)
            .map_err(|_| AuthGuardError::Unauthorized("AEAD authentication failed".to_string()))?;
        Ok(plain.to_vec())
    }
}

/// Persistent API key record stored in LMDB keyed by SHA-256 hex digest.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApiKeyRecord {
    pub key_id: String,
    pub key_hash_sha256: String,
    pub tenant_id: String,
    pub actor_id: String,
    pub roles: Vec<String>,
    pub permissions: Vec<String>,
    pub revoked: bool,
    pub expires_at_epoch: Option<u64>,
    pub created_at_epoch: u64,
}

/// Persistent tenant membership record stored in LMDB keyed by `"{tenant_id}\0{actor_id}"`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MembershipRecord {
    pub tenant_id: String,
    pub actor_id: String,
    pub roles: Vec<String>,
    pub permissions: Vec<String>,
    pub active: bool,
    pub updated_at_epoch: u64,
}

/// Signed bearer session token claims.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedTokenClaims {
    pub token_id: String,
    pub tenant_id: String,
    pub actor_id: String,
    pub roles: Vec<String>,
    pub permissions: Vec<String>,
    pub issued_at_epoch: u64,
    pub expires_at_epoch: u64,
}

/// Verified server-side principal attached to an authenticated request.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuthenticatedPrincipal {
    pub tenant_id: String,
    pub actor_id: String,
    pub roles: BTreeSet<String>,
    pub permissions: BTreeSet<String>,
    pub auth_method: String,
}

impl AuthenticatedPrincipal {
    /// Checks whether the principal holds `required_permission` or wildcard `"*"` / `"admin:*"`.
    pub fn has_permission(&self, required_permission: &str) -> bool {
        if self.permissions.contains("*") || self.permissions.contains(required_permission) {
            return true;
        }
        if let Some((prefix, _)) = required_permission.split_once(':') {
            let wildcard = format!("{prefix}:*");
            if self.permissions.contains(&wildcard) {
                return true;
            }
        }
        false
    }
}

/// ACID LMDB-backed repository for Granola API keys and tenant memberships.
#[derive(Clone)]
pub struct AuthGuardStore {
    env: Env<WithoutTls>,
    api_keys: Database<'static, Str, SerdeJson<ApiKeyRecord>>,
    memberships: Database<'static, Str, SerdeJson<MembershipRecord>>,
}

impl AuthGuardStore {
    /// Opens or creates an LMDB environment at `path`.
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self, AuthGuardError> {
        std::fs::create_dir_all(path.as_ref())
            .map_err(|e| AuthGuardError::Storage(e.to_string()))?;
        let options = EnvOpenOptions::new();
        let mut options = options.read_txn_without_tls();
        options.map_size(64 * 1024 * 1024);
        options.max_dbs(8);
        let env = unsafe {
            options.open(path.as_ref()).map_err(|e| AuthGuardError::Storage(e.to_string()))?
        };
        let wtxn = env.write_txn().map_err(|e| AuthGuardError::Storage(e.to_string()))?;
        let (api_keys, memberships) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, AuthGuardError> {
                let api_keys = dbo
                    .create_database(wtxn, Some("granola_api_keys"))
                    .map_err(|e| AuthGuardError::Storage(e.to_string()))?;
                let memberships = dbo
                    .create_database(wtxn, Some("granola_memberships"))
                    .map_err(|e| AuthGuardError::Storage(e.to_string()))?;
                Ok(CommitOrAbort::<_, ()>::Commit((api_keys, memberships)))
            })?
            .unwrap_commit();

        Ok(Self { env, api_keys, memberships })
    }

    fn membership_key(tenant_id: &str, actor_id: &str) -> String {
        format!("{tenant_id}\0{actor_id}")
    }

    pub fn upsert_membership(&self, record: &MembershipRecord) -> Result<(), AuthGuardError> {
        if record.tenant_id.trim().is_empty() || record.actor_id.trim().is_empty() {
            return Err(AuthGuardError::InvalidInput(
                "tenant_id and actor_id must be non-empty".to_string(),
            ));
        }
        let key = Self::membership_key(&record.tenant_id, &record.actor_id);
        let mut wtxn = self.env.write_txn().map_err(|e| AuthGuardError::Storage(e.to_string()))?;
        self.memberships
            .put(&mut wtxn, &key, record)
            .map_err(|e| AuthGuardError::Storage(e.to_string()))?;
        wtxn.commit().map_err(|e| AuthGuardError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn get_membership(
        &self,
        tenant_id: &str,
        actor_id: &str,
    ) -> Result<Option<MembershipRecord>, AuthGuardError> {
        let key = Self::membership_key(tenant_id, actor_id);
        let rtxn = self.env.read_txn().map_err(|e| AuthGuardError::Storage(e.to_string()))?;
        self.memberships.get(&rtxn, &key).map_err(|e| AuthGuardError::Storage(e.to_string()))
    }

    pub fn put_api_key(&self, record: &ApiKeyRecord) -> Result<(), AuthGuardError> {
        let mut wtxn = self.env.write_txn().map_err(|e| AuthGuardError::Storage(e.to_string()))?;
        self.api_keys
            .put(&mut wtxn, &record.key_hash_sha256, record)
            .map_err(|e| AuthGuardError::Storage(e.to_string()))?;
        wtxn.commit().map_err(|e| AuthGuardError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn get_api_key_by_hash(
        &self,
        key_hash_sha256: &str,
    ) -> Result<Option<ApiKeyRecord>, AuthGuardError> {
        let rtxn = self.env.read_txn().map_err(|e| AuthGuardError::Storage(e.to_string()))?;
        self.api_keys
            .get(&rtxn, key_hash_sha256)
            .map_err(|e| AuthGuardError::Storage(e.to_string()))
    }

    pub fn revoke_api_key_by_hash(&self, key_hash_sha256: &str) -> Result<bool, AuthGuardError> {
        let mut wtxn = self.env.write_txn().map_err(|e| AuthGuardError::Storage(e.to_string()))?;
        let existing = self
            .api_keys
            .get(&wtxn, key_hash_sha256)
            .map_err(|e| AuthGuardError::Storage(e.to_string()))?;
        let Some(mut record) = existing else {
            return Ok(false);
        };
        record.revoked = true;
        self.api_keys
            .put(&mut wtxn, key_hash_sha256, &record)
            .map_err(|e| AuthGuardError::Storage(e.to_string()))?;
        wtxn.commit().map_err(|e| AuthGuardError::Storage(e.to_string()))?;
        Ok(true)
    }
}

/// Composed authentication & RBAC guard service combining LMDB storage and validated signing keys.
#[derive(Clone)]
pub struct AuthGuardService {
    store: Arc<AuthGuardStore>,
    signing: Arc<SigningConfig>,
}

impl AuthGuardService {
    pub fn new(store: AuthGuardStore, signing: SigningConfig) -> Self {
        Self { store: Arc::new(store), signing: Arc::new(signing) }
    }

    pub fn store(&self) -> &AuthGuardStore {
        &self.store
    }

    pub fn signing(&self) -> &SigningConfig {
        &self.signing
    }

    /// Computes SHA-256 hex digest for API key lookup (never stores raw keys in LMDB).
    pub fn sha256_hex(raw: &str) -> String {
        let digest = Sha256::digest(raw.as_bytes());
        hex::encode(digest)
    }

    /// Generates and persists a new CSPRNG-backed API key and returns `(raw_key, ApiKeyRecord)`.
    pub fn create_api_key(
        &self,
        tenant_id: &str,
        actor_id: &str,
        roles: Vec<String>,
        permissions: Vec<String>,
        expires_at_epoch: Option<u64>,
    ) -> Result<(String, ApiKeyRecord), AuthGuardError> {
        if tenant_id.trim().is_empty() || actor_id.trim().is_empty() {
            return Err(AuthGuardError::InvalidInput(
                "tenant_id and actor_id must be non-empty".to_string(),
            ));
        }
        let rng = SystemRandom::new();
        let mut raw_bytes = [0u8; 32];
        rng.fill(&mut raw_bytes).map_err(|_| {
            AuthGuardError::Crypto("failed to generate API key entropy".to_string())
        })?;
        let raw_key = format!("grn_live_{}", URL_SAFE_NO_PAD.encode(raw_bytes));
        let key_hash_sha256 = Self::sha256_hex(&raw_key);
        let now = now_epoch_secs();

        let record = ApiKeyRecord {
            key_id: Uuid::new_v4().to_string(),
            key_hash_sha256,
            tenant_id: tenant_id.to_string(),
            actor_id: actor_id.to_string(),
            roles: roles.clone(),
            permissions: permissions.clone(),
            revoked: false,
            expires_at_epoch,
            created_at_epoch: now,
        };
        self.store.put_api_key(&record)?;
        self.store.upsert_membership(&MembershipRecord {
            tenant_id: tenant_id.to_string(),
            actor_id: actor_id.to_string(),
            roles,
            permissions,
            active: true,
            updated_at_epoch: now,
        })?;
        Ok((raw_key, record))
    }

    /// Issues an HMAC-SHA256 signed bearer token (`grn_tok_<b64payload>.<b64sig>`).
    pub fn issue_signed_token(
        &self,
        tenant_id: &str,
        actor_id: &str,
        roles: Vec<String>,
        permissions: Vec<String>,
        ttl_secs: u64,
    ) -> Result<String, AuthGuardError> {
        let now = now_epoch_secs();
        let claims = SignedTokenClaims {
            token_id: Uuid::new_v4().to_string(),
            tenant_id: tenant_id.to_string(),
            actor_id: actor_id.to_string(),
            roles,
            permissions,
            issued_at_epoch: now,
            expires_at_epoch: now.saturating_add(ttl_secs),
        };
        let payload_bytes =
            serde_json::to_vec(&claims).map_err(|e| AuthGuardError::Crypto(e.to_string()))?;
        let payload_b64 = URL_SAFE_NO_PAD.encode(&payload_bytes);
        let sig = self.signing.sign_bytes(payload_b64.as_bytes())?;
        let sig_b64 = URL_SAFE_NO_PAD.encode(sig);
        Ok(format!("grn_tok_{payload_b64}.{sig_b64}"))
    }

    /// Authenticates a bearer token against LMDB API keys or HMAC-SHA256 signed tokens,
    /// enforcing active tenant membership and optional required permission.
    pub fn authenticate_bearer(
        &self,
        token: &str,
        required_permission: Option<&str>,
    ) -> Result<AuthenticatedPrincipal, AuthGuardError> {
        let trimmed = token.trim();
        if trimmed.is_empty() {
            return Err(AuthGuardError::Unauthorized("missing bearer token".to_string()));
        }

        let principal = if let Some(rest) = trimmed.strip_prefix("grn_tok_") {
            self.verify_signed_token(rest)?
        } else {
            self.verify_api_key(trimmed)?
        };

        if let Some(perm) = required_permission {
            if !principal.has_permission(perm) {
                return Err(AuthGuardError::Forbidden(format!(
                    "missing required permission: {perm}"
                )));
            }
        }
        Ok(principal)
    }

    fn verify_api_key(&self, raw_key: &str) -> Result<AuthenticatedPrincipal, AuthGuardError> {
        let hash = Self::sha256_hex(raw_key);
        let record = self
            .store
            .get_api_key_by_hash(&hash)?
            .ok_or_else(|| AuthGuardError::Unauthorized("invalid API key".to_string()))?;
        if record.revoked {
            return Err(AuthGuardError::Unauthorized("API key has been revoked".to_string()));
        }
        let now = now_epoch_secs();
        if let Some(exp) = record.expires_at_epoch {
            if now >= exp {
                return Err(AuthGuardError::Unauthorized("API key has expired".to_string()));
            }
        }
        let membership = self
            .store
            .get_membership(&record.tenant_id, &record.actor_id)?
            .ok_or_else(|| AuthGuardError::Forbidden("tenant membership not found".to_string()))?;
        if !membership.active {
            return Err(AuthGuardError::Forbidden("tenant membership is inactive".to_string()));
        }

        let roles: BTreeSet<String> =
            record.roles.into_iter().filter(|r| membership.roles.contains(r)).collect();
        let permissions: BTreeSet<String> = record
            .permissions
            .into_iter()
            .filter(|p| {
                membership.permissions.contains(p)
                    || membership.permissions.contains(&"*".to_string())
            })
            .collect();

        Ok(AuthenticatedPrincipal {
            tenant_id: record.tenant_id,
            actor_id: record.actor_id,
            roles,
            permissions,
            auth_method: "lmdb_api_key".to_string(),
        })
    }

    fn verify_signed_token(&self, compact: &str) -> Result<AuthenticatedPrincipal, AuthGuardError> {
        let (payload_b64, sig_b64) = compact.split_once('.').ok_or_else(|| {
            AuthGuardError::Unauthorized("malformed signed bearer token".to_string())
        })?;
        let sig_bytes = URL_SAFE_NO_PAD
            .decode(sig_b64)
            .map_err(|_| AuthGuardError::Unauthorized("invalid signature encoding".to_string()))?;
        self.signing.verify_bytes(payload_b64.as_bytes(), &sig_bytes)?;

        let payload_bytes = URL_SAFE_NO_PAD
            .decode(payload_b64)
            .map_err(|_| AuthGuardError::Unauthorized("invalid payload encoding".to_string()))?;
        let claims: SignedTokenClaims = serde_json::from_slice(&payload_bytes)
            .map_err(|_| AuthGuardError::Unauthorized("invalid token claims".to_string()))?;

        if now_epoch_secs() >= claims.expires_at_epoch {
            return Err(AuthGuardError::Unauthorized("signed token has expired".to_string()));
        }

        let membership = self
            .store
            .get_membership(&claims.tenant_id, &claims.actor_id)?
            .ok_or_else(|| AuthGuardError::Forbidden("tenant membership not found".to_string()))?;
        if !membership.active {
            return Err(AuthGuardError::Forbidden("tenant membership is inactive".to_string()));
        }

        let roles: BTreeSet<String> =
            claims.roles.into_iter().filter(|r| membership.roles.contains(r)).collect();
        let permissions: BTreeSet<String> = claims
            .permissions
            .into_iter()
            .filter(|p| {
                membership.permissions.contains(p)
                    || membership.permissions.contains(&"*".to_string())
            })
            .collect();

        Ok(AuthenticatedPrincipal {
            tenant_id: claims.tenant_id,
            actor_id: claims.actor_id,
            roles,
            permissions,
            auth_method: "hmac_signed_token".to_string(),
        })
    }

    /// Extracts the raw Bearer token from an Actix-web [`HttpRequest`].
    pub fn extract_bearer_token(req: &HttpRequest) -> Result<&str, AuthGuardError> {
        let header_val = req
            .headers()
            .get(AUTHORIZATION)
            .ok_or_else(|| {
                AuthGuardError::Unauthorized("missing Authorization header".to_string())
            })?
            .to_str()
            .map_err(|_| {
                AuthGuardError::Unauthorized("invalid Authorization header encoding".to_string())
            })?;

        header_val
            .strip_prefix("Bearer ")
            .or_else(|| header_val.strip_prefix("bearer "))
            .ok_or_else(|| {
                AuthGuardError::Unauthorized(
                    "Authorization header must use Bearer scheme".to_string(),
                )
            })
    }

    /// Authenticates an Actix-web [`HttpRequest`] strictly via `Authorization: Bearer <token>`.
    pub fn authenticate_request(
        &self,
        req: &HttpRequest,
        required_permission: Option<&str>,
    ) -> Result<AuthenticatedPrincipal, AuthGuardError> {
        let token = Self::extract_bearer_token(req)?;
        self.authenticate_bearer(token, required_permission)
    }

    /// Authenticates via Granola LMDB auth-guard first, falling back to a verified server-side
    /// identity bridge (such as `meilisearch-auth::AuthController`) if the Bearer token is not
    /// a Granola-issued key or signed token. Never trusts client identity headers.
    pub fn authenticate_request_with_fallback<F>(
        &self,
        req: &HttpRequest,
        required_permission: Option<&str>,
        fallback: F,
    ) -> Result<AuthenticatedPrincipal, AuthGuardError>
    where
        F: FnOnce(&str, Option<&str>) -> Option<Result<AuthenticatedPrincipal, AuthGuardError>>,
    {
        let token = Self::extract_bearer_token(req)?;
        match self.authenticate_bearer(token, required_permission) {
            Ok(principal) => Ok(principal),
            Err(AuthGuardError::Unauthorized(_)) => {
                if let Some(res) = fallback(token, required_permission) {
                    res
                } else {
                    Err(AuthGuardError::Unauthorized("invalid or unknown bearer token".to_string()))
                }
            }
            Err(other) => Err(other),
        }
    }
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

pub fn now_epoch_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use actix_web::test::TestRequest;
    use tempfile::TempDir;

    const TEST_SECRET: &[u8] = b"granola-test-signing-secret-32-bytes-minimum-key!";

    fn make_service() -> (TempDir, AuthGuardService) {
        let dir = TempDir::new().expect("tempdir");
        let store = AuthGuardStore::open(dir.path()).expect("open lmdb");
        let signing = SigningConfig::from_secret_bytes(TEST_SECRET).expect("signing config");
        (dir, AuthGuardService::new(store, signing))
    }

    #[test]
    fn signing_config_rejects_short_secret() {
        let err = SigningConfig::from_secret_bytes(b"too-short").unwrap_err();
        assert_eq!(err.status_code(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[test]
    fn api_key_persists_across_lmdb_reopen_and_authenticates() {
        let dir = TempDir::new().expect("tempdir");
        let signing = SigningConfig::from_secret_bytes(TEST_SECRET).expect("signing");
        let raw_key = {
            let store = AuthGuardStore::open(dir.path()).expect("open");
            let svc = AuthGuardService::new(store, signing.clone());
            let (raw, _rec) = svc
                .create_api_key(
                    "tenant-alpha",
                    "actor-1",
                    vec!["admin".to_string()],
                    vec!["raft:write".to_string(), "rebac:read".to_string()],
                    None,
                )
                .expect("create key");
            raw
        };

        let reopened = AuthGuardStore::open(dir.path()).expect("reopen");
        let svc = AuthGuardService::new(reopened, signing);
        let principal = svc
            .authenticate_bearer(&raw_key, Some("raft:write"))
            .expect("auth succeeds after reopen");
        assert_eq!(principal.tenant_id, "tenant-alpha");
        assert_eq!(principal.actor_id, "actor-1");
        assert_eq!(principal.auth_method, "lmdb_api_key");
    }

    #[test]
    fn revoked_api_key_is_rejected_with_401() {
        let (_dir, svc) = make_service();
        let (raw, rec) = svc
            .create_api_key(
                "tenant-a",
                "actor-a",
                vec!["member".to_string()],
                vec!["search:read".to_string()],
                None,
            )
            .expect("create");
        assert!(svc.store().revoke_api_key_by_hash(&rec.key_hash_sha256).expect("revoke"));
        let err = svc.authenticate_bearer(&raw, None).unwrap_err();
        assert_eq!(err.status_code(), StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn expired_api_key_is_rejected_with_401() {
        let (_dir, svc) = make_service();
        let (raw, _) = svc
            .create_api_key(
                "tenant-a",
                "actor-a",
                vec!["member".to_string()],
                vec!["search:read".to_string()],
                Some(1),
            )
            .expect("create");
        let err = svc.authenticate_bearer(&raw, None).unwrap_err();
        assert_eq!(err.status_code(), StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn unknown_api_key_is_rejected_with_401() {
        let (_dir, svc) = make_service();
        let err = svc.authenticate_bearer("grn_live_nonexistent", None).unwrap_err();
        assert_eq!(err.status_code(), StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn missing_authorization_header_returns_401_no_store() {
        let (_dir, svc) = make_service();
        let req = TestRequest::default().to_http_request();
        let err = svc.authenticate_request(&req, None).unwrap_err();
        let resp = err.to_http_response();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            resp.headers().get(CACHE_CONTROL).and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
    }

    #[test]
    fn spoofed_identity_headers_without_bearer_are_rejected() {
        let (_dir, svc) = make_service();
        let req = TestRequest::default()
            .insert_header(("x-tenant-id", "tenant-victim"))
            .insert_header(("x-actor-id", "admin"))
            .insert_header(("x-actor-roles", "superadmin"))
            .insert_header(("x-actor-permissions", "*"))
            .to_http_request();
        let err = svc.authenticate_request(&req, Some("raft:write")).unwrap_err();
        assert_eq!(err.status_code(), StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn spoofed_identity_headers_cannot_override_authenticated_tenant() {
        let (_dir, svc) = make_service();
        let (raw, _) = svc
            .create_api_key(
                "tenant-legit",
                "actor-legit",
                vec!["member".to_string()],
                vec!["search:read".to_string()],
                None,
            )
            .expect("create");
        let req = TestRequest::default()
            .insert_header((AUTHORIZATION, format!("Bearer {raw}")))
            .insert_header(("x-tenant-id", "tenant-other"))
            .insert_header(("x-actor-id", "spoofed-admin"))
            .to_http_request();
        let principal = svc.authenticate_request(&req, Some("search:read")).expect("auth");
        assert_eq!(principal.tenant_id, "tenant-legit");
        assert_eq!(principal.actor_id, "actor-legit");
    }

    #[test]
    fn signed_token_roundtrip_succeeds_and_checks_membership() {
        let (_dir, svc) = make_service();
        svc.store()
            .upsert_membership(&MembershipRecord {
                tenant_id: "tenant-s".to_string(),
                actor_id: "actor-s".to_string(),
                roles: vec!["editor".to_string()],
                permissions: vec!["hybrid:query".to_string()],
                active: true,
                updated_at_epoch: now_epoch_secs(),
            })
            .expect("membership");
        let tok = svc
            .issue_signed_token(
                "tenant-s",
                "actor-s",
                vec!["editor".to_string()],
                vec!["hybrid:query".to_string()],
                300,
            )
            .expect("issue");
        let principal = svc.authenticate_bearer(&tok, Some("hybrid:query")).expect("verify");
        assert_eq!(principal.tenant_id, "tenant-s");
        assert_eq!(principal.auth_method, "hmac_signed_token");
    }

    #[test]
    fn tampered_signed_token_is_rejected() {
        let (_dir, svc) = make_service();
        let tok =
            svc.issue_signed_token("t1", "a1", vec![], vec!["*".to_string()], 300).expect("issue");
        let tampered = format!("{tok}A");
        let err = svc.authenticate_bearer(&tampered, None).unwrap_err();
        assert_eq!(err.status_code(), StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn expired_signed_token_is_rejected() {
        let (_dir, svc) = make_service();
        let tok =
            svc.issue_signed_token("t1", "a1", vec![], vec!["*".to_string()], 0).expect("issue");
        let err = svc.authenticate_bearer(&tok, None).unwrap_err();
        assert_eq!(err.status_code(), StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn missing_permission_returns_403_no_store() {
        let (_dir, svc) = make_service();
        let (raw, _) = svc
            .create_api_key(
                "tenant-p",
                "actor-p",
                vec!["viewer".to_string()],
                vec!["rebac:read".to_string()],
                None,
            )
            .expect("create");
        let err = svc.authenticate_bearer(&raw, Some("rebac:write")).unwrap_err();
        let resp = err.to_http_response();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            resp.headers().get(CACHE_CONTROL).and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
    }

    #[test]
    fn inactive_membership_revokes_access_with_403() {
        let (_dir, svc) = make_service();
        let (raw, _) = svc
            .create_api_key(
                "tenant-m",
                "actor-m",
                vec!["admin".to_string()],
                vec!["*".to_string()],
                None,
            )
            .expect("create");
        svc.store()
            .upsert_membership(&MembershipRecord {
                tenant_id: "tenant-m".to_string(),
                actor_id: "actor-m".to_string(),
                roles: vec!["admin".to_string()],
                permissions: vec!["*".to_string()],
                active: false,
                updated_at_epoch: now_epoch_secs(),
            })
            .expect("deactivate");
        let err = svc.authenticate_bearer(&raw, None).unwrap_err();
        assert_eq!(err.status_code(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn aead_encrypt_decrypt_roundtrip_and_tamper_failure() {
        let signing = SigningConfig::from_secret_bytes(TEST_SECRET).expect("signing");
        let aad = b"tenant-alpha:key-1";
        let plaintext = b"sensitive-granola-payload";
        let mut ct = signing.encrypt_aead(aad, plaintext).expect("encrypt");
        let pt = signing.decrypt_aead(aad, &ct).expect("decrypt");
        assert_eq!(pt, plaintext);

        // Wrong AAD must fail closed
        assert!(signing.decrypt_aead(b"tenant-beta:key-1", &ct).is_err());

        // Tampered ciphertext must fail closed
        let last = ct.len() - 1;
        ct[last] ^= 0xFF;
        assert!(signing.decrypt_aead(aad, &ct).is_err());
    }

    #[test]
    fn sliding_window_circuit_breaker_trips_at_5_failures_and_resets() {
        let dir = TempDir::new().expect("tempdir");
        let guard = GranolaResilienceGuard::open(dir.path()).expect("open");
        let now = now_epoch_secs();
        for i in 0..4 {
            let st = guard.record_failure_at("t1", "R24-F01", now + i).unwrap();
            assert_eq!(st.state, "closed");
            assert!(guard.check_circuit("t1", "R24-F01").is_ok());
        }
        let tripped = guard.record_failure_at("t1", "R24-F01", now + 4).unwrap();
        assert_eq!(tripped.state, "open");
        let err = guard.check_circuit("t1", "R24-F01").unwrap_err();
        assert_eq!(err.status_code(), StatusCode::SERVICE_UNAVAILABLE);
        // Other tenant remains unaffected
        assert!(guard.check_circuit("t2", "R24-F01").is_ok());
        // Reset on success
        guard.record_success("t1", "R24-F01").unwrap();
        assert!(guard.check_circuit("t1", "R24-F01").is_ok());
    }

    #[test]
    fn adaptive_token_bucket_returns_429_and_adapts_under_degraded_mode() {
        let dir = TempDir::new().expect("tempdir");
        let guard = GranolaResilienceGuard::open(dir.path()).expect("open");
        let policy = RateLimitPolicy { capacity: 2.0, refill_per_sec: 1.0 };
        let ok1 = guard.consume_rate_limit_with_policy("t1", "R24-F02", 1, false, policy).unwrap();
        assert_eq!(ok1.remaining_tokens, 1);
        let ok2 = guard.consume_rate_limit_with_policy("t1", "R24-F02", 1, false, policy).unwrap();
        assert_eq!(ok2.remaining_tokens, 0);
        let err =
            guard.consume_rate_limit_with_policy("t1", "R24-F02", 1, false, policy).unwrap_err();
        assert_eq!(err.status_code(), StatusCode::TOO_MANY_REQUESTS);
        let resp = err.to_http_response();
        assert!(resp.headers().contains_key(RETRY_AFTER));
        // Degraded mode halves capacity/refill for a fresh tenant
        let deg = guard.consume_rate_limit_with_policy("t2", "R24-F02", 1, true, policy).unwrap();
        assert!(deg.degraded_mode);
        assert_eq!(deg.remaining_tokens, 0);
    }

    #[test]
    fn immutable_usage_ledger_signs_verifies_and_detects_tampering() {
        let dir = TempDir::new().expect("tempdir");
        let signing = SigningConfig::from_secret_bytes(TEST_SECRET).expect("signing");
        {
            let guard = GranolaResilienceGuard::open(dir.path()).expect("open");
            let entry = guard
                .record_usage(&signing, "t1", "alice", "R24-F10", "POST", "/api/v2/granola/x", 201)
                .unwrap();
            assert!(GranolaResilienceGuard::verify_usage_entry(&signing, &entry).is_ok());
        }
        // Reopen LMDB to confirm ACID persistence
        let guard2 = GranolaResilienceGuard::open(dir.path()).expect("reopen");
        let entries = guard2.list_usage("t1", Some("R24-F10"), 10).unwrap();
        assert_eq!(entries.len(), 1);
        let mut tampered = entries[0].clone();
        tampered.status_code = 500;
        assert!(GranolaResilienceGuard::verify_usage_entry(&signing, &tampered).is_err());
    }

    #[test]
    fn auth_fallback_bridge_accepts_verified_external_principal() {
        let (_dir, svc) = make_service();
        let req = TestRequest::get()
            .insert_header((AUTHORIZATION, "Bearer meili-master-key-xyz"))
            .to_http_request();
        let principal = svc
            .authenticate_request_with_fallback(&req, Some("granola:any:read"), |tok, _| {
                if tok == "meili-master-key-xyz" {
                    Some(Ok(AuthenticatedPrincipal {
                        tenant_id: "meilisearch-master".to_string(),
                        actor_id: "meilisearch-master-key".to_string(),
                        roles: std::collections::BTreeSet::from(["admin".to_string()]),
                        permissions: std::collections::BTreeSet::from(["*".to_string()]),
                        auth_method: "meilisearch_auth_controller".to_string(),
                    }))
                } else {
                    None
                }
            })
            .unwrap();
        assert_eq!(principal.auth_method, "meilisearch_auth_controller");
        assert_eq!(principal.tenant_id, "meilisearch-master");
    }
}
