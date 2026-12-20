//! R24-F54: Multilingual CJK/Indic/Arabic Tokenization Engine
//!
//! ACID LMDB (`heed 0.23.0`) persistence for per-tenant multilingual tokenizer profiles,
//! Unicode script detection (CJK, Devanagari, Arabic, Latin), CJK character n-gram
//! tokenization, Devanagari suffix stemming, Arabic Alef/Teh-Marbuta normalization and
//! diacritic stripping, locale stopword filtering, SHA-256 dictionary checksums,
//! optimistic locking, idempotency deduplication, degraded-mode flags, cascading delete
//! without resurrection, and immutable CloudEvents 1.0 audit logging.

use std::collections::HashSet;
use std::path::Path;

use chrono::Utc;
use heed::types::{SerdeJson, Str};
use heed::{Database, Env, EnvOpenOptions, WithoutTls};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub const FEATURE_ID: &str = "R24-F54";
pub const CLOUD_EVENT_TYPE: &str =
    "com.strataiq.r24.multilingual_cjk_indic_arabic_tokenization_engine.v1";
pub const SCHEMA_VERSION: &str = "20261219_r24_f54_v1";

const DB_PROFILES: &str = "granola_tokenizer_profiles_f54";
const DB_IDEMPOTENCY: &str = "granola_tokenizer_profiles_f54_idemp";
const DB_EVENTS: &str = "granola_tokenizer_profiles_f54_events";
const DB_META: &str = "granola_tokenizer_profiles_f54_meta";
const DB_DEGRADED: &str = "granola_tokenizer_profiles_f54_degraded";

const ALLOWED_SCRIPTS: [&str; 4] = ["cjk", "devanagari", "arabic", "latin"];
const DEVANAGARI_SUFFIXES: [&str; 3] = ["ियों", "ों", "ें"];

#[derive(Debug, Error, PartialEq, Eq)]
pub enum TokenizerError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("version conflict: expected {expected}, actual {actual}")]
    Conflict { expected: u64, actual: u64 },
    #[error("storage error: {0}")]
    Storage(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TokenizerProfile {
    pub id: String,
    pub tenant_id: String,
    pub name: String,
    pub supported_scripts: Vec<String>,
    pub cjk_ngram_size: usize,
    pub enable_devanagari_stemmer: bool,
    pub enable_arabic_normalizer: bool,
    pub locale_stopwords: Vec<String>,
    pub lazy_mmap_budget_mb: u32,
    pub dict_checksum_sha256: String,
    pub version: u64,
    pub created_at: String,
    pub updated_at: String,
    pub created_by: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateTokenizerProfileRequest {
    pub name: String,
    pub supported_scripts: Vec<String>,
    pub cjk_ngram_size: usize,
    pub enable_devanagari_stemmer: bool,
    pub enable_arabic_normalizer: bool,
    pub locale_stopwords: Vec<String>,
    pub lazy_mmap_budget_mb: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateTokenizerProfileRequest {
    pub expected_version: u64,
    pub name: Option<String>,
    pub supported_scripts: Option<Vec<String>>,
    pub cjk_ngram_size: Option<usize>,
    pub enable_devanagari_stemmer: Option<bool>,
    pub enable_arabic_normalizer: Option<bool>,
    pub locale_stopwords: Option<Vec<String>>,
    pub lazy_mmap_budget_mb: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenizeRequest {
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TokenizeResult {
    pub profile_id: String,
    pub detected_scripts: Vec<String>,
    pub tokens: Vec<String>,
    pub stopwords_removed: usize,
    pub degraded_mode: bool,
    pub dict_checksum_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DegradedModeState {
    pub tenant_id: String,
    pub degraded: bool,
    pub reason: Option<String>,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CloudEventEnvelope {
    pub specversion: String,
    pub id: String,
    pub source: String,
    pub r#type: String,
    pub subject: String,
    pub time: String,
    pub tenant_id: String,
    pub actor_id: String,
    pub data: serde_json::Value,
}

#[derive(Clone)]
pub struct MultilingualTokenizerStore {
    env: Env<WithoutTls>,
    profiles: Database<'static, Str, SerdeJson<TokenizerProfile>>,
    idempotency: Database<'static, Str, Str>,
    events: Database<'static, Str, SerdeJson<CloudEventEnvelope>>,
    meta: Database<'static, Str, Str>,
    degraded: Database<'static, Str, SerdeJson<DegradedModeState>>,
}

fn now_rfc3339() -> String {
    Utc::now().to_rfc3339()
}

fn scoped_key(tenant_id: &str, id: &str) -> String {
    format!("{tenant_id}::{id}")
}

fn tenant_prefix(tenant_id: &str) -> String {
    format!("{tenant_id}::")
}

fn validate_non_empty(val: &str, field: &str) -> Result<(), TokenizerError> {
    if val.trim().is_empty() {
        return Err(TokenizerError::Validation(format!("{field} must not be empty")));
    }
    Ok(())
}

fn validate_tenant_id(tenant_id: &str) -> Result<(), TokenizerError> {
    validate_non_empty(tenant_id, "tenant_id")?;
    if tenant_id.contains("::") {
        return Err(TokenizerError::Validation("tenant_id must not contain '::'".to_string()));
    }
    Ok(())
}

fn validate_scripts(scripts: &[String]) -> Result<Vec<String>, TokenizerError> {
    if scripts.is_empty() {
        return Err(TokenizerError::Validation(
            "supported_scripts must contain at least one script".to_string(),
        ));
    }
    let mut normalized = Vec::with_capacity(scripts.len());
    let mut seen = HashSet::new();
    for raw in scripts {
        let script = raw.trim().to_ascii_lowercase();
        if !ALLOWED_SCRIPTS.contains(&script.as_str()) {
            return Err(TokenizerError::Validation(format!(
                "unsupported script '{raw}'; allowed values are: cjk, devanagari, arabic, latin"
            )));
        }
        if seen.insert(script.clone()) {
            normalized.push(script);
        }
    }
    Ok(normalized)
}

fn validate_ngram_size(ngram_size: usize) -> Result<(), TokenizerError> {
    if !(1..=4).contains(&ngram_size) {
        return Err(TokenizerError::Validation(format!(
            "cjk_ngram_size must be in 1..=4, got {ngram_size}"
        )));
    }
    Ok(())
}

fn validate_mmap_budget(budget_mb: u32) -> Result<(), TokenizerError> {
    if !(16..=4096).contains(&budget_mb) {
        return Err(TokenizerError::Validation(format!(
            "lazy_mmap_budget_mb must be in 16..=4096, got {budget_mb}"
        )));
    }
    Ok(())
}

fn compute_dict_checksum(
    supported_scripts: &[String],
    locale_stopwords: &[String],
    cjk_ngram_size: usize,
    enable_devanagari_stemmer: bool,
    enable_arabic_normalizer: bool,
    lazy_mmap_budget_mb: u32,
) -> String {
    let mut sorted_scripts = supported_scripts.to_vec();
    sorted_scripts.sort();
    let mut sorted_stopwords = locale_stopwords.to_vec();
    sorted_stopwords.sort();

    let mut hasher = Sha256::new();
    hasher.update(FEATURE_ID.as_bytes());
    hasher.update(b"\0scripts:");
    for script in &sorted_scripts {
        hasher.update(script.as_bytes());
        hasher.update(b",");
    }
    hasher.update(b"\0stopwords:");
    for word in &sorted_stopwords {
        hasher.update(word.as_bytes());
        hasher.update(b"\x1f");
    }
    hasher.update(b"\0ngram:");
    hasher.update((cjk_ngram_size as u64).to_be_bytes());
    hasher.update(b"\0devanagari_stem:");
    hasher.update([u8::from(enable_devanagari_stemmer)]);
    hasher.update(b"\0arabic_norm:");
    hasher.update([u8::from(enable_arabic_normalizer)]);
    hasher.update(b"\0mmap_mb:");
    hasher.update(lazy_mmap_budget_mb.to_be_bytes());
    hex::encode(hasher.finalize())
}

fn char_script(c: char) -> Option<&'static str> {
    let cp = c as u32;
    if (0x4E00..=0x9FFF).contains(&cp)
        || (0x3040..=0x30FF).contains(&cp)
        || (0xAC00..=0xD7AF).contains(&cp)
    {
        Some("cjk")
    } else if (0x0900..=0x097F).contains(&cp) {
        Some("devanagari")
    } else if (0x0600..=0x06FF).contains(&cp) {
        Some("arabic")
    } else if c.is_ascii_alphabetic() {
        Some("latin")
    } else {
        None
    }
}

fn normalize_arabic(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        let cp = c as u32;
        if (0x064B..=0x065F).contains(&cp) {
            continue;
        }
        let mapped = match c {
            'أ' | 'إ' | 'آ' => 'ا',
            'ة' => 'ه',
            other => other,
        };
        out.push(mapped);
    }
    out
}

fn stem_devanagari(token: &str) -> String {
    for suffix in DEVANAGARI_SUFFIXES {
        if let Some(stem) = token.strip_suffix(suffix) {
            if stem.chars().count() >= 2 {
                return stem.to_string();
            }
        }
    }
    token.to_string()
}

fn segment_by_script(text: &str) -> Vec<(&'static str, String)> {
    let mut runs = Vec::new();
    let mut current_script: Option<&'static str> = None;
    let mut current_buf = String::new();

    for c in text.chars() {
        match char_script(c) {
            Some(script) => {
                if current_script == Some(script) {
                    current_buf.push(c);
                } else {
                    if let Some(prev) = current_script {
                        if !current_buf.is_empty() {
                            runs.push((prev, std::mem::take(&mut current_buf)));
                        }
                    }
                    current_script = Some(script);
                    current_buf.push(c);
                }
            }
            None => {
                if let Some(prev) = current_script.take() {
                    if !current_buf.is_empty() {
                        runs.push((prev, std::mem::take(&mut current_buf)));
                    }
                }
            }
        }
    }

    if let Some(prev) = current_script {
        if !current_buf.is_empty() {
            runs.push((prev, current_buf));
        }
    }

    runs
}

impl MultilingualTokenizerStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, TokenizerError> {
        std::fs::create_dir_all(path.as_ref())
            .map_err(|e| TokenizerError::Storage(format!("create_dir_all failed: {e}")))?;
        let mut opts = EnvOpenOptions::new().read_txn_without_tls();
        opts.map_size(64 * 1024 * 1024).max_dbs(12);
        let env: Env<WithoutTls> = unsafe { opts.open(path.as_ref()) }
            .map_err(|e| TokenizerError::Storage(format!("open lmdb failed: {e}")))?;
        let wtxn = env
            .write_txn()
            .map_err(|e| TokenizerError::Storage(format!("write_txn failed: {e}")))?;
        let heed::CommitOrAbort::Commit((profiles, idempotency, events, meta, degraded)) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, heed::Error> {
                let profiles = dbo.create_database(wtxn, Some(DB_PROFILES))?;
                let idempotency = dbo.create_database(wtxn, Some(DB_IDEMPOTENCY))?;
                let events = dbo.create_database(wtxn, Some(DB_EVENTS))?;
                let meta = dbo.create_database(wtxn, Some(DB_META))?;
                let degraded = dbo.create_database(wtxn, Some(DB_DEGRADED))?;
                meta.put(wtxn, "schema_version", SCHEMA_VERSION)?;
                Ok(heed::CommitOrAbort::<_, ()>::Commit((
                    profiles,
                    idempotency,
                    events,
                    meta,
                    degraded,
                )))
            })
            .map_err(|e| TokenizerError::Storage(format!("lmdb init failed: {e:?}")))?
        else {
            return Err(TokenizerError::Storage("lmdb init aborted".to_string()));
        };
        Ok(Self { env, profiles, idempotency, events, meta, degraded })
    }

    pub fn schema_version(&self) -> Result<String, TokenizerError> {
        let rtxn = self.env.read_txn().map_err(|e| TokenizerError::Storage(e.to_string()))?;
        Ok(self
            .meta
            .get(&rtxn, "schema_version")
            .map_err(|e| TokenizerError::Storage(e.to_string()))?
            .unwrap_or(SCHEMA_VERSION)
            .to_string())
    }

    fn append_event(
        &self,
        wtxn: &mut heed::RwTxn<'_>,
        tenant_id: &str,
        actor_id: &str,
        subject: &str,
        data: serde_json::Value,
    ) -> Result<(), TokenizerError> {
        let prefix = tenant_prefix(tenant_id);
        let seq = self
            .events
            .prefix_iter(wtxn, &prefix)
            .map_err(|e| TokenizerError::Storage(e.to_string()))?
            .count() as u64
            + 1;
        let key = format!("{prefix}{seq:020}");
        let event = CloudEventEnvelope {
            specversion: "1.0".to_string(),
            id: Uuid::new_v4().to_string(),
            source: "/api/v2/granola/multilingual-cjk-indic-arabic-tokenization-engine".to_string(),
            r#type: CLOUD_EVENT_TYPE.to_string(),
            subject: subject.to_string(),
            time: now_rfc3339(),
            tenant_id: tenant_id.to_string(),
            actor_id: actor_id.to_string(),
            data,
        };
        self.events.put(wtxn, &key, &event).map_err(|e| TokenizerError::Storage(e.to_string()))
    }

    pub fn create(
        &self,
        tenant_id: &str,
        actor_id: &str,
        idempotency_key: Option<&str>,
        req: CreateTokenizerProfileRequest,
    ) -> Result<(TokenizerProfile, bool), TokenizerError> {
        validate_tenant_id(tenant_id)?;
        validate_non_empty(actor_id, "actor_id")?;
        validate_non_empty(&req.name, "name")?;
        let supported_scripts = validate_scripts(&req.supported_scripts)?;
        validate_ngram_size(req.cjk_ngram_size)?;
        validate_mmap_budget(req.lazy_mmap_budget_mb)?;

        let mut wtxn = self.env.write_txn().map_err(|e| TokenizerError::Storage(e.to_string()))?;

        if let Some(idem) = idempotency_key.filter(|k| !k.trim().is_empty()) {
            let idem_key = scoped_key(tenant_id, idem.trim());
            if let Some(existing_id) = self
                .idempotency
                .get(&wtxn, &idem_key)
                .map_err(|e| TokenizerError::Storage(e.to_string()))?
            {
                let profile_key = scoped_key(tenant_id, existing_id);
                if let Some(profile) = self
                    .profiles
                    .get(&wtxn, &profile_key)
                    .map_err(|e| TokenizerError::Storage(e.to_string()))?
                {
                    return Ok((profile, false));
                }
            }
        }

        let id = Uuid::new_v4().to_string();
        let key = scoped_key(tenant_id, &id);
        let ts = now_rfc3339();
        let checksum = compute_dict_checksum(
            &supported_scripts,
            &req.locale_stopwords,
            req.cjk_ngram_size,
            req.enable_devanagari_stemmer,
            req.enable_arabic_normalizer,
            req.lazy_mmap_budget_mb,
        );

        let profile = TokenizerProfile {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            name: req.name.trim().to_string(),
            supported_scripts,
            cjk_ngram_size: req.cjk_ngram_size,
            enable_devanagari_stemmer: req.enable_devanagari_stemmer,
            enable_arabic_normalizer: req.enable_arabic_normalizer,
            locale_stopwords: req.locale_stopwords,
            lazy_mmap_budget_mb: req.lazy_mmap_budget_mb,
            dict_checksum_sha256: checksum,
            version: 1,
            created_at: ts.clone(),
            updated_at: ts,
            created_by: actor_id.to_string(),
        };

        self.profiles
            .put(&mut wtxn, &key, &profile)
            .map_err(|e| TokenizerError::Storage(e.to_string()))?;

        if let Some(idem) = idempotency_key.filter(|k| !k.trim().is_empty()) {
            let idem_key = scoped_key(tenant_id, idem.trim());
            self.idempotency
                .put(&mut wtxn, &idem_key, &id)
                .map_err(|e| TokenizerError::Storage(e.to_string()))?;
        }

        self.append_event(
            &mut wtxn,
            tenant_id,
            actor_id,
            &id,
            serde_json::json!({
                "action": "tokenizer_profile.created",
                "feature_id": FEATURE_ID,
                "name": profile.name,
                "supported_scripts": profile.supported_scripts,
                "dict_checksum_sha256": profile.dict_checksum_sha256,
            }),
        )?;

        wtxn.commit().map_err(|e| TokenizerError::Storage(e.to_string()))?;
        Ok((profile, true))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<TokenizerProfile, TokenizerError> {
        validate_tenant_id(tenant_id)?;
        let rtxn = self.env.read_txn().map_err(|e| TokenizerError::Storage(e.to_string()))?;
        let key = scoped_key(tenant_id, id);
        self.profiles
            .get(&rtxn, &key)
            .map_err(|e| TokenizerError::Storage(e.to_string()))?
            .ok_or_else(|| TokenizerError::NotFound(format!("tokenizer profile '{id}' not found")))
    }

    pub fn list(&self, tenant_id: &str) -> Result<Vec<TokenizerProfile>, TokenizerError> {
        validate_tenant_id(tenant_id)?;
        let rtxn = self.env.read_txn().map_err(|e| TokenizerError::Storage(e.to_string()))?;
        let prefix = tenant_prefix(tenant_id);
        let mut out = Vec::new();
        for item in self
            .profiles
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| TokenizerError::Storage(e.to_string()))?
        {
            let (_, val) = item.map_err(|e| TokenizerError::Storage(e.to_string()))?;
            out.push(val);
        }
        Ok(out)
    }

    pub fn update(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        req: UpdateTokenizerProfileRequest,
    ) -> Result<TokenizerProfile, TokenizerError> {
        validate_tenant_id(tenant_id)?;
        validate_non_empty(actor_id, "actor_id")?;

        let mut wtxn = self.env.write_txn().map_err(|e| TokenizerError::Storage(e.to_string()))?;
        let key = scoped_key(tenant_id, id);
        let mut profile = self
            .profiles
            .get(&wtxn, &key)
            .map_err(|e| TokenizerError::Storage(e.to_string()))?
            .ok_or_else(|| {
                TokenizerError::NotFound(format!("tokenizer profile '{id}' not found"))
            })?;

        if profile.version != req.expected_version {
            return Err(TokenizerError::Conflict {
                expected: req.expected_version,
                actual: profile.version,
            });
        }

        if let Some(name) = req.name {
            validate_non_empty(&name, "name")?;
            profile.name = name.trim().to_string();
        }
        if let Some(scripts) = req.supported_scripts {
            profile.supported_scripts = validate_scripts(&scripts)?;
        }
        if let Some(ngram_size) = req.cjk_ngram_size {
            validate_ngram_size(ngram_size)?;
            profile.cjk_ngram_size = ngram_size;
        }
        if let Some(enable_stemmer) = req.enable_devanagari_stemmer {
            profile.enable_devanagari_stemmer = enable_stemmer;
        }
        if let Some(enable_norm) = req.enable_arabic_normalizer {
            profile.enable_arabic_normalizer = enable_norm;
        }
        if let Some(stopwords) = req.locale_stopwords {
            profile.locale_stopwords = stopwords;
        }
        if let Some(budget_mb) = req.lazy_mmap_budget_mb {
            validate_mmap_budget(budget_mb)?;
            profile.lazy_mmap_budget_mb = budget_mb;
        }

        profile.dict_checksum_sha256 = compute_dict_checksum(
            &profile.supported_scripts,
            &profile.locale_stopwords,
            profile.cjk_ngram_size,
            profile.enable_devanagari_stemmer,
            profile.enable_arabic_normalizer,
            profile.lazy_mmap_budget_mb,
        );
        profile.version += 1;
        profile.updated_at = now_rfc3339();

        self.profiles
            .put(&mut wtxn, &key, &profile)
            .map_err(|e| TokenizerError::Storage(e.to_string()))?;

        self.append_event(
            &mut wtxn,
            tenant_id,
            actor_id,
            id,
            serde_json::json!({
                "action": "tokenizer_profile.updated",
                "feature_id": FEATURE_ID,
                "version": profile.version,
                "dict_checksum_sha256": profile.dict_checksum_sha256,
            }),
        )?;

        wtxn.commit().map_err(|e| TokenizerError::Storage(e.to_string()))?;
        Ok(profile)
    }

    pub fn delete(&self, tenant_id: &str, actor_id: &str, id: &str) -> Result<(), TokenizerError> {
        validate_tenant_id(tenant_id)?;
        validate_non_empty(actor_id, "actor_id")?;

        let mut wtxn = self.env.write_txn().map_err(|e| TokenizerError::Storage(e.to_string()))?;
        let key = scoped_key(tenant_id, id);
        if self
            .profiles
            .get(&wtxn, &key)
            .map_err(|e| TokenizerError::Storage(e.to_string()))?
            .is_none()
        {
            return Err(TokenizerError::NotFound(format!("tokenizer profile '{id}' not found")));
        }

        self.profiles
            .delete(&mut wtxn, &key)
            .map_err(|e| TokenizerError::Storage(e.to_string()))?;

        let prefix = tenant_prefix(tenant_id);
        let mut idem_to_delete = Vec::new();
        for item in self
            .idempotency
            .prefix_iter(&wtxn, &prefix)
            .map_err(|e| TokenizerError::Storage(e.to_string()))?
        {
            let (k, v) = item.map_err(|e| TokenizerError::Storage(e.to_string()))?;
            if v == id {
                idem_to_delete.push(k.to_string());
            }
        }
        for k in idem_to_delete {
            self.idempotency
                .delete(&mut wtxn, &k)
                .map_err(|e| TokenizerError::Storage(e.to_string()))?;
        }

        self.append_event(
            &mut wtxn,
            tenant_id,
            actor_id,
            id,
            serde_json::json!({
                "action": "tokenizer_profile.deleted",
                "feature_id": FEATURE_ID,
            }),
        )?;

        wtxn.commit().map_err(|e| TokenizerError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn set_degraded_mode(
        &self,
        tenant_id: &str,
        actor_id: &str,
        degraded: bool,
        reason: Option<String>,
    ) -> Result<DegradedModeState, TokenizerError> {
        validate_tenant_id(tenant_id)?;
        validate_non_empty(actor_id, "actor_id")?;

        let mut wtxn = self.env.write_txn().map_err(|e| TokenizerError::Storage(e.to_string()))?;
        let state = DegradedModeState {
            tenant_id: tenant_id.to_string(),
            degraded,
            reason,
            updated_at: now_rfc3339(),
        };
        self.degraded
            .put(&mut wtxn, tenant_id, &state)
            .map_err(|e| TokenizerError::Storage(e.to_string()))?;
        self.append_event(
            &mut wtxn,
            tenant_id,
            actor_id,
            tenant_id,
            serde_json::json!({
                "action": "degraded_mode.updated",
                "feature_id": FEATURE_ID,
                "degraded": degraded,
            }),
        )?;
        wtxn.commit().map_err(|e| TokenizerError::Storage(e.to_string()))?;
        Ok(state)
    }

    pub fn is_degraded(&self, tenant_id: &str) -> Result<bool, TokenizerError> {
        validate_tenant_id(tenant_id)?;
        let rtxn = self.env.read_txn().map_err(|e| TokenizerError::Storage(e.to_string()))?;
        Ok(self
            .degraded
            .get(&rtxn, tenant_id)
            .map_err(|e| TokenizerError::Storage(e.to_string()))?
            .map(|s| s.degraded)
            .unwrap_or(false))
    }

    pub fn list_events(&self, tenant_id: &str) -> Result<Vec<CloudEventEnvelope>, TokenizerError> {
        validate_tenant_id(tenant_id)?;
        let rtxn = self.env.read_txn().map_err(|e| TokenizerError::Storage(e.to_string()))?;
        let prefix = tenant_prefix(tenant_id);
        let mut out = Vec::new();
        for item in self
            .events
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| TokenizerError::Storage(e.to_string()))?
        {
            let (_, val) = item.map_err(|e| TokenizerError::Storage(e.to_string()))?;
            out.push(val);
        }
        Ok(out)
    }

    pub fn tokenize(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        req: TokenizeRequest,
    ) -> Result<TokenizeResult, TokenizerError> {
        validate_tenant_id(tenant_id)?;
        validate_non_empty(actor_id, "actor_id")?;

        let rtxn = self.env.read_txn().map_err(|e| TokenizerError::Storage(e.to_string()))?;
        let key = scoped_key(tenant_id, id);
        let profile = self
            .profiles
            .get(&rtxn, &key)
            .map_err(|e| TokenizerError::Storage(e.to_string()))?
            .ok_or_else(|| {
                TokenizerError::NotFound(format!("tokenizer profile '{id}' not found"))
            })?;
        let degraded_mode = self
            .degraded
            .get(&rtxn, tenant_id)
            .map_err(|e| TokenizerError::Storage(e.to_string()))?
            .map(|s| s.degraded)
            .unwrap_or(false);
        drop(rtxn);

        let mut latin_stopwords = HashSet::new();
        let mut non_latin_stopwords = HashSet::new();
        for sw in &profile.locale_stopwords {
            if sw.is_ascii() {
                latin_stopwords.insert(sw.to_ascii_lowercase());
            } else {
                non_latin_stopwords.insert(sw.as_str());
            }
        }

        let runs = segment_by_script(&req.text);
        let mut seen_scripts = HashSet::new();
        let mut tokens = Vec::new();
        let mut stopwords_removed = 0usize;

        for (script, segment) in runs {
            seen_scripts.insert(script);
            match script {
                "cjk" => {
                    let chars: Vec<char> = segment.chars().collect();
                    let n = profile.cjk_ngram_size;
                    if chars.len() < n {
                        for ch in chars {
                            let tok = ch.to_string();
                            if non_latin_stopwords.contains(tok.as_str()) {
                                stopwords_removed += 1;
                            } else {
                                tokens.push(tok);
                            }
                        }
                    } else {
                        for window in chars.windows(n) {
                            let tok: String = window.iter().collect();
                            if non_latin_stopwords.contains(tok.as_str()) {
                                stopwords_removed += 1;
                            } else {
                                tokens.push(tok);
                            }
                        }
                    }
                }
                "arabic" => {
                    let tok = if profile.enable_arabic_normalizer {
                        normalize_arabic(&segment)
                    } else {
                        segment
                    };
                    if !tok.is_empty() {
                        if non_latin_stopwords.contains(tok.as_str()) {
                            stopwords_removed += 1;
                        } else {
                            tokens.push(tok);
                        }
                    }
                }
                "devanagari" => {
                    let tok = if profile.enable_devanagari_stemmer {
                        stem_devanagari(&segment)
                    } else {
                        segment
                    };
                    if !tok.is_empty() {
                        if non_latin_stopwords.contains(tok.as_str()) {
                            stopwords_removed += 1;
                        } else {
                            tokens.push(tok);
                        }
                    }
                }
                "latin" => {
                    let tok = segment.to_ascii_lowercase();
                    if latin_stopwords.contains(&tok) {
                        stopwords_removed += 1;
                    } else {
                        tokens.push(tok);
                    }
                }
                _ => {}
            }
        }

        let detected_scripts = ALLOWED_SCRIPTS
            .iter()
            .filter(|s| seen_scripts.contains(**s))
            .map(|s| (*s).to_string())
            .collect();

        Ok(TokenizeResult {
            profile_id: profile.id,
            detected_scripts,
            tokens,
            stopwords_removed,
            degraded_mode,
            dict_checksum_sha256: profile.dict_checksum_sha256,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn sample_req(name: &str) -> CreateTokenizerProfileRequest {
        CreateTokenizerProfileRequest {
            name: name.to_string(),
            supported_scripts: vec![
                "cjk".to_string(),
                "devanagari".to_string(),
                "arabic".to_string(),
                "latin".to_string(),
            ],
            cjk_ngram_size: 2,
            enable_devanagari_stemmer: true,
            enable_arabic_normalizer: true,
            locale_stopwords: vec!["the".to_string(), "and".to_string(), "का".to_string()],
            lazy_mmap_budget_mb: 256,
        }
    }

    #[test]
    fn crud_and_lmdb_persistence_across_reopen() {
        let dir = tempdir().unwrap();
        let profile_id = {
            let store = MultilingualTokenizerStore::open(dir.path()).unwrap();
            assert_eq!(store.schema_version().unwrap(), SCHEMA_VERSION);
            let (created, is_new) =
                store.create("tenant-a", "actor-1", Some("idem-1"), sample_req("default")).unwrap();
            assert!(is_new);
            assert_eq!(created.version, 1);
            assert_eq!(created.dict_checksum_sha256.len(), 64);
            created.id
        };

        let reopened = MultilingualTokenizerStore::open(dir.path()).unwrap();
        let fetched = reopened.get("tenant-a", &profile_id).unwrap();
        assert_eq!(fetched.name, "default");
        assert_eq!(reopened.list("tenant-a").unwrap().len(), 1);
    }

    #[test]
    fn idempotency_deduplicates_create() {
        let dir = tempdir().unwrap();
        let store = MultilingualTokenizerStore::open(dir.path()).unwrap();
        let (p1, c1) = store.create("t1", "u1", Some("same-key"), sample_req("primary")).unwrap();
        let (p2, c2) = store.create("t1", "u1", Some("same-key"), sample_req("ignored")).unwrap();
        assert!(c1);
        assert!(!c2);
        assert_eq!(p1.id, p2.id);
        assert_eq!(p2.name, "primary");
        assert_eq!(store.list("t1").unwrap().len(), 1);
    }

    #[test]
    fn cross_tenant_isolation_returns_not_found() {
        let dir = tempdir().unwrap();
        let store = MultilingualTokenizerStore::open(dir.path()).unwrap();
        let (p1, _) = store.create("tenant-1", "u1", None, sample_req("p1")).unwrap();

        assert!(matches!(store.get("tenant-2", &p1.id), Err(TokenizerError::NotFound(_))));
        assert!(store.list("tenant-2").unwrap().is_empty());
        assert!(matches!(
            store.tokenize("tenant-2", "u2", &p1.id, TokenizeRequest { text: "hello".into() }),
            Err(TokenizerError::NotFound(_))
        ));
    }

    #[test]
    fn optimistic_locking_returns_conflict_on_stale_version() {
        let dir = tempdir().unwrap();
        let store = MultilingualTokenizerStore::open(dir.path()).unwrap();
        let (p1, _) = store.create("t1", "u1", None, sample_req("v1")).unwrap();

        let err = store
            .update(
                "t1",
                "u1",
                &p1.id,
                UpdateTokenizerProfileRequest {
                    expected_version: 99,
                    name: Some("stale".to_string()),
                    supported_scripts: None,
                    cjk_ngram_size: None,
                    enable_devanagari_stemmer: None,
                    enable_arabic_normalizer: None,
                    locale_stopwords: None,
                    lazy_mmap_budget_mb: None,
                },
            )
            .unwrap_err();
        assert_eq!(err, TokenizerError::Conflict { expected: 99, actual: 1 });

        let updated = store
            .update(
                "t1",
                "u1",
                &p1.id,
                UpdateTokenizerProfileRequest {
                    expected_version: 1,
                    name: Some("v2".to_string()),
                    supported_scripts: None,
                    cjk_ngram_size: Some(3),
                    enable_devanagari_stemmer: None,
                    enable_arabic_normalizer: None,
                    locale_stopwords: None,
                    lazy_mmap_budget_mb: None,
                },
            )
            .unwrap();
        assert_eq!(updated.version, 2);
        assert_eq!(updated.cjk_ngram_size, 3);
        assert_ne!(updated.dict_checksum_sha256, p1.dict_checksum_sha256);
    }

    #[test]
    fn validation_rejects_invalid_scripts_ngram_and_budget() {
        let dir = tempdir().unwrap();
        let store = MultilingualTokenizerStore::open(dir.path()).unwrap();

        let mut bad_script = sample_req("bad-script");
        bad_script.supported_scripts = vec!["klingon".to_string()];
        assert!(matches!(
            store.create("t1", "u1", None, bad_script),
            Err(TokenizerError::Validation(_))
        ));

        let mut empty_scripts = sample_req("empty-scripts");
        empty_scripts.supported_scripts = vec![];
        assert!(matches!(
            store.create("t1", "u1", None, empty_scripts),
            Err(TokenizerError::Validation(_))
        ));

        let mut bad_ngram = sample_req("bad-ngram");
        bad_ngram.cjk_ngram_size = 5;
        assert!(matches!(
            store.create("t1", "u1", None, bad_ngram),
            Err(TokenizerError::Validation(_))
        ));

        let mut bad_budget = sample_req("bad-budget");
        bad_budget.lazy_mmap_budget_mb = 8;
        assert!(matches!(
            store.create("t1", "u1", None, bad_budget),
            Err(TokenizerError::Validation(_))
        ));
    }

    #[test]
    fn cjk_bigram_tokenization_and_short_unigram_fallback() {
        let dir = tempdir().unwrap();
        let store = MultilingualTokenizerStore::open(dir.path()).unwrap();
        let (p, _) = store.create("t1", "u1", None, sample_req("cjk")).unwrap();

        let res = store
            .tokenize("t1", "u1", &p.id, TokenizeRequest { text: "日本語テスト".to_string() })
            .unwrap();
        assert_eq!(res.detected_scripts, vec!["cjk"]);
        assert_eq!(res.tokens, vec!["日本", "本語", "語テ", "テス", "スト"]);

        let short =
            store.tokenize("t1", "u1", &p.id, TokenizeRequest { text: "中".to_string() }).unwrap();
        assert_eq!(short.tokens, vec!["中"]);
    }

    #[test]
    fn devanagari_suffix_stemming() {
        let dir = tempdir().unwrap();
        let store = MultilingualTokenizerStore::open(dir.path()).unwrap();
        let (p, _) = store.create("t1", "u1", None, sample_req("hi")).unwrap();

        let res = store
            .tokenize(
                "t1",
                "u1",
                &p.id,
                TokenizeRequest {
                    text: "कहानियों किताबों बातें".to_string()
                },
            )
            .unwrap();
        assert_eq!(res.detected_scripts, vec!["devanagari"]);
        assert_eq!(res.tokens, vec!["कहान", "किताब", "बात"]);
    }

    #[test]
    fn arabic_normalization_and_diacritic_stripping() {
        let dir = tempdir().unwrap();
        let store = MultilingualTokenizerStore::open(dir.path()).unwrap();
        let (p, _) = store.create("t1", "u1", None, sample_req("ar")).unwrap();

        let res = store
            .tokenize(
                "t1",
                "u1",
                &p.id,
                TokenizeRequest {
                    text: "أَحْمَد إِسْلَام آية مدرسة".to_string()
                },
            )
            .unwrap();
        assert_eq!(res.detected_scripts, vec!["arabic"]);
        assert_eq!(res.tokens, vec!["احمد", "اسلام", "ايه", "مدرسه"]);
    }

    #[test]
    fn locale_stopword_filtering_latin_and_non_latin() {
        let dir = tempdir().unwrap();
        let store = MultilingualTokenizerStore::open(dir.path()).unwrap();
        let (p, _) = store.create("t1", "u1", None, sample_req("sw")).unwrap();

        let res = store
            .tokenize(
                "t1",
                "u1",
                &p.id,
                TokenizeRequest { text: "The quick AND fox का".to_string() },
            )
            .unwrap();
        assert_eq!(res.detected_scripts, vec!["devanagari", "latin"]);
        assert_eq!(res.tokens, vec!["quick", "fox"]);
        assert_eq!(res.stopwords_removed, 3);
    }

    #[test]
    fn degraded_mode_flag_persists_per_tenant() {
        let dir = tempdir().unwrap();
        let store = MultilingualTokenizerStore::open(dir.path()).unwrap();
        let (p, _) = store.create("t1", "u1", None, sample_req("dm")).unwrap();

        assert!(!store.is_degraded("t1").unwrap());
        let state = store
            .set_degraded_mode("t1", "ops-1", true, Some("mmap pressure".to_string()))
            .unwrap();
        assert!(state.degraded);
        assert!(store.is_degraded("t1").unwrap());
        assert!(!store.is_degraded("t2").unwrap());

        let res =
            store.tokenize("t1", "u1", &p.id, TokenizeRequest { text: "hello".into() }).unwrap();
        assert!(res.degraded_mode);
    }

    #[test]
    fn sha256_checksum_is_deterministic_and_sensitive_to_settings() {
        let c1 = compute_dict_checksum(
            &["latin".to_string(), "cjk".to_string()],
            &["b".to_string(), "a".to_string()],
            2,
            true,
            true,
            256,
        );
        let c2 = compute_dict_checksum(
            &["cjk".to_string(), "latin".to_string()],
            &["a".to_string(), "b".to_string()],
            2,
            true,
            true,
            256,
        );
        let c3 = compute_dict_checksum(
            &["cjk".to_string(), "latin".to_string()],
            &["a".to_string(), "b".to_string()],
            3,
            true,
            true,
            256,
        );
        assert_eq!(c1.len(), 64);
        assert_eq!(c1, c2);
        assert_ne!(c1, c3);
    }

    #[test]
    fn delete_cascades_idempotency_without_resurrection_and_preserves_events() {
        let dir = tempdir().unwrap();
        let store = MultilingualTokenizerStore::open(dir.path()).unwrap();
        let (p1, _) = store.create("t1", "u1", Some("idem-del"), sample_req("to-delete")).unwrap();

        store.delete("t1", "u1", &p1.id).unwrap();
        assert!(matches!(store.get("t1", &p1.id), Err(TokenizerError::NotFound(_))));
        assert!(store.list("t1").unwrap().is_empty());

        // Re-creating with the same idempotency key produces a brand-new profile (no resurrection).
        let (p2, is_new) =
            store.create("t1", "u1", Some("idem-del"), sample_req("recreated")).unwrap();
        assert!(is_new);
        assert_ne!(p1.id, p2.id);

        // Immutable CloudEvents ledger still retains create -> delete -> create.
        let events = store.list_events("t1").unwrap();
        assert_eq!(events.len(), 3);
        assert!(events.iter().all(|e| e.r#type == CLOUD_EVENT_TYPE));
        assert!(events.iter().all(|e| e.specversion == "1.0"));
    }
}
