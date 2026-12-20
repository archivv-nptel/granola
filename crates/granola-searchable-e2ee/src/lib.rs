//! Granola R24-F58: R08 Field-Level Searchable Encryption & E2EE Vault.
//!
//! Provides zero-plaintext-on-disk encrypted document indexing using real AES-256-GCM
//! (`ring::aead`) authenticated encryption combined with deterministic HMAC-SHA256
//! exact-token and character n-gram blind indexes for privacy-preserving search.

use std::collections::BTreeSet;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use heed::types::Str;
use heed::{CommitOrAbort, Database, Env, EnvOpenOptions, WithoutTls};
use hmac::{Hmac, Mac};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

const SCHEMA_VERSION: &str = "1";

#[derive(Debug, Error)]
pub enum SearchableE2eeError {
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("vault not found: {0}")]
    NotFound(String),
    #[error("version conflict: expected {expected}, actual {actual}")]
    VersionConflict { expected: u64, actual: u64 },
    #[error("cryptographic failure: {0}")]
    Crypto(String),
    #[error("storage error: {0}")]
    Storage(String),
    #[error("serialization error: {0}")]
    Serialization(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedFieldDocument {
    pub doc_id: String,
    pub field_name: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
    pub exact_blind_tokens: Vec<String>,
    pub ngram_blind_tokens: Vec<String>,
    pub key_version: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchableVaultRecord {
    pub id: String,
    pub tenant_id: String,
    pub name: String,
    pub key_version: u32,
    pub ngram_size: u8,
    pub compliance_profile: String,
    pub encrypted_docs: Vec<EncryptedFieldDocument>,
    pub version: u64,
    pub created_at: u64,
    pub updated_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateSearchableVaultRequest {
    pub name: String,
    pub ngram_size: u8,
    pub compliance_profile: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateSearchableVaultRequest {
    pub expected_version: u64,
    pub name: Option<String>,
    pub ngram_size: Option<u8>,
    pub compliance_profile: Option<String>,
    pub rotate_key_version: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndexEncryptedFieldRequest {
    pub doc_id: String,
    pub field_name: String,
    pub plaintext_value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlindSearchRequest {
    pub query_term: String,
    pub allow_partial_ngram: bool,
    pub decrypt_matches: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlindSearchHit {
    pub doc_id: String,
    pub field_name: String,
    pub match_mode: String,
    pub decrypted_value: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlindSearchResponse {
    pub vault_id: String,
    pub blind_query_token: String,
    pub degraded: bool,
    pub zero_plaintext_on_disk: bool,
    pub hits: Vec<BlindSearchHit>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudEventRecord {
    pub specversion: String,
    pub id: String,
    pub source: String,
    #[serde(rename = "type")]
    pub r#type: String,
    pub subject: String,
    pub time: u64,
    pub tenant_id: String,
    pub actor_id: String,
    pub data: serde_json::Value,
}

pub struct SearchableE2eeStore {
    env: Env<WithoutTls>,
    records: Database<'static, Str, Str>,
    idempotency: Database<'static, Str, Str>,
    events: Database<'static, Str, Str>,
    degraded: Database<'static, Str, Str>,
    meta: Database<'static, Str, Str>,
    rng: SystemRandom,
}

impl SearchableE2eeStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, SearchableE2eeError> {
        let dir = path.as_ref();
        std::fs::create_dir_all(dir)
            .map_err(|e| SearchableE2eeError::Storage(format!("mkdir {}: {e}", dir.display())))?;
        let env = unsafe {
            EnvOpenOptions::new()
                .read_txn_without_tls()
                .max_dbs(8)
                .map_size(64 * 1024 * 1024)
                .open(dir)
                .map_err(|e| SearchableE2eeError::Storage(format!("open lmdb: {e}")))?
        };
        let wtxn = env.write_txn().map_err(|e| SearchableE2eeError::Storage(e.to_string()))?;
        let CommitOrAbort::Commit((records, idempotency, events, degraded, meta)) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, heed::Error> {
                let records = dbo.create_database(wtxn, Some("r24_f58_vaults"))?;
                let idempotency = dbo.create_database(wtxn, Some("r24_f58_idempotency"))?;
                let events = dbo.create_database(wtxn, Some("r24_f58_events"))?;
                let degraded = dbo.create_database(wtxn, Some("r24_f58_degraded"))?;
                let meta: Database<'_, Str, Str> =
                    dbo.create_database(wtxn, Some("r24_f58_meta"))?;
                meta.put(wtxn, "schema_version", SCHEMA_VERSION)?;
                Ok(CommitOrAbort::<_, ()>::Commit((records, idempotency, events, degraded, meta)))
            })
            .map_err(|e| SearchableE2eeError::Storage(e.to_string()))?
        else {
            return Err(SearchableE2eeError::Storage(
                "failed to initialize LMDB databases".to_string(),
            ));
        };
        Ok(Self { env, records, idempotency, events, degraded, meta, rng: SystemRandom::new() })
    }

    pub fn schema_version(&self) -> Result<String, SearchableE2eeError> {
        let rtxn = self.env.read_txn().map_err(|e| SearchableE2eeError::Storage(e.to_string()))?;
        Ok(self
            .meta
            .get(&rtxn, "schema_version")
            .map_err(|e| SearchableE2eeError::Storage(e.to_string()))?
            .unwrap_or("0")
            .to_string())
    }

    pub fn create(
        &self,
        tenant_id: &str,
        actor_id: &str,
        idempotency_key: Option<&str>,
        req: CreateSearchableVaultRequest,
    ) -> Result<SearchableVaultRecord, SearchableE2eeError> {
        validate_tenant(tenant_id)?;
        if req.name.trim().is_empty() {
            return Err(SearchableE2eeError::InvalidInput("name must not be empty".to_string()));
        }
        if !(2..=5).contains(&req.ngram_size) {
            return Err(SearchableE2eeError::InvalidInput(
                "ngram_size must be between 2 and 5".to_string(),
            ));
        }
        let profile = req.compliance_profile.trim();
        if profile.is_empty() {
            return Err(SearchableE2eeError::InvalidInput(
                "compliance_profile must not be empty".to_string(),
            ));
        }

        let mut wtxn =
            self.env.write_txn().map_err(|e| SearchableE2eeError::Storage(e.to_string()))?;
        if let Some(idem) = idempotency_key.filter(|k| !k.trim().is_empty()) {
            let ikey = format!("{tenant_id}::{idem}");
            if let Some(existing_id) = self
                .idempotency
                .get(&wtxn, &ikey)
                .map_err(|e| SearchableE2eeError::Storage(e.to_string()))?
            {
                let rkey = record_key(tenant_id, existing_id);
                if let Some(raw) = self
                    .records
                    .get(&wtxn, &rkey)
                    .map_err(|e| SearchableE2eeError::Storage(e.to_string()))?
                {
                    let rec: SearchableVaultRecord = serde_json::from_str(raw)
                        .map_err(|e| SearchableE2eeError::Serialization(e.to_string()))?;
                    return Ok(rec);
                }
            }
        }

        let now = now_epoch_secs();
        let id = Uuid::new_v4().to_string();
        let rec = SearchableVaultRecord {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            name: req.name.trim().to_string(),
            key_version: 1,
            ngram_size: req.ngram_size,
            compliance_profile: profile.to_string(),
            encrypted_docs: Vec::new(),
            version: 1,
            created_at: now,
            updated_at: now,
        };
        let encoded = serde_json::to_string(&rec)
            .map_err(|e| SearchableE2eeError::Serialization(e.to_string()))?;
        self.records
            .put(&mut wtxn, &record_key(tenant_id, &id), &encoded)
            .map_err(|e| SearchableE2eeError::Storage(e.to_string()))?;
        if let Some(idem) = idempotency_key.filter(|k| !k.trim().is_empty()) {
            self.idempotency
                .put(&mut wtxn, &format!("{tenant_id}::{idem}"), &id)
                .map_err(|e| SearchableE2eeError::Storage(e.to_string()))?;
        }
        self.record_event(
            &mut wtxn,
            tenant_id,
            actor_id,
            "granola.r24_f58.vault.created",
            &id,
            serde_json::json!({ "name": rec.name, "compliance_profile": rec.compliance_profile }),
        )?;
        wtxn.commit().map_err(|e| SearchableE2eeError::Storage(e.to_string()))?;
        Ok(rec)
    }

    pub fn get(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<SearchableVaultRecord, SearchableE2eeError> {
        validate_tenant(tenant_id)?;
        let rtxn = self.env.read_txn().map_err(|e| SearchableE2eeError::Storage(e.to_string()))?;
        let raw = self
            .records
            .get(&rtxn, &record_key(tenant_id, id))
            .map_err(|e| SearchableE2eeError::Storage(e.to_string()))?
            .ok_or_else(|| SearchableE2eeError::NotFound(id.to_string()))?;
        serde_json::from_str(raw).map_err(|e| SearchableE2eeError::Serialization(e.to_string()))
    }

    pub fn list(&self, tenant_id: &str) -> Result<Vec<SearchableVaultRecord>, SearchableE2eeError> {
        validate_tenant(tenant_id)?;
        let rtxn = self.env.read_txn().map_err(|e| SearchableE2eeError::Storage(e.to_string()))?;
        let prefix = format!("{tenant_id}::");
        let mut out = Vec::new();
        for item in self
            .records
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| SearchableE2eeError::Storage(e.to_string()))?
        {
            let (_, val) = item.map_err(|e| SearchableE2eeError::Storage(e.to_string()))?;
            let rec: SearchableVaultRecord = serde_json::from_str(val)
                .map_err(|e| SearchableE2eeError::Serialization(e.to_string()))?;
            out.push(rec);
        }
        out.sort_by(|a, b| a.created_at.cmp(&b.created_at).then_with(|| a.id.cmp(&b.id)));
        Ok(out)
    }

    pub fn update(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        req: UpdateSearchableVaultRequest,
    ) -> Result<SearchableVaultRecord, SearchableE2eeError> {
        validate_tenant(tenant_id)?;
        let mut wtxn =
            self.env.write_txn().map_err(|e| SearchableE2eeError::Storage(e.to_string()))?;
        let rkey = record_key(tenant_id, id);
        let raw = self
            .records
            .get(&wtxn, &rkey)
            .map_err(|e| SearchableE2eeError::Storage(e.to_string()))?
            .ok_or_else(|| SearchableE2eeError::NotFound(id.to_string()))?;
        let mut rec: SearchableVaultRecord = serde_json::from_str(raw)
            .map_err(|e| SearchableE2eeError::Serialization(e.to_string()))?;
        if rec.version != req.expected_version {
            return Err(SearchableE2eeError::VersionConflict {
                expected: req.expected_version,
                actual: rec.version,
            });
        }
        if let Some(name) = req.name {
            if name.trim().is_empty() {
                return Err(SearchableE2eeError::InvalidInput(
                    "name must not be empty".to_string(),
                ));
            }
            rec.name = name.trim().to_string();
        }
        if let Some(n) = req.ngram_size {
            if !(2..=5).contains(&n) {
                return Err(SearchableE2eeError::InvalidInput(
                    "ngram_size must be between 2 and 5".to_string(),
                ));
            }
            rec.ngram_size = n;
        }
        if let Some(profile) = req.compliance_profile {
            if profile.trim().is_empty() {
                return Err(SearchableE2eeError::InvalidInput(
                    "compliance_profile must not be empty".to_string(),
                ));
            }
            rec.compliance_profile = profile.trim().to_string();
        }
        if req.rotate_key_version == Some(true) {
            rec.key_version = rec.key_version.saturating_add(1);
        }
        rec.version = rec.version.saturating_add(1);
        rec.updated_at = now_epoch_secs();
        let encoded = serde_json::to_string(&rec)
            .map_err(|e| SearchableE2eeError::Serialization(e.to_string()))?;
        self.records
            .put(&mut wtxn, &rkey, &encoded)
            .map_err(|e| SearchableE2eeError::Storage(e.to_string()))?;
        self.record_event(
            &mut wtxn,
            tenant_id,
            actor_id,
            "granola.r24_f58.vault.updated",
            id,
            serde_json::json!({ "version": rec.version, "key_version": rec.key_version }),
        )?;
        wtxn.commit().map_err(|e| SearchableE2eeError::Storage(e.to_string()))?;
        Ok(rec)
    }

    pub fn delete(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
    ) -> Result<(), SearchableE2eeError> {
        validate_tenant(tenant_id)?;
        let mut wtxn =
            self.env.write_txn().map_err(|e| SearchableE2eeError::Storage(e.to_string()))?;
        let rkey = record_key(tenant_id, id);
        let existed = self
            .records
            .delete(&mut wtxn, &rkey)
            .map_err(|e| SearchableE2eeError::Storage(e.to_string()))?;
        if !existed {
            return Err(SearchableE2eeError::NotFound(id.to_string()));
        }
        // Cascading cleanup of any idempotency keys pointing to this deleted vault so it cannot resurrect
        let prefix = format!("{tenant_id}::");
        let stale_keys: Vec<String> = self
            .idempotency
            .prefix_iter(&wtxn, &prefix)
            .map_err(|e| SearchableE2eeError::Storage(e.to_string()))?
            .filter_map(|res| res.ok())
            .filter(|(_, val)| *val == id)
            .map(|(k, _)| k.to_string())
            .collect();
        for k in stale_keys {
            let _ = self.idempotency.delete(&mut wtxn, &k);
        }
        self.record_event(
            &mut wtxn,
            tenant_id,
            actor_id,
            "granola.r24_f58.vault.deleted",
            id,
            serde_json::json!({ "deleted": true }),
        )?;
        wtxn.commit().map_err(|e| SearchableE2eeError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn set_degraded_mode(
        &self,
        tenant_id: &str,
        actor_id: &str,
        degraded: bool,
    ) -> Result<bool, SearchableE2eeError> {
        validate_tenant(tenant_id)?;
        let mut wtxn =
            self.env.write_txn().map_err(|e| SearchableE2eeError::Storage(e.to_string()))?;
        if degraded {
            self.degraded
                .put(&mut wtxn, tenant_id, "1")
                .map_err(|e| SearchableE2eeError::Storage(e.to_string()))?;
        } else {
            let _ = self.degraded.delete(&mut wtxn, tenant_id);
        }
        self.record_event(
            &mut wtxn,
            tenant_id,
            actor_id,
            "granola.r24_f58.degraded_mode.updated",
            tenant_id,
            serde_json::json!({ "degraded": degraded }),
        )?;
        wtxn.commit().map_err(|e| SearchableE2eeError::Storage(e.to_string()))?;
        Ok(degraded)
    }

    pub fn is_degraded(&self, tenant_id: &str) -> Result<bool, SearchableE2eeError> {
        validate_tenant(tenant_id)?;
        let rtxn = self.env.read_txn().map_err(|e| SearchableE2eeError::Storage(e.to_string()))?;
        Ok(self
            .degraded
            .get(&rtxn, tenant_id)
            .map_err(|e| SearchableE2eeError::Storage(e.to_string()))?
            .is_some())
    }

    pub fn list_events(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<CloudEventRecord>, SearchableE2eeError> {
        validate_tenant(tenant_id)?;
        let rtxn = self.env.read_txn().map_err(|e| SearchableE2eeError::Storage(e.to_string()))?;
        let prefix = format!("{tenant_id}::");
        let mut out = Vec::new();
        for item in self
            .events
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| SearchableE2eeError::Storage(e.to_string()))?
        {
            let (_, val) = item.map_err(|e| SearchableE2eeError::Storage(e.to_string()))?;
            let ev: CloudEventRecord = serde_json::from_str(val)
                .map_err(|e| SearchableE2eeError::Serialization(e.to_string()))?;
            out.push(ev);
        }
        Ok(out)
    }

    /// Encrypts `plaintext_value` using AES-256-GCM with a freshly generated 96-bit nonce and
    /// derives deterministic HMAC-SHA256 exact & n-gram blind indexes. Zero plaintext is persisted.
    pub fn index_encrypted_field(
        &self,
        tenant_id: &str,
        actor_id: &str,
        vault_id: &str,
        master_secret: &[u8],
        req: IndexEncryptedFieldRequest,
    ) -> Result<SearchableVaultRecord, SearchableE2eeError> {
        validate_tenant(tenant_id)?;
        validate_secret(master_secret)?;
        if req.doc_id.trim().is_empty()
            || req.field_name.trim().is_empty()
            || req.plaintext_value.trim().is_empty()
        {
            return Err(SearchableE2eeError::InvalidInput(
                "doc_id, field_name, and plaintext_value must not be empty".to_string(),
            ));
        }

        let mut wtxn =
            self.env.write_txn().map_err(|e| SearchableE2eeError::Storage(e.to_string()))?;
        let rkey = record_key(tenant_id, vault_id);
        let raw = self
            .records
            .get(&wtxn, &rkey)
            .map_err(|e| SearchableE2eeError::Storage(e.to_string()))?
            .ok_or_else(|| SearchableE2eeError::NotFound(vault_id.to_string()))?;
        let mut rec: SearchableVaultRecord = serde_json::from_str(raw)
            .map_err(|e| SearchableE2eeError::Serialization(e.to_string()))?;

        let enc_key = derive_subkey(master_secret, tenant_id, vault_id, rec.key_version, "aead");
        let blind_key = derive_subkey(master_secret, tenant_id, vault_id, rec.key_version, "blind");

        let mut nonce_bytes = [0u8; 12];
        self.rng
            .fill(&mut nonce_bytes)
            .map_err(|_| SearchableE2eeError::Crypto("failed to generate nonce".to_string()))?;
        let aad_str =
            format!("{tenant_id}:{vault_id}:{}:{}", req.doc_id.trim(), req.field_name.trim());
        let unbound = UnboundKey::new(&AES_256_GCM, &enc_key)
            .map_err(|_| SearchableE2eeError::Crypto("invalid AES-256-GCM key".to_string()))?;
        let key = LessSafeKey::new(unbound);
        let mut in_out = req.plaintext_value.as_bytes().to_vec();
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(aad_str.as_bytes()),
            &mut in_out,
        )
        .map_err(|_| SearchableE2eeError::Crypto("AES-256-GCM encryption failed".to_string()))?;

        let exact_blind_tokens = compute_exact_blind_tokens(&blind_key, &req.plaintext_value)?;
        let ngram_blind_tokens =
            compute_ngram_blind_tokens(&blind_key, &req.plaintext_value, rec.ngram_size as usize)?;

        let doc = EncryptedFieldDocument {
            doc_id: req.doc_id.trim().to_string(),
            field_name: req.field_name.trim().to_string(),
            nonce_b64: BASE64.encode(nonce_bytes),
            ciphertext_b64: BASE64.encode(&in_out),
            exact_blind_tokens,
            ngram_blind_tokens,
            key_version: rec.key_version,
        };

        rec.encrypted_docs.retain(|d| !(d.doc_id == doc.doc_id && d.field_name == doc.field_name));
        rec.encrypted_docs.push(doc);
        rec.version = rec.version.saturating_add(1);
        rec.updated_at = now_epoch_secs();

        let encoded = serde_json::to_string(&rec)
            .map_err(|e| SearchableE2eeError::Serialization(e.to_string()))?;
        self.records
            .put(&mut wtxn, &rkey, &encoded)
            .map_err(|e| SearchableE2eeError::Storage(e.to_string()))?;
        self.record_event(
            &mut wtxn,
            tenant_id,
            actor_id,
            "granola.r24_f58.document.encrypted_indexed",
            vault_id,
            serde_json::json!({
                "doc_id": req.doc_id.trim(),
                "field_name": req.field_name.trim(),
                "key_version": rec.key_version,
            }),
        )?;
        wtxn.commit().map_err(|e| SearchableE2eeError::Storage(e.to_string()))?;
        Ok(rec)
    }

    /// Searches encrypted documents strictly by deterministic HMAC-SHA256 blind tokens
    /// (exact token or n-gram partial match) without ever decrypting non-matching records.
    pub fn blind_search(
        &self,
        tenant_id: &str,
        vault_id: &str,
        master_secret: &[u8],
        req: BlindSearchRequest,
    ) -> Result<BlindSearchResponse, SearchableE2eeError> {
        validate_tenant(tenant_id)?;
        validate_secret(master_secret)?;
        let query = req.query_term.trim().to_lowercase();
        if query.is_empty() {
            return Err(SearchableE2eeError::InvalidInput(
                "query_term must not be empty".to_string(),
            ));
        }

        let rec = self.get(tenant_id, vault_id)?;
        let degraded = self.is_degraded(tenant_id)?;
        let primary_blind_key =
            derive_subkey(master_secret, tenant_id, vault_id, rec.key_version, "blind");
        let blind_query_token = hmac_token(&primary_blind_key, &query)?;

        let mut hits = Vec::new();
        for doc in &rec.encrypted_docs {
            let doc_blind_key =
                derive_subkey(master_secret, tenant_id, vault_id, doc.key_version, "blind");
            let exact_tok = hmac_token(&doc_blind_key, &query)?;
            let mut match_mode: Option<&str> = None;

            if doc
                .exact_blind_tokens
                .iter()
                .any(|t| constant_time_eq(t.as_bytes(), exact_tok.as_bytes()))
            {
                match_mode = Some("exact_hmac_blind_index");
            } else if req.allow_partial_ngram && !degraded {
                let query_ngrams =
                    compute_ngram_blind_tokens(&doc_blind_key, &query, rec.ngram_size as usize)?;
                if !query_ngrams.is_empty()
                    && query_ngrams.iter().all(|qn| {
                        doc.ngram_blind_tokens
                            .iter()
                            .any(|dn| constant_time_eq(dn.as_bytes(), qn.as_bytes()))
                    })
                {
                    match_mode = Some("ngram_hmac_blind_index");
                }
            }

            if let Some(mode) = match_mode {
                let decrypted_value = if req.decrypt_matches {
                    let enc_key =
                        derive_subkey(master_secret, tenant_id, vault_id, doc.key_version, "aead");
                    Some(decrypt_doc(&enc_key, tenant_id, vault_id, doc)?)
                } else {
                    None
                };
                hits.push(BlindSearchHit {
                    doc_id: doc.doc_id.clone(),
                    field_name: doc.field_name.clone(),
                    match_mode: mode.to_string(),
                    decrypted_value,
                });
            }
        }
        hits.sort_by(|a, b| a.doc_id.cmp(&b.doc_id).then_with(|| a.field_name.cmp(&b.field_name)));

        Ok(BlindSearchResponse {
            vault_id: vault_id.to_string(),
            blind_query_token,
            degraded,
            zero_plaintext_on_disk: true,
            hits,
        })
    }

    fn record_event(
        &self,
        wtxn: &mut heed::RwTxn<'_>,
        tenant_id: &str,
        actor_id: &str,
        event_type: &str,
        subject: &str,
        data: serde_json::Value,
    ) -> Result<(), SearchableE2eeError> {
        let now = now_epoch_secs();
        let ev_id = Uuid::new_v4().to_string();
        let ev = CloudEventRecord {
            specversion: "1.0".to_string(),
            id: ev_id.clone(),
            source: "/granola/r24-f58/searchable-e2ee".to_string(),
            r#type: event_type.to_string(),
            subject: subject.to_string(),
            time: now,
            tenant_id: tenant_id.to_string(),
            actor_id: actor_id.to_string(),
            data,
        };
        let encoded = serde_json::to_string(&ev)
            .map_err(|e| SearchableE2eeError::Serialization(e.to_string()))?;
        let key = format!("{tenant_id}::{now:020}::{ev_id}");
        self.events
            .put(wtxn, &key, &encoded)
            .map_err(|e| SearchableE2eeError::Storage(e.to_string()))?;
        Ok(())
    }
}

fn decrypt_doc(
    enc_key: &[u8; 32],
    tenant_id: &str,
    vault_id: &str,
    doc: &EncryptedFieldDocument,
) -> Result<String, SearchableE2eeError> {
    let nonce_vec = BASE64
        .decode(&doc.nonce_b64)
        .map_err(|_| SearchableE2eeError::Crypto("invalid nonce base64".to_string()))?;
    let nonce_arr: [u8; 12] = nonce_vec
        .try_into()
        .map_err(|_| SearchableE2eeError::Crypto("invalid nonce length".to_string()))?;
    let mut ciphertext = BASE64
        .decode(&doc.ciphertext_b64)
        .map_err(|_| SearchableE2eeError::Crypto("invalid ciphertext base64".to_string()))?;
    let aad_str = format!("{tenant_id}:{vault_id}:{}:{}", doc.doc_id, doc.field_name);
    let unbound = UnboundKey::new(&AES_256_GCM, enc_key)
        .map_err(|_| SearchableE2eeError::Crypto("invalid AES-256-GCM key".to_string()))?;
    let key = LessSafeKey::new(unbound);
    let plain = key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce_arr),
            Aad::from(aad_str.as_bytes()),
            &mut ciphertext,
        )
        .map_err(|_| SearchableE2eeError::Crypto("AES-256-GCM decryption failed".to_string()))?;
    String::from_utf8(plain.to_vec()).map_err(|_| {
        SearchableE2eeError::Crypto("decrypted payload is not valid UTF-8".to_string())
    })
}

fn derive_subkey(
    master_secret: &[u8],
    tenant_id: &str,
    vault_id: &str,
    key_version: u32,
    purpose: &str,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"granola:r24-f58:subkey:v1:");
    hasher.update(purpose.as_bytes());
    hasher.update(b":");
    hasher.update(tenant_id.as_bytes());
    hasher.update(b":");
    hasher.update(vault_id.as_bytes());
    hasher.update(b":");
    hasher.update(key_version.to_be_bytes());
    hasher.update(b":");
    hasher.update(master_secret);
    hasher.finalize().into()
}

fn hmac_token(key: &[u8; 32], term: &str) -> Result<String, SearchableE2eeError> {
    let mut mac = HmacSha256::new_from_slice(key)
        .map_err(|_| SearchableE2eeError::Crypto("failed to initialize HMAC-SHA256".to_string()))?;
    mac.update(term.as_bytes());
    Ok(hex::encode(mac.finalize().into_bytes()))
}

fn compute_exact_blind_tokens(
    key: &[u8; 32],
    plaintext: &str,
) -> Result<Vec<String>, SearchableE2eeError> {
    let mut unique = BTreeSet::new();
    let lower = plaintext.trim().to_lowercase();
    if !lower.is_empty() {
        unique.insert(hmac_token(key, &lower)?);
    }
    for word in lower.split(|c: char| !c.is_alphanumeric()).filter(|w| !w.is_empty()) {
        unique.insert(hmac_token(key, word)?);
    }
    Ok(unique.into_iter().collect())
}

fn compute_ngram_blind_tokens(
    key: &[u8; 32],
    plaintext: &str,
    n: usize,
) -> Result<Vec<String>, SearchableE2eeError> {
    let mut unique = BTreeSet::new();
    let lower = plaintext.trim().to_lowercase();
    for word in lower.split(|c: char| !c.is_alphanumeric()).filter(|w| !w.is_empty()) {
        let chars: Vec<char> = word.chars().collect();
        if chars.len() < n {
            unique.insert(hmac_token(key, word)?);
        } else {
            for win in chars.windows(n) {
                let gram: String = win.iter().collect();
                unique.insert(hmac_token(key, &gram)?);
            }
        }
    }
    Ok(unique.into_iter().collect())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

fn validate_tenant(tenant_id: &str) -> Result<(), SearchableE2eeError> {
    if tenant_id.trim().is_empty() {
        return Err(SearchableE2eeError::InvalidInput("tenant_id must not be empty".to_string()));
    }
    Ok(())
}

fn validate_secret(secret: &[u8]) -> Result<(), SearchableE2eeError> {
    if secret.len() < 32 {
        return Err(SearchableE2eeError::Crypto(
            "master secret must be at least 32 bytes".to_string(),
        ));
    }
    Ok(())
}

fn record_key(tenant_id: &str, id: &str) -> String {
    format!("{tenant_id}::{id}")
}

fn now_epoch_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    const SECRET: &[u8] = b"granola-r24-f58-test-master-key-32-bytes-minimum!!";

    #[test]
    fn crud_and_lmdb_persistence_across_reopen() {
        let dir = tempdir().unwrap();
        let id = {
            let store = SearchableE2eeStore::open(dir.path()).unwrap();
            assert_eq!(store.schema_version().unwrap(), "1");
            let rec = store
                .create(
                    "tenant-a",
                    "actor-1",
                    Some("idem-1"),
                    CreateSearchableVaultRequest {
                        name: "HIPAA Patient Vault".to_string(),
                        ngram_size: 3,
                        compliance_profile: "HIPAA".to_string(),
                    },
                )
                .unwrap();
            // Idempotency replay returns identical record
            let replay = store
                .create(
                    "tenant-a",
                    "actor-1",
                    Some("idem-1"),
                    CreateSearchableVaultRequest {
                        name: "Ignored Duplicate".to_string(),
                        ngram_size: 3,
                        compliance_profile: "GDPR".to_string(),
                    },
                )
                .unwrap();
            assert_eq!(rec.id, replay.id);
            assert_eq!(store.list("tenant-a").unwrap().len(), 1);
            rec.id
        };
        let reopened = SearchableE2eeStore::open(dir.path()).unwrap();
        let loaded = reopened.get("tenant-a", &id).unwrap();
        assert_eq!(loaded.name, "HIPAA Patient Vault");
        assert_eq!(loaded.compliance_profile, "HIPAA");
    }

    #[test]
    fn encrypts_zero_plaintext_on_disk_and_supports_exact_and_ngram_blind_search() {
        let dir = tempdir().unwrap();
        let store = SearchableE2eeStore::open(dir.path()).unwrap();
        let vault = store
            .create(
                "tenant-med",
                "dr-1",
                None,
                CreateSearchableVaultRequest {
                    name: "PHI Records".to_string(),
                    ngram_size: 3,
                    compliance_profile: "HIPAA".to_string(),
                },
            )
            .unwrap();

        let sensitive = "Cardiomyopathy Diagnosis 994-221";
        let updated = store
            .index_encrypted_field(
                "tenant-med",
                "dr-1",
                &vault.id,
                SECRET,
                IndexEncryptedFieldRequest {
                    doc_id: "patient-42".to_string(),
                    field_name: "diagnosis".to_string(),
                    plaintext_value: sensitive.to_string(),
                },
            )
            .unwrap();

        // Verify zero plaintext exists in serialized LMDB record
        let serialized = serde_json::to_string(&updated).unwrap();
        assert!(!serialized.contains("Cardiomyopathy"));
        assert!(!serialized.contains("Diagnosis"));
        assert!(!serialized.contains("994-221"));

        // Exact blind search + AES-256-GCM decrypt
        let exact = store
            .blind_search(
                "tenant-med",
                &vault.id,
                SECRET,
                BlindSearchRequest {
                    query_term: "cardiomyopathy".to_string(),
                    allow_partial_ngram: false,
                    decrypt_matches: true,
                },
            )
            .unwrap();
        assert!(exact.zero_plaintext_on_disk);
        assert_eq!(exact.hits.len(), 1);
        assert_eq!(exact.hits[0].match_mode, "exact_hmac_blind_index");
        assert_eq!(exact.hits[0].decrypted_value.as_deref(), Some(sensitive));

        // Partial n-gram blind search ("myopath")
        let partial = store
            .blind_search(
                "tenant-med",
                &vault.id,
                SECRET,
                BlindSearchRequest {
                    query_term: "myopath".to_string(),
                    allow_partial_ngram: true,
                    decrypt_matches: false,
                },
            )
            .unwrap();
        assert_eq!(partial.hits.len(), 1);
        assert_eq!(partial.hits[0].match_mode, "ngram_hmac_blind_index");
        assert!(partial.hits[0].decrypted_value.is_none());
    }

    #[test]
    fn enforces_cross_tenant_idor_optimistic_lock_and_key_rotation() {
        let dir = tempdir().unwrap();
        let store = SearchableE2eeStore::open(dir.path()).unwrap();
        let vault = store
            .create(
                "tenant-a",
                "actor-a",
                None,
                CreateSearchableVaultRequest {
                    name: "Legal Vault".to_string(),
                    ngram_size: 3,
                    compliance_profile: "DPDP".to_string(),
                },
            )
            .unwrap();

        assert!(matches!(store.get("tenant-b", &vault.id), Err(SearchableE2eeError::NotFound(_))));

        let conflict = store.update(
            "tenant-a",
            "actor-a",
            &vault.id,
            UpdateSearchableVaultRequest {
                expected_version: 99,
                name: Some("Stale".to_string()),
                ngram_size: None,
                compliance_profile: None,
                rotate_key_version: None,
            },
        );
        assert!(matches!(conflict, Err(SearchableE2eeError::VersionConflict { .. })));

        let rotated = store
            .update(
                "tenant-a",
                "actor-a",
                &vault.id,
                UpdateSearchableVaultRequest {
                    expected_version: 1,
                    name: Some("Legal Vault v2".to_string()),
                    ngram_size: Some(4),
                    compliance_profile: None,
                    rotate_key_version: Some(true),
                },
            )
            .unwrap();
        assert_eq!(rotated.version, 2);
        assert_eq!(rotated.key_version, 2);
        assert_eq!(rotated.ngram_size, 4);
    }

    #[test]
    fn degraded_mode_disables_ngram_scan_and_delete_preserves_events() {
        let dir = tempdir().unwrap();
        let store = SearchableE2eeStore::open(dir.path()).unwrap();
        let vault = store
            .create(
                "tenant-a",
                "actor-a",
                Some("idem-del"),
                CreateSearchableVaultRequest {
                    name: "Vault".to_string(),
                    ngram_size: 3,
                    compliance_profile: "GDPR".to_string(),
                },
            )
            .unwrap();
        store
            .index_encrypted_field(
                "tenant-a",
                "actor-a",
                &vault.id,
                SECRET,
                IndexEncryptedFieldRequest {
                    doc_id: "d1".to_string(),
                    field_name: "notes".to_string(),
                    plaintext_value: "confidential settlement".to_string(),
                },
            )
            .unwrap();

        assert!(store.set_degraded_mode("tenant-a", "actor-a", true).unwrap());
        let res = store
            .blind_search(
                "tenant-a",
                &vault.id,
                SECRET,
                BlindSearchRequest {
                    query_term: "settle".to_string(),
                    allow_partial_ngram: true,
                    decrypt_matches: false,
                },
            )
            .unwrap();
        assert!(res.degraded);
        assert!(res.hits.is_empty());

        store.delete("tenant-a", "actor-a", &vault.id).unwrap();
        assert!(matches!(store.get("tenant-a", &vault.id), Err(SearchableE2eeError::NotFound(_))));
        // CloudEvents survive deletion
        let events = store.list_events("tenant-a").unwrap();
        assert!(events.iter().any(|e| e.r#type == "granola.r24_f58.vault.deleted"));
    }

    #[test]
    fn rejects_weak_secret_and_invalid_ngram_size() {
        let dir = tempdir().unwrap();
        let store = SearchableE2eeStore::open(dir.path()).unwrap();
        assert!(matches!(
            store.create(
                "tenant-a",
                "actor-a",
                None,
                CreateSearchableVaultRequest {
                    name: "Bad".to_string(),
                    ngram_size: 1,
                    compliance_profile: "HIPAA".to_string(),
                },
            ),
            Err(SearchableE2eeError::InvalidInput(_))
        ));
        let vault = store
            .create(
                "tenant-a",
                "actor-a",
                None,
                CreateSearchableVaultRequest {
                    name: "Good".to_string(),
                    ngram_size: 3,
                    compliance_profile: "HIPAA".to_string(),
                },
            )
            .unwrap();
        assert!(matches!(
            store.index_encrypted_field(
                "tenant-a",
                "actor-a",
                &vault.id,
                b"too-short",
                IndexEncryptedFieldRequest {
                    doc_id: "d1".to_string(),
                    field_name: "f".to_string(),
                    plaintext_value: "secret".to_string(),
                },
            ),
            Err(SearchableE2eeError::Crypto(_))
        ));
    }
}
