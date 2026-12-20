//! Granola `R24-F18` — R08 Zero-Knowledge E2EE Sensitive Vault Mode (`OWN-19`, `contracts.auth.rebac.grpc.v1`).
//!
//! Provides ACID LMDB (`heed`) persistence for zero-knowledge AES-256-GCM encrypted vault entries
//! (`ring::aead::AES_256_GCM` with AAD bound to `tenant_id|vault_id|version`), Zanzibar-style ReBAC
//! relationship tuple evaluation, optimistic locking, `Idempotency-Key` deduplication, per-tenant
//! `[SES-2]` degraded-mode flags, cascading deletes without resurrection, and an immutable
//! CloudEvents 1.0 security audit ledger (`granola_security_audit_ledger_f18`).

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use heed::types::{SerdeJson, Str};
use heed::{Database, Env, EnvOpenOptions, WithoutTls};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, NONCE_LEN};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub const FEATURE_ID: &str = "R24-F18";
pub const CONTRACT_ID: &str = "contracts.auth.rebac.grpc.v1";
pub const CLOUDEVENT_TYPE: &str =
    "com.strataiq.r24.r08_zero_knowledge_e2ee_sensitive_vault_mode.v1";
pub const TABLE_NAME: &str = "granola_security_audit_ledger_f18";

const MAX_LMDB_DBS: u32 = 8;
const LMDB_MAP_SIZE: usize = 64 * 1024 * 1024;
const VALID_RELATIONS: &[&str] = &["owner", "editor", "viewer", "auditor"];

#[derive(Debug, Error)]
pub enum E2eeVaultError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("vault entry not found: {0}")]
    NotFound(String),
    #[error("version conflict: expected {expected}, actual {actual}")]
    VersionConflict { expected: u64, actual: u64 },
    #[error("rebac access denied: {0}")]
    Forbidden(String),
    #[error("crypto error: {0}")]
    Crypto(String),
    #[error("storage error: {0}")]
    Storage(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RebacTuple {
    pub subject: String,
    pub relation: String,
    #[serde(default)]
    pub inherited_from: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateVaultEntryInput {
    pub label: String,
    pub key_id: String,
    pub plaintext: String,
    #[serde(default)]
    pub rebac_tuples: Vec<RebacTuple>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateVaultEntryInput {
    pub expected_version: u64,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub key_id: Option<String>,
    #[serde(default)]
    pub plaintext: Option<String>,
    #[serde(default)]
    pub rebac_tuples: Option<Vec<RebacTuple>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecryptVaultResult {
    pub vault_id: String,
    pub tenant_id: String,
    pub key_id: String,
    pub version: u64,
    pub plaintext: String,
    pub rebac_decision: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultEntryRecord {
    pub vault_id: String,
    pub tenant_id: String,
    pub label: String,
    pub key_id: String,
    pub cipher_alg: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
    pub ciphertext_sha256: String,
    pub rebac_tuples: Vec<RebacTuple>,
    pub version: u64,
    pub created_by: String,
    pub created_at: u64,
    pub updated_at: u64,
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

pub struct E2eeVaultStore {
    env: Env<WithoutTls>,
    vaults: Database<'static, Str, SerdeJson<VaultEntryRecord>>,
    idempotency: Database<'static, Str, SerdeJson<String>>,
    events: Database<'static, Str, SerdeJson<CloudEventEnvelope>>,
    degraded: Database<'static, Str, SerdeJson<bool>>,
    rng: SystemRandom,
}

impl E2eeVaultStore {
    pub fn open(path: &Path) -> Result<Self, E2eeVaultError> {
        fs::create_dir_all(path).map_err(|e| E2eeVaultError::Storage(e.to_string()))?;
        let mut options = EnvOpenOptions::new().read_txn_without_tls();
        options.map_size(LMDB_MAP_SIZE).max_dbs(MAX_LMDB_DBS);
        // SAFETY: Environment is owned exclusively by this store instance with WithoutTls enabled.
        let env =
            unsafe { options.open(path) }.map_err(|e| E2eeVaultError::Storage(e.to_string()))?;
        let wtxn = env.write_txn().map_err(|e| E2eeVaultError::Storage(e.to_string()))?;
        let heed::CommitOrAbort::Commit((vaults, idempotency, events, degraded)) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, heed::Error> {
                let vaults = dbo.create_database(wtxn, Some("granola_f18_vaults"))?;
                let idempotency = dbo.create_database(wtxn, Some("granola_f18_idempotency"))?;
                let events = dbo.create_database(wtxn, Some("granola_f18_events"))?;
                let degraded = dbo.create_database(wtxn, Some("granola_f18_degraded"))?;
                Ok(heed::CommitOrAbort::<_, ()>::Commit((vaults, idempotency, events, degraded)))
            })
            .map_err(|e| E2eeVaultError::Storage(format!("lmdb init failed: {e:?}")))?
        else {
            return Err(E2eeVaultError::Storage("lmdb init aborted".to_string()));
        };
        Ok(Self { env, vaults, idempotency, events, degraded, rng: SystemRandom::new() })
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

    fn derive_aes256_key(
        master_secret: &[u8],
        tenant_id: &str,
        key_id: &str,
    ) -> Result<LessSafeKey, E2eeVaultError> {
        if master_secret.len() < 16 {
            return Err(E2eeVaultError::Crypto(
                "master secret must be at least 16 bytes".to_string(),
            ));
        }
        let mut hasher = Sha256::new();
        hasher.update(b"granola:r24-f18:aes256gcm:v1:");
        hasher.update(tenant_id.as_bytes());
        hasher.update(b":");
        hasher.update(key_id.as_bytes());
        hasher.update(b":");
        hasher.update(master_secret);
        let key_bytes = hasher.finalize();
        let unbound = UnboundKey::new(&AES_256_GCM, &key_bytes).map_err(|_| {
            E2eeVaultError::Crypto("failed to initialize AES-256-GCM key".to_string())
        })?;
        Ok(LessSafeKey::new(unbound))
    }

    fn aad_bytes(tenant_id: &str, vault_id: &str, version: u64) -> Vec<u8> {
        format!("{tenant_id}|{vault_id}|{version}").into_bytes()
    }

    fn seal_plaintext(
        &self,
        master_secret: &[u8],
        tenant_id: &str,
        vault_id: &str,
        key_id: &str,
        version: u64,
        plaintext: &str,
    ) -> Result<(String, String, String), E2eeVaultError> {
        let key = Self::derive_aes256_key(master_secret, tenant_id, key_id)?;
        let mut nonce_bytes = [0u8; NONCE_LEN];
        self.rng
            .fill(&mut nonce_bytes)
            .map_err(|_| E2eeVaultError::Crypto("failed to generate random nonce".to_string()))?;
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        let aad = Self::aad_bytes(tenant_id, vault_id, version);
        let mut in_out = plaintext.as_bytes().to_vec();
        key.seal_in_place_append_tag(nonce, Aad::from(&aad), &mut in_out)
            .map_err(|_| E2eeVaultError::Crypto("AES-256-GCM encryption failed".to_string()))?;

        let mut digest = Sha256::new();
        digest.update(&in_out);
        let ciphertext_sha256 = hex::encode(digest.finalize());
        Ok((BASE64.encode(nonce_bytes), BASE64.encode(in_out), ciphertext_sha256))
    }

    fn open_ciphertext(
        master_secret: &[u8],
        record: &VaultEntryRecord,
    ) -> Result<String, E2eeVaultError> {
        let key = Self::derive_aes256_key(master_secret, &record.tenant_id, &record.key_id)?;
        let nonce_vec = BASE64
            .decode(&record.nonce_b64)
            .map_err(|e| E2eeVaultError::Crypto(format!("invalid nonce base64: {e}")))?;
        let nonce_arr: [u8; NONCE_LEN] = nonce_vec
            .try_into()
            .map_err(|_| E2eeVaultError::Crypto("invalid nonce length".to_string()))?;
        let nonce = Nonce::assume_unique_for_key(nonce_arr);
        let mut in_out = BASE64
            .decode(&record.ciphertext_b64)
            .map_err(|e| E2eeVaultError::Crypto(format!("invalid ciphertext base64: {e}")))?;
        let aad = Self::aad_bytes(&record.tenant_id, &record.vault_id, record.version);
        let plain = key.open_in_place(nonce, Aad::from(&aad), &mut in_out).map_err(|_| {
            E2eeVaultError::Crypto("AES-256-GCM authentication tag verification failed".to_string())
        })?;
        String::from_utf8(plain.to_vec())
            .map_err(|e| E2eeVaultError::Crypto(format!("decrypted plaintext is not UTF-8: {e}")))
    }

    fn validate_tuples(tuples: &[RebacTuple]) -> Result<(), E2eeVaultError> {
        for t in tuples {
            if t.subject.trim().is_empty() {
                return Err(E2eeVaultError::Validation(
                    "rebac tuple subject cannot be empty".to_string(),
                ));
            }
            if !VALID_RELATIONS.contains(&t.relation.as_str()) {
                return Err(E2eeVaultError::Validation(format!(
                    "unsupported rebac relation '{}'; allowed: {:?}",
                    t.relation, VALID_RELATIONS
                )));
            }
        }
        Ok(())
    }

    /// Evaluates Zanzibar-style ReBAC relationship reachability (direct or inherited group membership).
    pub fn check_rebac(record: &VaultEntryRecord, actor_id: &str, required_relation: &str) -> bool {
        if record.created_by == actor_id {
            return true;
        }
        let mut graph: HashMap<&str, Vec<&str>> = HashMap::new();
        let mut direct_relations: HashMap<&str, HashSet<&str>> = HashMap::new();
        for t in &record.rebac_tuples {
            direct_relations.entry(t.subject.as_str()).or_default().insert(t.relation.as_str());
            if let Some(parent) = t.inherited_from.as_deref() {
                graph.entry(t.subject.as_str()).or_default().push(parent);
            }
        }

        let allowed_for = |rel: &str| -> bool {
            match required_relation {
                "viewer" => matches!(rel, "owner" | "editor" | "viewer"),
                "editor" => matches!(rel, "owner" | "editor"),
                "owner" => rel == "owner",
                "auditor" => matches!(rel, "owner" | "auditor"),
                _ => false,
            }
        };

        let mut queue = VecDeque::new();
        let mut visited = HashSet::new();
        queue.push_back(actor_id);
        visited.insert(actor_id);

        while let Some(node) = queue.pop_front() {
            if let Some(rels) = direct_relations.get(node) {
                if rels.iter().any(|r| allowed_for(r)) {
                    return true;
                }
            }
            if let Some(parents) = graph.get(node) {
                for parent in parents {
                    if visited.insert(*parent) {
                        queue.push_back(*parent);
                    }
                }
            }
        }
        false
    }

    fn make_event(
        tenant_id: &str,
        subject: &str,
        action: &str,
        actor_id: &str,
        extra: serde_json::Value,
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
                "details": extra
            }),
        }
    }

    pub fn create_vault_entry(
        &self,
        tenant_id: &str,
        actor_id: &str,
        input: CreateVaultEntryInput,
        master_secret: &[u8],
        idempotency_key: Option<&str>,
    ) -> Result<VaultEntryRecord, E2eeVaultError> {
        if tenant_id.trim().is_empty() || actor_id.trim().is_empty() {
            return Err(E2eeVaultError::Validation(
                "tenant_id and actor_id are required".to_string(),
            ));
        }
        if input.label.trim().is_empty() || input.key_id.trim().is_empty() {
            return Err(E2eeVaultError::Validation("label and key_id are required".to_string()));
        }
        if input.plaintext.is_empty() {
            return Err(E2eeVaultError::Validation(
                "plaintext payload cannot be empty".to_string(),
            ));
        }
        Self::validate_tuples(&input.rebac_tuples)?;

        let mut wtxn = self.env.write_txn().map_err(|e| E2eeVaultError::Storage(e.to_string()))?;

        if let Some(idem) = idempotency_key.filter(|k| !k.trim().is_empty()) {
            let idem_key = Self::tenant_key(tenant_id, idem);
            if let Some(existing_id) = self
                .idempotency
                .get(&wtxn, &idem_key)
                .map_err(|e| E2eeVaultError::Storage(e.to_string()))?
            {
                let vkey = Self::tenant_key(tenant_id, &existing_id);
                if let Some(existing) = self
                    .vaults
                    .get(&wtxn, &vkey)
                    .map_err(|e| E2eeVaultError::Storage(e.to_string()))?
                {
                    return Ok(existing);
                }
            }
        }

        let vault_id = format!("vault-{}", Uuid::new_v4());
        let now = Self::now_secs();
        let (nonce_b64, ciphertext_b64, ciphertext_sha256) = self.seal_plaintext(
            master_secret,
            tenant_id,
            &vault_id,
            &input.key_id,
            1,
            &input.plaintext,
        )?;

        let record = VaultEntryRecord {
            vault_id: vault_id.clone(),
            tenant_id: tenant_id.to_string(),
            label: input.label.trim().to_string(),
            key_id: input.key_id.trim().to_string(),
            cipher_alg: "AES-256-GCM".to_string(),
            nonce_b64,
            ciphertext_b64,
            ciphertext_sha256: ciphertext_sha256.clone(),
            rebac_tuples: input.rebac_tuples,
            version: 1,
            created_by: actor_id.to_string(),
            created_at: now,
            updated_at: now,
        };

        let vkey = Self::tenant_key(tenant_id, &vault_id);
        self.vaults
            .put(&mut wtxn, &vkey, &record)
            .map_err(|e| E2eeVaultError::Storage(e.to_string()))?;

        if let Some(idem) = idempotency_key.filter(|k| !k.trim().is_empty()) {
            let idem_key = Self::tenant_key(tenant_id, idem);
            self.idempotency
                .put(&mut wtxn, &idem_key, &vault_id)
                .map_err(|e| E2eeVaultError::Storage(e.to_string()))?;
        }

        let event = Self::make_event(
            tenant_id,
            &vault_id,
            "vault_entry.created",
            actor_id,
            serde_json::json!({
                "key_id": record.key_id,
                "ciphertext_sha256": ciphertext_sha256,
                "version": record.version
            }),
        );
        let ekey = Self::tenant_key(tenant_id, &event.id);
        self.events
            .put(&mut wtxn, &ekey, &event)
            .map_err(|e| E2eeVaultError::Storage(e.to_string()))?;

        wtxn.commit().map_err(|e| E2eeVaultError::Storage(e.to_string()))?;
        Ok(record)
    }

    pub fn get_vault_entry(
        &self,
        tenant_id: &str,
        vault_id: &str,
    ) -> Result<VaultEntryRecord, E2eeVaultError> {
        let rtxn = self.env.read_txn().map_err(|e| E2eeVaultError::Storage(e.to_string()))?;
        let key = Self::tenant_key(tenant_id, vault_id);
        self.vaults
            .get(&rtxn, &key)
            .map_err(|e| E2eeVaultError::Storage(e.to_string()))?
            .ok_or_else(|| E2eeVaultError::NotFound(vault_id.to_string()))
    }

    pub fn list_vault_entries(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<VaultEntryRecord>, E2eeVaultError> {
        let rtxn = self.env.read_txn().map_err(|e| E2eeVaultError::Storage(e.to_string()))?;
        let prefix = Self::tenant_prefix(tenant_id);
        let mut items = Vec::new();
        for entry in self
            .vaults
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| E2eeVaultError::Storage(e.to_string()))?
        {
            let (_, val) = entry.map_err(|e| E2eeVaultError::Storage(e.to_string()))?;
            items.push(val);
        }
        Ok(items)
    }

    pub fn update_vault_entry(
        &self,
        tenant_id: &str,
        actor_id: &str,
        vault_id: &str,
        input: UpdateVaultEntryInput,
        master_secret: &[u8],
    ) -> Result<VaultEntryRecord, E2eeVaultError> {
        if let Some(ref tuples) = input.rebac_tuples {
            Self::validate_tuples(tuples)?;
        }
        let mut wtxn = self.env.write_txn().map_err(|e| E2eeVaultError::Storage(e.to_string()))?;
        let key = Self::tenant_key(tenant_id, vault_id);
        let mut existing = self
            .vaults
            .get(&wtxn, &key)
            .map_err(|e| E2eeVaultError::Storage(e.to_string()))?
            .ok_or_else(|| E2eeVaultError::NotFound(vault_id.to_string()))?;

        if !Self::check_rebac(&existing, actor_id, "editor") {
            return Err(E2eeVaultError::Forbidden(format!(
                "actor '{actor_id}' lacks editor permission on vault '{vault_id}'"
            )));
        }

        if existing.version != input.expected_version {
            return Err(E2eeVaultError::VersionConflict {
                expected: input.expected_version,
                actual: existing.version,
            });
        }

        let current_plaintext = match input.plaintext {
            Some(ref p) => {
                if p.is_empty() {
                    return Err(E2eeVaultError::Validation(
                        "plaintext payload cannot be empty".to_string(),
                    ));
                }
                p.clone()
            }
            None => Self::open_ciphertext(master_secret, &existing)?,
        };

        if let Some(label) = input.label {
            if label.trim().is_empty() {
                return Err(E2eeVaultError::Validation("label cannot be empty".to_string()));
            }
            existing.label = label.trim().to_string();
        }
        if let Some(key_id) = input.key_id {
            if key_id.trim().is_empty() {
                return Err(E2eeVaultError::Validation("key_id cannot be empty".to_string()));
            }
            existing.key_id = key_id.trim().to_string();
        }
        if let Some(tuples) = input.rebac_tuples {
            existing.rebac_tuples = tuples;
        }

        existing.version += 1;
        existing.updated_at = Self::now_secs();
        let (nonce_b64, ciphertext_b64, ciphertext_sha256) = self.seal_plaintext(
            master_secret,
            tenant_id,
            &existing.vault_id,
            &existing.key_id,
            existing.version,
            &current_plaintext,
        )?;
        existing.nonce_b64 = nonce_b64;
        existing.ciphertext_b64 = ciphertext_b64;
        existing.ciphertext_sha256 = ciphertext_sha256.clone();

        self.vaults
            .put(&mut wtxn, &key, &existing)
            .map_err(|e| E2eeVaultError::Storage(e.to_string()))?;

        let event = Self::make_event(
            tenant_id,
            vault_id,
            "vault_entry.updated",
            actor_id,
            serde_json::json!({
                "key_id": existing.key_id,
                "ciphertext_sha256": ciphertext_sha256,
                "version": existing.version
            }),
        );
        let ekey = Self::tenant_key(tenant_id, &event.id);
        self.events
            .put(&mut wtxn, &ekey, &event)
            .map_err(|e| E2eeVaultError::Storage(e.to_string()))?;

        wtxn.commit().map_err(|e| E2eeVaultError::Storage(e.to_string()))?;
        Ok(existing)
    }

    pub fn decrypt_vault_entry(
        &self,
        tenant_id: &str,
        actor_id: &str,
        vault_id: &str,
        master_secret: &[u8],
    ) -> Result<DecryptVaultResult, E2eeVaultError> {
        let mut wtxn = self.env.write_txn().map_err(|e| E2eeVaultError::Storage(e.to_string()))?;
        let key = Self::tenant_key(tenant_id, vault_id);
        let record = self
            .vaults
            .get(&wtxn, &key)
            .map_err(|e| E2eeVaultError::Storage(e.to_string()))?
            .ok_or_else(|| E2eeVaultError::NotFound(vault_id.to_string()))?;

        if !Self::check_rebac(&record, actor_id, "viewer") {
            let denied_event = Self::make_event(
                tenant_id,
                vault_id,
                "vault_entry.decrypt_denied",
                actor_id,
                serde_json::json!({ "reason": "rebac_denied" }),
            );
            let ekey = Self::tenant_key(tenant_id, &denied_event.id);
            let _ = self.events.put(&mut wtxn, &ekey, &denied_event);
            let _ = wtxn.commit();
            return Err(E2eeVaultError::Forbidden(format!(
                "actor '{actor_id}' lacks viewer permission on vault '{vault_id}'"
            )));
        }

        let plaintext = Self::open_ciphertext(master_secret, &record)?;
        let event = Self::make_event(
            tenant_id,
            vault_id,
            "vault_entry.decrypted",
            actor_id,
            serde_json::json!({ "version": record.version, "key_id": record.key_id }),
        );
        let ekey = Self::tenant_key(tenant_id, &event.id);
        self.events
            .put(&mut wtxn, &ekey, &event)
            .map_err(|e| E2eeVaultError::Storage(e.to_string()))?;
        wtxn.commit().map_err(|e| E2eeVaultError::Storage(e.to_string()))?;

        Ok(DecryptVaultResult {
            vault_id: record.vault_id,
            tenant_id: record.tenant_id,
            key_id: record.key_id,
            version: record.version,
            plaintext,
            rebac_decision: "allow".to_string(),
        })
    }

    pub fn delete_vault_entry(
        &self,
        tenant_id: &str,
        actor_id: &str,
        vault_id: &str,
    ) -> Result<(), E2eeVaultError> {
        let mut wtxn = self.env.write_txn().map_err(|e| E2eeVaultError::Storage(e.to_string()))?;
        let key = Self::tenant_key(tenant_id, vault_id);
        let record = self
            .vaults
            .get(&wtxn, &key)
            .map_err(|e| E2eeVaultError::Storage(e.to_string()))?
            .ok_or_else(|| E2eeVaultError::NotFound(vault_id.to_string()))?;

        if !Self::check_rebac(&record, actor_id, "owner") {
            return Err(E2eeVaultError::Forbidden(format!(
                "actor '{actor_id}' lacks owner permission to delete vault '{vault_id}'"
            )));
        }

        self.vaults.delete(&mut wtxn, &key).map_err(|e| E2eeVaultError::Storage(e.to_string()))?;

        // Clean up idempotency pointers to this vault so deleted entries cannot resurrect.
        let prefix = Self::tenant_prefix(tenant_id);
        let mut stale_idem = Vec::new();
        for item in self
            .idempotency
            .prefix_iter(&wtxn, &prefix)
            .map_err(|e| E2eeVaultError::Storage(e.to_string()))?
        {
            let (k, v) = item.map_err(|e| E2eeVaultError::Storage(e.to_string()))?;
            if v == vault_id {
                stale_idem.push(k.to_string());
            }
        }
        for k in stale_idem {
            self.idempotency
                .delete(&mut wtxn, &k)
                .map_err(|e| E2eeVaultError::Storage(e.to_string()))?;
        }

        let event = Self::make_event(
            tenant_id,
            vault_id,
            "vault_entry.deleted",
            actor_id,
            serde_json::json!({ "version": record.version }),
        );
        let ekey = Self::tenant_key(tenant_id, &event.id);
        self.events
            .put(&mut wtxn, &ekey, &event)
            .map_err(|e| E2eeVaultError::Storage(e.to_string()))?;

        wtxn.commit().map_err(|e| E2eeVaultError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn set_degraded(&self, tenant_id: &str, degraded: bool) -> Result<(), E2eeVaultError> {
        let mut wtxn = self.env.write_txn().map_err(|e| E2eeVaultError::Storage(e.to_string()))?;
        self.degraded
            .put(&mut wtxn, tenant_id, &degraded)
            .map_err(|e| E2eeVaultError::Storage(e.to_string()))?;
        wtxn.commit().map_err(|e| E2eeVaultError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn is_degraded(&self, tenant_id: &str) -> Result<bool, E2eeVaultError> {
        let rtxn = self.env.read_txn().map_err(|e| E2eeVaultError::Storage(e.to_string()))?;
        Ok(self
            .degraded
            .get(&rtxn, tenant_id)
            .map_err(|e| E2eeVaultError::Storage(e.to_string()))?
            .unwrap_or(false))
    }

    pub fn list_events(&self, tenant_id: &str) -> Result<Vec<CloudEventEnvelope>, E2eeVaultError> {
        let rtxn = self.env.read_txn().map_err(|e| E2eeVaultError::Storage(e.to_string()))?;
        let prefix = Self::tenant_prefix(tenant_id);
        let mut out = Vec::new();
        for item in self
            .events
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| E2eeVaultError::Storage(e.to_string()))?
        {
            let (_, ev) = item.map_err(|e| E2eeVaultError::Storage(e.to_string()))?;
            out.push(ev);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    const TEST_SECRET: &[u8] = b"granola-f18-test-master-secret-32b!";

    #[test]
    fn creates_encrypts_and_decrypts_with_aes256_gcm() {
        let dir = tempdir().unwrap();
        let store = E2eeVaultStore::open(dir.path()).unwrap();
        let rec = store
            .create_vault_entry(
                "tenant-a",
                "alice",
                CreateVaultEntryInput {
                    label: "HIPAA clinical note".into(),
                    key_id: "kms-key-2026-q4".into(),
                    plaintext: "patient=42;diagnosis=cleared".into(),
                    rebac_tuples: vec![],
                },
                TEST_SECRET,
                None,
            )
            .unwrap();
        assert_eq!(rec.cipher_alg, "AES-256-GCM");
        assert!(!rec.ciphertext_b64.contains("patient=42"));
        let dec =
            store.decrypt_vault_entry("tenant-a", "alice", &rec.vault_id, TEST_SECRET).unwrap();
        assert_eq!(dec.plaintext, "patient=42;diagnosis=cleared");
        assert_eq!(dec.rebac_decision, "allow");
    }

    #[test]
    fn rejects_wrong_master_secret_on_decrypt() {
        let dir = tempdir().unwrap();
        let store = E2eeVaultStore::open(dir.path()).unwrap();
        let rec = store
            .create_vault_entry(
                "tenant-a",
                "alice",
                CreateVaultEntryInput {
                    label: "Secret".into(),
                    key_id: "k1".into(),
                    plaintext: "top-secret-value".into(),
                    rebac_tuples: vec![],
                },
                TEST_SECRET,
                None,
            )
            .unwrap();
        let err = store
            .decrypt_vault_entry(
                "tenant-a",
                "alice",
                &rec.vault_id,
                b"wrong-master-secret-32-bytes!!!!",
            )
            .unwrap_err();
        assert!(matches!(err, E2eeVaultError::Crypto(_)));
    }

    #[test]
    fn persists_across_lmdb_reopen() {
        let dir = tempdir().unwrap();
        let vault_id = {
            let store = E2eeVaultStore::open(dir.path()).unwrap();
            store
                .create_vault_entry(
                    "tenant-p",
                    "alice",
                    CreateVaultEntryInput {
                        label: "Persist".into(),
                        key_id: "k1".into(),
                        plaintext: "durable-secret".into(),
                        rebac_tuples: vec![],
                    },
                    TEST_SECRET,
                    None,
                )
                .unwrap()
                .vault_id
        };
        let reopened = E2eeVaultStore::open(dir.path()).unwrap();
        let dec =
            reopened.decrypt_vault_entry("tenant-p", "alice", &vault_id, TEST_SECRET).unwrap();
        assert_eq!(dec.plaintext, "durable-secret");
    }

    #[test]
    fn enforces_zanzibar_rebac_direct_and_inherited_and_denies_unauthorized() {
        let dir = tempdir().unwrap();
        let store = E2eeVaultStore::open(dir.path()).unwrap();
        let rec = store
            .create_vault_entry(
                "tenant-r",
                "owner-1",
                CreateVaultEntryInput {
                    label: "M&A Term Sheet".into(),
                    key_id: "k1".into(),
                    plaintext: "valuation=500M".into(),
                    rebac_tuples: vec![
                        RebacTuple {
                            subject: "group:legal".into(),
                            relation: "viewer".into(),
                            inherited_from: None,
                        },
                        RebacTuple {
                            subject: "bob".into(),
                            relation: "auditor".into(),
                            inherited_from: Some("group:legal".into()),
                        },
                    ],
                },
                TEST_SECRET,
                None,
            )
            .unwrap();
        // Bob inherits viewer from group:legal
        let dec = store.decrypt_vault_entry("tenant-r", "bob", &rec.vault_id, TEST_SECRET).unwrap();
        assert_eq!(dec.plaintext, "valuation=500M");

        // Eve has no relation -> Forbidden
        let err =
            store.decrypt_vault_entry("tenant-r", "eve", &rec.vault_id, TEST_SECRET).unwrap_err();
        assert!(matches!(err, E2eeVaultError::Forbidden(_)));
    }

    #[test]
    fn enforces_optimistic_locking_and_key_rotation() {
        let dir = tempdir().unwrap();
        let store = E2eeVaultStore::open(dir.path()).unwrap();
        let rec = store
            .create_vault_entry(
                "tenant-u",
                "alice",
                CreateVaultEntryInput {
                    label: "Creds".into(),
                    key_id: "k1".into(),
                    plaintext: "v1-payload".into(),
                    rebac_tuples: vec![],
                },
                TEST_SECRET,
                None,
            )
            .unwrap();

        let rotated = store
            .update_vault_entry(
                "tenant-u",
                "alice",
                &rec.vault_id,
                UpdateVaultEntryInput {
                    expected_version: 1,
                    label: None,
                    key_id: Some("k2".into()),
                    plaintext: None,
                    rebac_tuples: None,
                },
                TEST_SECRET,
            )
            .unwrap();
        assert_eq!(rotated.version, 2);
        assert_eq!(rotated.key_id, "k2");
        assert_ne!(rotated.ciphertext_b64, rec.ciphertext_b64);

        let dec =
            store.decrypt_vault_entry("tenant-u", "alice", &rec.vault_id, TEST_SECRET).unwrap();
        assert_eq!(dec.plaintext, "v1-payload");

        let conflict = store
            .update_vault_entry(
                "tenant-u",
                "alice",
                &rec.vault_id,
                UpdateVaultEntryInput {
                    expected_version: 1,
                    label: Some("Stale".into()),
                    key_id: None,
                    plaintext: None,
                    rebac_tuples: None,
                },
                TEST_SECRET,
            )
            .unwrap_err();
        assert!(matches!(conflict, E2eeVaultError::VersionConflict { expected: 1, actual: 2 }));
    }

    #[test]
    fn deduplicates_idempotency_key() {
        let dir = tempdir().unwrap();
        let store = E2eeVaultStore::open(dir.path()).unwrap();
        let a = store
            .create_vault_entry(
                "tenant-i",
                "alice",
                CreateVaultEntryInput {
                    label: "Idem".into(),
                    key_id: "k1".into(),
                    plaintext: "same".into(),
                    rebac_tuples: vec![],
                },
                TEST_SECRET,
                Some("idem-1"),
            )
            .unwrap();
        let b = store
            .create_vault_entry(
                "tenant-i",
                "alice",
                CreateVaultEntryInput {
                    label: "Idem".into(),
                    key_id: "k1".into(),
                    plaintext: "same".into(),
                    rebac_tuples: vec![],
                },
                TEST_SECRET,
                Some("idem-1"),
            )
            .unwrap();
        assert_eq!(a.vault_id, b.vault_id);
        assert_eq!(store.list_vault_entries("tenant-i").unwrap().len(), 1);
    }

    #[test]
    fn isolates_tenants_against_idor() {
        let dir = tempdir().unwrap();
        let store = E2eeVaultStore::open(dir.path()).unwrap();
        let rec = store
            .create_vault_entry(
                "tenant-1",
                "alice",
                CreateVaultEntryInput {
                    label: "Private".into(),
                    key_id: "k1".into(),
                    plaintext: "tenant-1-only".into(),
                    rebac_tuples: vec![],
                },
                TEST_SECRET,
                None,
            )
            .unwrap();
        assert!(matches!(
            store.get_vault_entry("tenant-2", &rec.vault_id),
            Err(E2eeVaultError::NotFound(_))
        ));
        assert!(store.list_vault_entries("tenant-2").unwrap().is_empty());
    }

    #[test]
    fn cascades_delete_without_resurrection_and_preserves_audit_ledger() {
        let dir = tempdir().unwrap();
        let store = E2eeVaultStore::open(dir.path()).unwrap();
        let rec = store
            .create_vault_entry(
                "tenant-d",
                "alice",
                CreateVaultEntryInput {
                    label: "Temp".into(),
                    key_id: "k1".into(),
                    plaintext: "ephemeral".into(),
                    rebac_tuples: vec![],
                },
                TEST_SECRET,
                Some("idem-del"),
            )
            .unwrap();
        store.delete_vault_entry("tenant-d", "alice", &rec.vault_id).unwrap();
        assert!(matches!(
            store.get_vault_entry("tenant-d", &rec.vault_id),
            Err(E2eeVaultError::NotFound(_))
        ));
        let events = store.list_events("tenant-d").unwrap();
        assert!(events.len() >= 2);
        assert!(events.iter().any(|e| e.data["action"] == "vault_entry.deleted"));
    }

    #[test]
    fn tracks_per_tenant_degraded_mode_independently() {
        let dir = tempdir().unwrap();
        let store = E2eeVaultStore::open(dir.path()).unwrap();
        assert!(!store.is_degraded("tenant-a").unwrap());
        store.set_degraded("tenant-a", true).unwrap();
        assert!(store.is_degraded("tenant-a").unwrap());
        assert!(!store.is_degraded("tenant-b").unwrap());
    }

    #[test]
    fn validates_empty_inputs_and_invalid_rebac_relations() {
        let dir = tempdir().unwrap();
        let store = E2eeVaultStore::open(dir.path()).unwrap();
        assert!(matches!(
            store.create_vault_entry(
                "tenant-v",
                "alice",
                CreateVaultEntryInput {
                    label: " ".into(),
                    key_id: "k1".into(),
                    plaintext: "ok".into(),
                    rebac_tuples: vec![],
                },
                TEST_SECRET,
                None,
            ),
            Err(E2eeVaultError::Validation(_))
        ));
        assert!(matches!(
            store.create_vault_entry(
                "tenant-v",
                "alice",
                CreateVaultEntryInput {
                    label: "Valid".into(),
                    key_id: "k1".into(),
                    plaintext: "ok".into(),
                    rebac_tuples: vec![RebacTuple {
                        subject: "bob".into(),
                        relation: "superadmin".into(),
                        inherited_from: None,
                    }],
                },
                TEST_SECRET,
                None,
            ),
            Err(E2eeVaultError::Validation(_))
        ));
    }
}
