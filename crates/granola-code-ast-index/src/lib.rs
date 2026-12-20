//! Code-Aware AST & Symbol Hybrid Search Index (`R24-F66`, `Part of #7`).
//!
//! Provides ACID LMDB-backed repository code indexes, deterministic camelCase /
//! snake_case / PascalCase / path identifier splitting, lightweight multi-language
//! symbol extraction (Rust, TypeScript/JS, Python, Go), incremental git-diff delta
//! updates, and private-repo R22 ACL principal filtering.

use std::collections::HashSet;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use heed::types::Str;
use heed::{CommitOrAbort, Database, Env, EnvOpenOptions, WithoutTls};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

fn now_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn composite_key(tenant_id: &str, id: &str) -> String {
    format!("{tenant_id}::{id}")
}

fn tenant_prefix(tenant_id: &str) -> String {
    format!("{tenant_id}::")
}

#[derive(Debug, Error)]
pub enum CodeAstIndexError {
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("version conflict: expected {expected}, actual {actual}")]
    VersionConflict { expected: u64, actual: u64 },
    #[error("access denied: {0}")]
    Forbidden(String),
    #[error("service degraded for tenant: {0}")]
    Degraded(String),
    #[error("storage error: {0}")]
    Storage(String),
}

impl From<heed::Error> for CodeAstIndexError {
    fn from(err: heed::Error) -> Self {
        Self::Storage(err.to_string())
    }
}

impl From<serde_json::Error> for CodeAstIndexError {
    fn from(err: serde_json::Error) -> Self {
        Self::InvalidInput(format!("json error: {err}"))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodeRepoIndex {
    pub id: String,
    pub tenant_id: String,
    pub name: String,
    pub repo_url: String,
    pub default_branch: String,
    pub allowed_principals: Vec<String>,
    pub symbol_count: usize,
    pub last_commit_sha: String,
    pub active: bool,
    pub version: u64,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateCodeRepoRequest {
    pub name: String,
    pub repo_url: String,
    #[serde(default)]
    pub default_branch: Option<String>,
    #[serde(default)]
    pub allowed_principals: Vec<String>,
    #[serde(default)]
    pub active: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateCodeRepoRequest {
    pub expected_version: u64,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub default_branch: Option<String>,
    #[serde(default)]
    pub allowed_principals: Option<Vec<String>>,
    #[serde(default)]
    pub active: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodeFileChange {
    pub file_path: String,
    pub language: String,
    pub content: String,
    #[serde(default)]
    pub deleted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndexGitDiffRequest {
    pub commit_sha: String,
    pub changes: Vec<CodeFileChange>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtractedSymbol {
    pub symbol_name: String,
    pub kind: String,
    pub file_path: String,
    pub line: usize,
    pub split_tokens: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndexGitDiffResponse {
    pub repo_id: String,
    pub commit_sha: String,
    pub files_processed: usize,
    pub symbols_indexed: usize,
    pub diff_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchSymbolsRequest {
    pub principal: String,
    pub query: String,
    #[serde(default)]
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SymbolSearchHit {
    pub symbol_name: String,
    pub kind: String,
    pub file_path: String,
    pub line: usize,
    pub score: f64,
    pub matched_tokens: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchSymbolsResponse {
    pub repo_id: String,
    pub query_tokens: Vec<String>,
    pub hits: Vec<SymbolSearchHit>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodeAstCloudEvent {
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
pub struct CodeAstDegradedState {
    pub tenant_id: String,
    pub degraded: bool,
    pub updated_at_ms: i64,
}

/// Deterministically splits camelCase, PascalCase, snake_case, kebab-case, and `::`/`/` identifiers.
pub fn split_code_identifier(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let chars: Vec<char> = input.chars().collect();
    for i in 0..chars.len() {
        let c = chars[i];
        if !c.is_alphanumeric() {
            if !current.is_empty() {
                tokens.push(current.to_ascii_lowercase());
                current.clear();
            }
            continue;
        }
        if c.is_uppercase() && !current.is_empty() {
            let prev_lower = i > 0 && chars[i - 1].is_lowercase();
            let next_lower = i + 1 < chars.len() && chars[i + 1].is_lowercase();
            if prev_lower || next_lower {
                tokens.push(current.to_ascii_lowercase());
                current.clear();
            }
        }
        current.push(c);
    }
    if !current.is_empty() {
        tokens.push(current.to_ascii_lowercase());
    }
    tokens
}

fn extract_symbols_from_source(file_path: &str, content: &str) -> Vec<ExtractedSymbol> {
    let mut out = Vec::new();
    let prefixes = [
        ("pub async fn ", "function"),
        ("pub fn ", "function"),
        ("async fn ", "function"),
        ("fn ", "function"),
        ("pub struct ", "struct"),
        ("struct ", "struct"),
        ("pub enum ", "enum"),
        ("pub trait ", "trait"),
        ("def ", "function"),
        ("async def ", "function"),
        ("class ", "class"),
        ("export function ", "function"),
        ("export async function ", "function"),
        ("function ", "function"),
        ("func ", "function"),
    ];
    for (idx, raw_line) in content.lines().enumerate() {
        let trimmed = raw_line.trim_start();
        for (kw, kind) in prefixes {
            if let Some(rest) = trimmed.strip_prefix(kw) {
                let name: String =
                    rest.chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect();
                if !name.is_empty() {
                    let mut split_tokens = split_code_identifier(&name);
                    split_tokens.extend(split_code_identifier(file_path));
                    out.push(ExtractedSymbol {
                        symbol_name: name,
                        kind: kind.to_string(),
                        file_path: file_path.to_string(),
                        line: idx + 1,
                        split_tokens,
                    });
                }
                break;
            }
        }
    }
    out
}

pub struct CodeAstIndexStore {
    env: Env<WithoutTls>,
    repos: Database<'static, Str, Str>,
    symbols: Database<'static, Str, Str>,
    idempotency: Database<'static, Str, Str>,
    events: Database<'static, Str, Str>,
    degraded: Database<'static, Str, Str>,
}

impl CodeAstIndexStore {
    pub fn open<P: AsRef<Path>>(dir: P) -> Result<Self, CodeAstIndexError> {
        std::fs::create_dir_all(dir.as_ref())
            .map_err(|e| CodeAstIndexError::Storage(format!("create_dir_all failed: {e}")))?;
        let env = unsafe {
            EnvOpenOptions::new()
                .read_txn_without_tls()
                .map_size(64 * 1024 * 1024)
                .max_dbs(8)
                .open(dir.as_ref())?
        };
        let wtxn = env.write_txn()?;
        let CommitOrAbort::Commit((repos, symbols, idempotency, events, degraded)) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, heed::Error> {
                let repos = dbo.create_database::<Str, Str>(wtxn, Some("code_ast_repos"))?;
                let symbols = dbo.create_database::<Str, Str>(wtxn, Some("code_ast_symbols"))?;
                let idempotency =
                    dbo.create_database::<Str, Str>(wtxn, Some("code_ast_idempotency"))?;
                let events = dbo.create_database::<Str, Str>(wtxn, Some("code_ast_events"))?;
                let degraded = dbo.create_database::<Str, Str>(wtxn, Some("code_ast_degraded"))?;
                Ok(CommitOrAbort::<_, ()>::Commit((repos, symbols, idempotency, events, degraded)))
            })?
        else {
            return Err(CodeAstIndexError::Storage("aborted db init".to_string()));
        };
        Ok(Self { env, repos, symbols, idempotency, events, degraded })
    }

    fn emit_event(
        &self,
        wtxn: &mut heed::RwTxn<'_>,
        tenant_id: &str,
        event_type: &str,
        subject: &str,
        data: Value,
    ) -> Result<(), CodeAstIndexError> {
        let time_ms = now_ms();
        let id = Uuid::new_v4().to_string();
        let event = CodeAstCloudEvent {
            specversion: "1.0".to_string(),
            id: id.clone(),
            source: "granola/code-ast-index".to_string(),
            event_type: event_type.to_string(),
            tenant_id: tenant_id.to_string(),
            subject: subject.to_string(),
            time_ms,
            data,
        };
        let key = format!("{tenant_id}::{time_ms:013}::{id}");
        self.events.put(wtxn, &key, &serde_json::to_string(&event)?)?;
        Ok(())
    }

    pub fn list_repos(&self, tenant_id: &str) -> Result<Vec<CodeRepoIndex>, CodeAstIndexError> {
        let rtxn = self.env.read_txn()?;
        let prefix = tenant_prefix(tenant_id);
        let mut out = Vec::new();
        for entry in self.repos.prefix_iter(&rtxn, &prefix)? {
            let (_, val) = entry?;
            out.push(serde_json::from_str(val)?);
        }
        Ok(out)
    }

    pub fn get_repo(&self, tenant_id: &str, id: &str) -> Result<CodeRepoIndex, CodeAstIndexError> {
        let rtxn = self.env.read_txn()?;
        let key = composite_key(tenant_id, id);
        let Some(val) = self.repos.get(&rtxn, &key)? else {
            return Err(CodeAstIndexError::NotFound(id.to_string()));
        };
        Ok(serde_json::from_str(val)?)
    }

    pub fn create_repo(
        &self,
        tenant_id: &str,
        actor: &str,
        idempotency_key: Option<&str>,
        req: CreateCodeRepoRequest,
    ) -> Result<CodeRepoIndex, CodeAstIndexError> {
        let name = req.name.trim();
        let repo_url = req.repo_url.trim();
        if name.is_empty() || repo_url.is_empty() {
            return Err(CodeAstIndexError::InvalidInput(
                "name and repo_url must not be empty".to_string(),
            ));
        }
        let mut wtxn = self.env.write_txn()?;
        if let Some(idem) = idempotency_key.filter(|s| !s.trim().is_empty()) {
            let idem_key = composite_key(tenant_id, idem.trim());
            if let Some(existing_id) = self.idempotency.get(&wtxn, &idem_key)? {
                let rkey = composite_key(tenant_id, existing_id);
                if let Some(raw) = self.repos.get(&wtxn, &rkey)? {
                    return Ok(serde_json::from_str(raw)?);
                }
            }
        }
        let id = format!("ast-{}", Uuid::new_v4().simple());
        let ts = now_ms();
        let repo = CodeRepoIndex {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            name: name.to_string(),
            repo_url: repo_url.to_string(),
            default_branch: req.default_branch.unwrap_or_else(|| "main".to_string()),
            allowed_principals: req.allowed_principals,
            symbol_count: 0,
            last_commit_sha: String::new(),
            active: req.active.unwrap_or(true),
            version: 1,
            created_at_ms: ts,
            updated_at_ms: ts,
        };
        let rkey = composite_key(tenant_id, &id);
        self.repos.put(&mut wtxn, &rkey, &serde_json::to_string(&repo)?)?;
        if let Some(idem) = idempotency_key.filter(|s| !s.trim().is_empty()) {
            let idem_key = composite_key(tenant_id, idem.trim());
            self.idempotency.put(&mut wtxn, &idem_key, &id)?;
        }
        self.emit_event(
            &mut wtxn,
            tenant_id,
            "granola.code_ast.created",
            &id,
            json!({ "actor": actor, "repo_url": repo.repo_url }),
        )?;
        wtxn.commit()?;
        Ok(repo)
    }

    pub fn update_repo(
        &self,
        tenant_id: &str,
        actor: &str,
        id: &str,
        req: UpdateCodeRepoRequest,
    ) -> Result<CodeRepoIndex, CodeAstIndexError> {
        let mut wtxn = self.env.write_txn()?;
        let rkey = composite_key(tenant_id, id);
        let Some(raw) = self.repos.get(&wtxn, &rkey)? else {
            return Err(CodeAstIndexError::NotFound(id.to_string()));
        };
        let mut repo: CodeRepoIndex = serde_json::from_str(raw)?;
        if repo.version != req.expected_version {
            return Err(CodeAstIndexError::VersionConflict {
                expected: req.expected_version,
                actual: repo.version,
            });
        }
        if let Some(name) = req.name {
            let trimmed = name.trim();
            if trimmed.is_empty() {
                return Err(CodeAstIndexError::InvalidInput("name must not be empty".to_string()));
            }
            repo.name = trimmed.to_string();
        }
        if let Some(branch) = req.default_branch {
            repo.default_branch = branch;
        }
        if let Some(acl) = req.allowed_principals {
            repo.allowed_principals = acl;
        }
        if let Some(active) = req.active {
            repo.active = active;
        }
        repo.version += 1;
        repo.updated_at_ms = now_ms();
        self.repos.put(&mut wtxn, &rkey, &serde_json::to_string(&repo)?)?;
        self.emit_event(
            &mut wtxn,
            tenant_id,
            "granola.code_ast.updated",
            id,
            json!({ "actor": actor, "version": repo.version }),
        )?;
        wtxn.commit()?;
        Ok(repo)
    }

    pub fn delete_repo(
        &self,
        tenant_id: &str,
        actor: &str,
        id: &str,
    ) -> Result<(), CodeAstIndexError> {
        let mut wtxn = self.env.write_txn()?;
        let rkey = composite_key(tenant_id, id);
        if self.repos.get(&wtxn, &rkey)?.is_none() {
            return Err(CodeAstIndexError::NotFound(id.to_string()));
        }
        self.repos.delete(&mut wtxn, &rkey)?;
        let sym_prefix = format!("{tenant_id}::{id}::");
        let mut sym_keys = Vec::new();
        for entry in self.symbols.prefix_iter(&wtxn, &sym_prefix)? {
            let (k, _) = entry?;
            sym_keys.push(k.to_string());
        }
        for k in sym_keys {
            self.symbols.delete(&mut wtxn, &k)?;
        }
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
            "granola.code_ast.deleted",
            id,
            json!({ "actor": actor }),
        )?;
        wtxn.commit()?;
        Ok(())
    }

    pub fn index_git_diff(
        &self,
        tenant_id: &str,
        actor: &str,
        id: &str,
        req: IndexGitDiffRequest,
    ) -> Result<IndexGitDiffResponse, CodeAstIndexError> {
        if req.commit_sha.trim().is_empty() {
            return Err(CodeAstIndexError::InvalidInput(
                "commit_sha must not be empty".to_string(),
            ));
        }
        let mut wtxn = self.env.write_txn()?;
        let dkey = composite_key(tenant_id, "degraded");
        if let Some(raw_d) = self.degraded.get(&wtxn, &dkey)? {
            let state: CodeAstDegradedState = serde_json::from_str(raw_d)?;
            if state.degraded {
                return Err(CodeAstIndexError::Degraded(tenant_id.to_string()));
            }
        }
        let rkey = composite_key(tenant_id, id);
        let Some(raw) = self.repos.get(&wtxn, &rkey)? else {
            return Err(CodeAstIndexError::NotFound(id.to_string()));
        };
        let mut repo: CodeRepoIndex = serde_json::from_str(raw)?;
        let diff_sha256 = sha256_hex(serde_json::to_string(&req.changes)?.as_bytes());

        let mut symbols_indexed = 0usize;
        for ch in &req.changes {
            let fkey = format!("{tenant_id}::{id}::{}", ch.file_path);
            if ch.deleted {
                self.symbols.delete(&mut wtxn, &fkey)?;
            } else {
                let extracted = extract_symbols_from_source(&ch.file_path, &ch.content);
                symbols_indexed += extracted.len();
                self.symbols.put(&mut wtxn, &fkey, &serde_json::to_string(&extracted)?)?;
            }
        }

        let sym_prefix = format!("{tenant_id}::{id}::");
        let mut total_symbols = 0usize;
        for entry in self.symbols.prefix_iter(&wtxn, &sym_prefix)? {
            let (_, val) = entry?;
            let list: Vec<ExtractedSymbol> = serde_json::from_str(val)?;
            total_symbols += list.len();
        }
        repo.symbol_count = total_symbols;
        repo.last_commit_sha = req.commit_sha.clone();
        repo.updated_at_ms = now_ms();
        self.repos.put(&mut wtxn, &rkey, &serde_json::to_string(&repo)?)?;
        self.emit_event(
            &mut wtxn,
            tenant_id,
            "granola.code_ast.diff_indexed",
            id,
            json!({ "actor": actor, "commit_sha": req.commit_sha, "symbols_indexed": symbols_indexed }),
        )?;
        wtxn.commit()?;

        Ok(IndexGitDiffResponse {
            repo_id: id.to_string(),
            commit_sha: req.commit_sha,
            files_processed: req.changes.len(),
            symbols_indexed,
            diff_sha256,
        })
    }

    pub fn search_symbols(
        &self,
        tenant_id: &str,
        id: &str,
        req: SearchSymbolsRequest,
    ) -> Result<SearchSymbolsResponse, CodeAstIndexError> {
        let rtxn = self.env.read_txn()?;
        let dkey = composite_key(tenant_id, "degraded");
        if let Some(raw_d) = self.degraded.get(&rtxn, &dkey)? {
            let state: CodeAstDegradedState = serde_json::from_str(raw_d)?;
            if state.degraded {
                return Err(CodeAstIndexError::Degraded(tenant_id.to_string()));
            }
        }
        let rkey = composite_key(tenant_id, id);
        let Some(raw) = self.repos.get(&rtxn, &rkey)? else {
            return Err(CodeAstIndexError::NotFound(id.to_string()));
        };
        let repo: CodeRepoIndex = serde_json::from_str(raw)?;
        if !repo.allowed_principals.is_empty()
            && !repo.allowed_principals.iter().any(|p| p == "*" || p == &req.principal)
        {
            return Err(CodeAstIndexError::Forbidden(format!(
                "principal '{}' not authorized for private repo '{}'",
                req.principal, repo.name
            )));
        }

        let query_tokens = split_code_identifier(&req.query);
        if query_tokens.is_empty() {
            return Err(CodeAstIndexError::InvalidInput(
                "query must contain at least one token".to_string(),
            ));
        }
        let qset: HashSet<&str> = query_tokens.iter().map(String::as_str).collect();
        let sym_prefix = format!("{tenant_id}::{id}::");
        let mut hits = Vec::new();
        for entry in self.symbols.prefix_iter(&rtxn, &sym_prefix)? {
            let (_, val) = entry?;
            let list: Vec<ExtractedSymbol> = serde_json::from_str(val)?;
            for sym in list {
                let mut matched = Vec::new();
                for tok in &sym.split_tokens {
                    if qset.contains(tok.as_str()) && !matched.contains(tok) {
                        matched.push(tok.clone());
                    }
                }
                if !matched.is_empty() {
                    let exact_bonus = if sym.symbol_name.eq_ignore_ascii_case(req.query.trim()) {
                        1.0
                    } else {
                        0.0
                    };
                    let score = (matched.len() as f64 / qset.len() as f64) + exact_bonus;
                    hits.push(SymbolSearchHit {
                        symbol_name: sym.symbol_name,
                        kind: sym.kind,
                        file_path: sym.file_path,
                        line: sym.line,
                        score,
                        matched_tokens: matched,
                    });
                }
            }
        }
        hits.sort_by(|a, b| {
            b.score
                .partial_cmp(&a.score)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.symbol_name.cmp(&b.symbol_name))
        });
        hits.truncate(req.limit.unwrap_or(10));
        Ok(SearchSymbolsResponse { repo_id: id.to_string(), query_tokens, hits })
    }

    pub fn list_events(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<CodeAstCloudEvent>, CodeAstIndexError> {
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
    ) -> Result<CodeAstDegradedState, CodeAstIndexError> {
        let mut wtxn = self.env.write_txn()?;
        let state = CodeAstDegradedState {
            tenant_id: tenant_id.to_string(),
            degraded,
            updated_at_ms: now_ms(),
        };
        let key = composite_key(tenant_id, "degraded");
        self.degraded.put(&mut wtxn, &key, &serde_json::to_string(&state)?)?;
        self.emit_event(
            &mut wtxn,
            tenant_id,
            "granola.code_ast.degraded_changed",
            tenant_id,
            json!({ "actor": actor, "degraded": degraded }),
        )?;
        wtxn.commit()?;
        Ok(state)
    }

    pub fn is_degraded(&self, tenant_id: &str) -> Result<bool, CodeAstIndexError> {
        let rtxn = self.env.read_txn()?;
        let key = composite_key(tenant_id, "degraded");
        match self.degraded.get(&rtxn, &key)? {
            Some(raw) => {
                let state: CodeAstDegradedState = serde_json::from_str(raw)?;
                Ok(state.degraded)
            }
            None => Ok(false),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn splits_camel_snake_and_acronyms() {
        assert_eq!(
            split_code_identifier("parseHTTPResponse_v2"),
            vec!["parse", "http", "response", "v2"]
        );
    }

    #[test]
    fn crud_idempotency_and_optimistic_lock() {
        let dir = tempdir().unwrap();
        let store = CodeAstIndexStore::open(dir.path()).unwrap();
        let req = CreateCodeRepoRequest {
            name: "granola-core".into(),
            repo_url: "https://github.com/archivv-nptel/granola".into(),
            default_branch: Some("main".into()),
            allowed_principals: vec!["alice".into()],
            active: Some(true),
        };
        let r1 = store.create_repo("t1", "alice", Some("idem-1"), req.clone()).unwrap();
        let r2 = store.create_repo("t1", "alice", Some("idem-1"), req).unwrap();
        assert_eq!(r1.id, r2.id);

        let updated = store
            .update_repo(
                "t1",
                "alice",
                &r1.id,
                UpdateCodeRepoRequest {
                    expected_version: 1,
                    name: Some("granola-monorepo".into()),
                    default_branch: None,
                    allowed_principals: None,
                    active: None,
                },
            )
            .unwrap();
        assert_eq!(updated.version, 2);
        assert!(matches!(
            store.update_repo(
                "t1",
                "alice",
                &r1.id,
                UpdateCodeRepoRequest {
                    expected_version: 1,
                    name: Some("stale".into()),
                    default_branch: None,
                    allowed_principals: None,
                    active: None,
                },
            ),
            Err(CodeAstIndexError::VersionConflict { expected: 1, actual: 2 })
        ));
    }

    #[test]
    fn incremental_git_diff_and_acl_symbol_search() {
        let dir = tempdir().unwrap();
        let store = CodeAstIndexStore::open(dir.path()).unwrap();
        let repo = store
            .create_repo(
                "t1",
                "alice",
                None,
                CreateCodeRepoRequest {
                    name: "private-core".into(),
                    repo_url: "https://example.com/private-core".into(),
                    default_branch: None,
                    allowed_principals: vec!["alice".into()],
                    active: Some(true),
                },
            )
            .unwrap();
        let idx = store
            .index_git_diff(
                "t1",
                "alice",
                &repo.id,
                IndexGitDiffRequest {
                    commit_sha: "abc1234".into(),
                    changes: vec![CodeFileChange {
                        file_path: "src/search/hybridRanker.rs".into(),
                        language: "rust".into(),
                        content:
                            "pub fn computeHybridBM25Score() {}\npub struct QueryRewriter {}\n"
                                .into(),
                        deleted: false,
                    }],
                },
            )
            .unwrap();
        assert_eq!(idx.symbols_indexed, 2);

        let ok = store
            .search_symbols(
                "t1",
                &repo.id,
                SearchSymbolsRequest {
                    principal: "alice".into(),
                    query: "hybrid bm25".into(),
                    limit: Some(5),
                },
            )
            .unwrap();
        assert_eq!(ok.hits[0].symbol_name, "computeHybridBM25Score");

        let denied = store.search_symbols(
            "t1",
            &repo.id,
            SearchSymbolsRequest {
                principal: "mallory".into(),
                query: "hybrid".into(),
                limit: Some(5),
            },
        );
        assert!(matches!(denied, Err(CodeAstIndexError::Forbidden(_))));
    }

    #[test]
    fn degraded_mode_tenant_isolation_and_cascading_delete() {
        let dir = tempdir().unwrap();
        let store = CodeAstIndexStore::open(dir.path()).unwrap();
        let repo = store
            .create_repo(
                "t1",
                "alice",
                Some("idem-del"),
                CreateCodeRepoRequest {
                    name: "r".into(),
                    repo_url: "https://example.com/r".into(),
                    default_branch: None,
                    allowed_principals: vec![],
                    active: Some(true),
                },
            )
            .unwrap();
        assert!(store.get_repo("t2", &repo.id).is_err());

        store.set_degraded("t1", "ops", true).unwrap();
        assert!(matches!(
            store.search_symbols(
                "t1",
                &repo.id,
                SearchSymbolsRequest {
                    principal: "alice".into(),
                    query: "foo".into(),
                    limit: None,
                },
            ),
            Err(CodeAstIndexError::Degraded(_))
        ));

        store.delete_repo("t1", "alice", &repo.id).unwrap();
        assert!(store.get_repo("t1", &repo.id).is_err());
        assert!(!store.list_events("t1").unwrap().is_empty());
    }
}
