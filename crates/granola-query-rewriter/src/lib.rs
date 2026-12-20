//! R24-F56: Smart Query Rewriting & Zero-Result Recovery.
//!
//! ACID LMDB-backed query rewrite policy store with Kahn topological DAG cycle
//! detection, Damerau-Levenshtein typo relaxation, rule-based rewriting,
//! semantic fallback token expansion (bypassed in degraded mode), PII redaction
//! prior to SHA-256 hashing, optimistic locking, idempotency deduplication,
//! per-tenant degraded-mode toggles, cascading deletes without resurrection,
//! and immutable CloudEvents 1.0 audit envelopes.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use heed::types::{SerdeJson, Str};
use heed::{CommitOrAbort, Database, Env, EnvOpenOptions, WithoutTls};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub const FEATURE_ID: &str = "R24-F56";
pub const CLOUD_EVENT_SOURCE: &str = "granola.query-rewriter.f56";
pub const CLOUD_EVENT_TYPE_PREFIX: &str = "com.strataiq.r24.query_rewriter";
pub const SCHEMA_VERSION: &str = "1";

const DB_RECORDS: &str = "records";
const DB_IDEMPOTENCY: &str = "idempotency";
const DB_EVENTS: &str = "events";
const DB_DEGRADED: &str = "degraded";
const DB_META: &str = "meta";

const META_SCHEMA_VERSION_KEY: &str = "schema_version";
const MAX_EDIT_DISTANCE_LIMIT: u8 = 3;
const MIN_FALLBACK_HIT_THRESHOLD: u32 = 1;
const MAX_FALLBACK_HIT_THRESHOLD: u32 = 10;

#[derive(Debug, Error)]
pub enum QueryRewriterError {
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("resource not found: {0}")]
    NotFound(String),
    #[error("version conflict: expected {expected}, actual {actual}")]
    VersionConflict { expected: u64, actual: u64 },
    #[error("dependency cycle detected: {0}")]
    CycleDetected(String),
    #[error("storage error: {0}")]
    Storage(String),
    #[error("serialization error: {0}")]
    Serialization(String),
}

impl From<heed::Error> for QueryRewriterError {
    fn from(err: heed::Error) -> Self {
        Self::Storage(err.to_string())
    }
}

impl From<serde_json::Error> for QueryRewriterError {
    fn from(err: serde_json::Error) -> Self {
        Self::Serialization(err.to_string())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RewriteRuleNode {
    pub id: String,
    pub trigger_term: String,
    pub replacement_term: String,
    #[serde(default)]
    pub depends_on: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RewritePolicyRecord {
    pub id: String,
    pub tenant_id: String,
    pub name: String,
    pub max_edit_distance: u8,
    pub fallback_hit_threshold: u32,
    pub enable_semantic_fallback: bool,
    pub rules: Vec<RewriteRuleNode>,
    pub pii_redaction_enabled: bool,
    pub version: u64,
    pub created_at: u64,
    pub updated_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateRewritePolicyRequest {
    pub name: String,
    pub max_edit_distance: u8,
    pub fallback_hit_threshold: u32,
    pub enable_semantic_fallback: bool,
    #[serde(default)]
    pub rules: Vec<RewriteRuleNode>,
    #[serde(default = "default_true")]
    pub pii_redaction_enabled: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateRewritePolicyRequest {
    pub expected_version: u64,
    pub name: Option<String>,
    pub max_edit_distance: Option<u8>,
    pub fallback_hit_threshold: Option<u32>,
    pub enable_semantic_fallback: Option<bool>,
    pub rules: Option<Vec<RewriteRuleNode>>,
    pub pii_redaction_enabled: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RewriteQueryRequest {
    pub raw_query: String,
    pub initial_hits: u32,
    #[serde(default)]
    pub vocabulary: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RewriteQueryResponse {
    pub policy_id: String,
    pub triggered: bool,
    pub degraded: bool,
    pub sanitized_query_hash: String,
    pub rewritten_query: String,
    pub applied_strategies: Vec<String>,
    pub candidate_terms: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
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

pub struct QueryRewriterStore {
    env: Env<WithoutTls>,
    records: Database<'static, Str, SerdeJson<RewritePolicyRecord>>,
    idempotency: Database<'static, Str, Str>,
    events: Database<'static, Str, SerdeJson<CloudEventRecord>>,
    degraded: Database<'static, Str, SerdeJson<bool>>,
    meta: Database<'static, Str, Str>,
}

impl QueryRewriterStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, QueryRewriterError> {
        let path = path.as_ref();
        fs::create_dir_all(path).map_err(|e| QueryRewriterError::Storage(e.to_string()))?;

        let env = unsafe {
            EnvOpenOptions::new()
                .read_txn_without_tls()
                .map_size(64 * 1024 * 1024)
                .max_dbs(8)
                .open(path)?
        };

        let wtxn = env.write_txn()?;
        let CommitOrAbort::Commit((records, idempotency, events, degraded, meta)) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, heed::Error> {
                let records = dbo.create_database(wtxn, Some(DB_RECORDS))?;
                let idempotency = dbo.create_database(wtxn, Some(DB_IDEMPOTENCY))?;
                let events = dbo.create_database(wtxn, Some(DB_EVENTS))?;
                let degraded = dbo.create_database(wtxn, Some(DB_DEGRADED))?;
                let meta = dbo.create_database(wtxn, Some(DB_META))?;
                Ok(CommitOrAbort::<_, ()>::Commit((records, idempotency, events, degraded, meta)))
            })
            .map_err(|e| QueryRewriterError::Storage(format!("lmdb init failed: {e:?}")))?
        else {
            return Err(QueryRewriterError::Storage("lmdb init aborted".to_string()));
        };

        let mut wtxn = env.write_txn()?;
        if meta.get(&wtxn, META_SCHEMA_VERSION_KEY)?.is_none() {
            meta.put(&mut wtxn, META_SCHEMA_VERSION_KEY, SCHEMA_VERSION)?;
        }
        wtxn.commit()?;

        Ok(Self { env, records, idempotency, events, degraded, meta })
    }

    pub fn schema_version(&self) -> Result<String, QueryRewriterError> {
        let rtxn = self.env.read_txn()?;
        self.meta
            .get(&rtxn, META_SCHEMA_VERSION_KEY)?
            .map(|s| s.to_string())
            .ok_or_else(|| QueryRewriterError::Storage("missing schema_version".to_string()))
    }

    pub fn create(
        &self,
        tenant_id: &str,
        actor_id: &str,
        idempotency_key: Option<&str>,
        req: CreateRewritePolicyRequest,
    ) -> Result<RewritePolicyRecord, QueryRewriterError> {
        validate_tenant_actor(tenant_id, actor_id)?;
        validate_policy_fields(
            &req.name,
            req.max_edit_distance,
            req.fallback_hit_threshold,
            &req.rules,
        )?;

        let mut wtxn = self.env.write_txn()?;
        if let Some(key) = idempotency_key.filter(|k| !k.trim().is_empty()) {
            let ikey = tenant_key(tenant_id, key.trim());
            if let Some(existing_id) = self.idempotency.get(&wtxn, &ikey)? {
                let rkey = tenant_key(tenant_id, existing_id);
                if let Some(existing) = self.records.get(&wtxn, &rkey)? {
                    return Ok(existing);
                }
            }
        }

        let now = now_unix_secs();
        let id = Uuid::new_v4().to_string();
        let record = RewritePolicyRecord {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            name: req.name.trim().to_string(),
            max_edit_distance: req.max_edit_distance,
            fallback_hit_threshold: req.fallback_hit_threshold,
            enable_semantic_fallback: req.enable_semantic_fallback,
            rules: req.rules,
            pii_redaction_enabled: req.pii_redaction_enabled,
            version: 1,
            created_at: now,
            updated_at: now,
        };

        let rkey = tenant_key(tenant_id, &id);
        self.records.put(&mut wtxn, &rkey, &record)?;
        if let Some(key) = idempotency_key.filter(|k| !k.trim().is_empty()) {
            let ikey = tenant_key(tenant_id, key.trim());
            self.idempotency.put(&mut wtxn, &ikey, &id)?;
        }

        self.append_event(
            &mut wtxn,
            tenant_id,
            actor_id,
            &id,
            "policy_created",
            serde_json::json!({
                "name": record.name,
                "max_edit_distance": record.max_edit_distance,
                "fallback_hit_threshold": record.fallback_hit_threshold,
                "version": record.version,
            }),
        )?;

        wtxn.commit()?;
        Ok(record)
    }

    pub fn get(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<RewritePolicyRecord, QueryRewriterError> {
        validate_non_empty("tenant_id", tenant_id)?;
        let rtxn = self.env.read_txn()?;
        let rkey = tenant_key(tenant_id, id);
        self.records.get(&rtxn, &rkey)?.ok_or_else(|| QueryRewriterError::NotFound(id.to_string()))
    }

    pub fn list(&self, tenant_id: &str) -> Result<Vec<RewritePolicyRecord>, QueryRewriterError> {
        validate_non_empty("tenant_id", tenant_id)?;
        let rtxn = self.env.read_txn()?;
        let prefix = tenant_prefix(tenant_id);
        let mut out = Vec::new();
        for item in self.records.prefix_iter(&rtxn, &prefix)? {
            let (_, val) = item?;
            out.push(val);
        }
        out.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(out)
    }

    pub fn update(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        req: UpdateRewritePolicyRequest,
    ) -> Result<RewritePolicyRecord, QueryRewriterError> {
        validate_tenant_actor(tenant_id, actor_id)?;
        let mut wtxn = self.env.write_txn()?;
        let rkey = tenant_key(tenant_id, id);
        let mut current = self
            .records
            .get(&wtxn, &rkey)?
            .ok_or_else(|| QueryRewriterError::NotFound(id.to_string()))?;

        if current.version != req.expected_version {
            return Err(QueryRewriterError::VersionConflict {
                expected: req.expected_version,
                actual: current.version,
            });
        }

        if let Some(name) = req.name {
            current.name = name.trim().to_string();
        }
        if let Some(dist) = req.max_edit_distance {
            current.max_edit_distance = dist;
        }
        if let Some(threshold) = req.fallback_hit_threshold {
            current.fallback_hit_threshold = threshold;
        }
        if let Some(semantic) = req.enable_semantic_fallback {
            current.enable_semantic_fallback = semantic;
        }
        if let Some(rules) = req.rules {
            current.rules = rules;
        }
        if let Some(pii) = req.pii_redaction_enabled {
            current.pii_redaction_enabled = pii;
        }

        validate_policy_fields(
            &current.name,
            current.max_edit_distance,
            current.fallback_hit_threshold,
            &current.rules,
        )?;

        current.version += 1;
        current.updated_at = now_unix_secs();

        self.records.put(&mut wtxn, &rkey, &current)?;
        self.append_event(
            &mut wtxn,
            tenant_id,
            actor_id,
            id,
            "policy_updated",
            serde_json::json!({
                "name": current.name,
                "version": current.version,
            }),
        )?;

        wtxn.commit()?;
        Ok(current)
    }

    pub fn delete(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
    ) -> Result<(), QueryRewriterError> {
        validate_tenant_actor(tenant_id, actor_id)?;
        let mut wtxn = self.env.write_txn()?;
        let rkey = tenant_key(tenant_id, id);
        let existed = self.records.delete(&mut wtxn, &rkey)?;
        if !existed {
            return Err(QueryRewriterError::NotFound(id.to_string()));
        }

        // Remove all idempotency entries referencing this policy so it cannot resurrect.
        let prefix = tenant_prefix(tenant_id);
        let stale_keys: Vec<String> = self
            .idempotency
            .prefix_iter(&wtxn, &prefix)?
            .filter_map(|res| res.ok())
            .filter(|(_, target_id)| *target_id == id)
            .map(|(k, _)| k.to_string())
            .collect();
        for key in stale_keys {
            self.idempotency.delete(&mut wtxn, &key)?;
        }

        self.append_event(
            &mut wtxn,
            tenant_id,
            actor_id,
            id,
            "policy_deleted",
            serde_json::json!({ "deleted": true }),
        )?;

        wtxn.commit()?;
        Ok(())
    }

    pub fn set_degraded_mode(
        &self,
        tenant_id: &str,
        actor_id: &str,
        degraded: bool,
    ) -> Result<bool, QueryRewriterError> {
        validate_tenant_actor(tenant_id, actor_id)?;
        let mut wtxn = self.env.write_txn()?;
        self.degraded.put(&mut wtxn, tenant_id, &degraded)?;
        self.append_event(
            &mut wtxn,
            tenant_id,
            actor_id,
            tenant_id,
            "degraded_mode_changed",
            serde_json::json!({ "degraded": degraded }),
        )?;
        wtxn.commit()?;
        Ok(degraded)
    }

    pub fn is_degraded(&self, tenant_id: &str) -> Result<bool, QueryRewriterError> {
        validate_non_empty("tenant_id", tenant_id)?;
        let rtxn = self.env.read_txn()?;
        Ok(self.degraded.get(&rtxn, tenant_id)?.unwrap_or(false))
    }

    pub fn list_events(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<CloudEventRecord>, QueryRewriterError> {
        validate_non_empty("tenant_id", tenant_id)?;
        let rtxn = self.env.read_txn()?;
        let prefix = tenant_prefix(tenant_id);
        let mut out = Vec::new();
        for item in self.events.prefix_iter(&rtxn, &prefix)? {
            let (_, ev) = item?;
            out.push(ev);
        }
        out.sort_by(|a, b| a.time.cmp(&b.time).then_with(|| a.id.cmp(&b.id)));
        Ok(out)
    }

    pub fn rewrite_query(
        &self,
        tenant_id: &str,
        id: &str,
        req: RewriteQueryRequest,
    ) -> Result<RewriteQueryResponse, QueryRewriterError> {
        validate_non_empty("tenant_id", tenant_id)?;
        let rtxn = self.env.read_txn()?;
        let rkey = tenant_key(tenant_id, id);
        let policy = self
            .records
            .get(&rtxn, &rkey)?
            .ok_or_else(|| QueryRewriterError::NotFound(id.to_string()))?;
        let degraded = self.degraded.get(&rtxn, tenant_id)?.unwrap_or(false);
        drop(rtxn);

        let sanitized_query = if policy.pii_redaction_enabled {
            redact_pii(&req.raw_query)
        } else {
            req.raw_query.trim().to_string()
        };
        let sanitized_query_hash = sha256_hex(&sanitized_query);

        // Zero-latency bypass when initial hit count already meets threshold.
        if req.initial_hits >= policy.fallback_hit_threshold {
            return Ok(RewriteQueryResponse {
                policy_id: policy.id,
                triggered: false,
                degraded,
                sanitized_query_hash,
                rewritten_query: sanitized_query,
                applied_strategies: Vec::new(),
                candidate_terms: Vec::new(),
            });
        }

        let mut tokens: Vec<String> =
            sanitized_query.split_whitespace().map(|t| t.to_string()).collect();
        let mut applied_strategies = Vec::new();
        let mut candidate_terms_set = BTreeSet::new();

        // 1. Damerau-Levenshtein typo relaxation against vocabulary.
        if policy.max_edit_distance > 0 && !req.vocabulary.is_empty() {
            let mut typo_changed = false;
            for token in &mut tokens {
                if token == "[REDACTED_EMAIL]" || token == "[REDACTED_NUMBER]" {
                    continue;
                }
                let lower = token.to_lowercase();
                if req.vocabulary.iter().any(|v| v.to_lowercase() == lower) {
                    continue;
                }
                let mut best: Option<(usize, &str)> = None;
                for vocab_term in &req.vocabulary {
                    let dist = damerau_levenshtein(&lower, &vocab_term.to_lowercase());
                    if dist > 0 && dist <= usize::from(policy.max_edit_distance) {
                        match best {
                            None => best = Some((dist, vocab_term.as_str())),
                            Some((best_dist, best_term)) => {
                                if dist < best_dist
                                    || (dist == best_dist && vocab_term.as_str() < best_term)
                                {
                                    best = Some((dist, vocab_term.as_str()));
                                }
                            }
                        }
                    }
                }
                if let Some((_, replacement)) = best {
                    *token = replacement.to_string();
                    candidate_terms_set.insert(replacement.to_string());
                    typo_changed = true;
                }
            }
            if typo_changed {
                applied_strategies.push("damerau_levenshtein_typo_relaxation".to_string());
            }
        }

        // 2. Rule-based rewriting in Kahn topological order.
        if !policy.rules.is_empty() {
            let ordered_indices = topological_sort_rules(&policy.rules)?;
            let mut rule_changed = false;
            for idx in ordered_indices {
                let rule = &policy.rules[idx];
                let trigger_lower = rule.trigger_term.to_lowercase();
                for token in &mut tokens {
                    if token == "[REDACTED_EMAIL]" || token == "[REDACTED_NUMBER]" {
                        continue;
                    }
                    if token.to_lowercase() == trigger_lower {
                        *token = rule.replacement_term.clone();
                        candidate_terms_set.insert(rule.replacement_term.clone());
                        rule_changed = true;
                    }
                }
            }
            if rule_changed {
                applied_strategies.push("rule_dag_expansion".to_string());
            }
        }

        // 3. Semantic fallback token expansion (skipped when tenant is in degraded mode).
        if policy.enable_semantic_fallback && !degraded {
            let mut semantic_added = Vec::new();
            for token in &tokens {
                if token == "[REDACTED_EMAIL]" || token == "[REDACTED_NUMBER]" {
                    continue;
                }
                for synonym in semantic_fallback_tokens(token) {
                    if !tokens.iter().any(|t| t.eq_ignore_ascii_case(synonym))
                        && !semantic_added.iter().any(|t: &String| t.eq_ignore_ascii_case(synonym))
                    {
                        semantic_added.push(synonym.to_string());
                        candidate_terms_set.insert(synonym.to_string());
                    }
                }
            }
            if !semantic_added.is_empty() {
                tokens.extend(semantic_added);
                applied_strategies.push("semantic_fallback".to_string());
            }
        }

        let rewritten_query = tokens.join(" ");
        let candidate_terms: Vec<String> = candidate_terms_set.into_iter().collect();

        Ok(RewriteQueryResponse {
            policy_id: policy.id,
            triggered: true,
            degraded,
            sanitized_query_hash,
            rewritten_query,
            applied_strategies,
            candidate_terms,
        })
    }

    fn append_event(
        &self,
        wtxn: &mut heed::RwTxn<'_>,
        tenant_id: &str,
        actor_id: &str,
        subject: &str,
        action: &str,
        data: serde_json::Value,
    ) -> Result<(), QueryRewriterError> {
        let now = now_unix_secs();
        let event_id = Uuid::new_v4().to_string();
        let event = CloudEventRecord {
            specversion: "1.0".to_string(),
            id: event_id.clone(),
            source: CLOUD_EVENT_SOURCE.to_string(),
            r#type: format!("{CLOUD_EVENT_TYPE_PREFIX}.{action}.v1"),
            subject: subject.to_string(),
            time: now,
            tenant_id: tenant_id.to_string(),
            actor_id: actor_id.to_string(),
            data,
        };
        let ekey = format!("{tenant_id}::{now:020}::{event_id}");
        self.events.put(wtxn, &ekey, &event)?;
        Ok(())
    }
}

fn tenant_prefix(tenant_id: &str) -> String {
    format!("{tenant_id}::")
}

fn tenant_key(tenant_id: &str, id: &str) -> String {
    format!("{tenant_id}::{id}")
}

fn validate_non_empty(field: &str, value: &str) -> Result<(), QueryRewriterError> {
    if value.trim().is_empty() {
        return Err(QueryRewriterError::InvalidInput(format!("{field} must not be empty")));
    }
    Ok(())
}

fn validate_tenant_actor(tenant_id: &str, actor_id: &str) -> Result<(), QueryRewriterError> {
    validate_non_empty("tenant_id", tenant_id)?;
    validate_non_empty("actor_id", actor_id)?;
    Ok(())
}

fn validate_policy_fields(
    name: &str,
    max_edit_distance: u8,
    fallback_hit_threshold: u32,
    rules: &[RewriteRuleNode],
) -> Result<(), QueryRewriterError> {
    validate_non_empty("name", name)?;
    if max_edit_distance > MAX_EDIT_DISTANCE_LIMIT {
        return Err(QueryRewriterError::InvalidInput(format!(
            "max_edit_distance must be <= {MAX_EDIT_DISTANCE_LIMIT}"
        )));
    }
    if !(MIN_FALLBACK_HIT_THRESHOLD..=MAX_FALLBACK_HIT_THRESHOLD).contains(&fallback_hit_threshold)
    {
        return Err(QueryRewriterError::InvalidInput(format!(
            "fallback_hit_threshold must be between {MIN_FALLBACK_HIT_THRESHOLD} and {MAX_FALLBACK_HIT_THRESHOLD}"
        )));
    }
    if !rules.is_empty() {
        let _ = topological_sort_rules(rules)?;
    }
    Ok(())
}

/// Validates rule DAG using Kahn's algorithm and returns rule indices in topological order.
fn topological_sort_rules(rules: &[RewriteRuleNode]) -> Result<Vec<usize>, QueryRewriterError> {
    let mut id_to_idx: HashMap<&str, usize> = HashMap::with_capacity(rules.len());
    for (idx, rule) in rules.iter().enumerate() {
        validate_non_empty("rule.id", &rule.id)?;
        validate_non_empty("rule.trigger_term", &rule.trigger_term)?;
        validate_non_empty("rule.replacement_term", &rule.replacement_term)?;
        if id_to_idx.insert(rule.id.as_str(), idx).is_some() {
            return Err(QueryRewriterError::InvalidInput(format!(
                "duplicate rule id: {}",
                rule.id
            )));
        }
    }

    let mut in_degree = vec![0usize; rules.len()];
    let mut dependents: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    let mut seen_edges: HashSet<(usize, usize)> = HashSet::new();

    for (idx, rule) in rules.iter().enumerate() {
        for dep_id in &rule.depends_on {
            if dep_id == &rule.id {
                return Err(QueryRewriterError::CycleDetected(format!(
                    "self-dependency on rule '{}'",
                    rule.id
                )));
            }
            let &dep_idx = id_to_idx.get(dep_id.as_str()).ok_or_else(|| {
                QueryRewriterError::InvalidInput(format!(
                    "rule '{}' depends on unknown rule '{}'",
                    rule.id, dep_id
                ))
            })?;
            if seen_edges.insert((dep_idx, idx)) {
                dependents.entry(dep_idx).or_default().push(idx);
                in_degree[idx] += 1;
            }
        }
    }

    let mut queue: VecDeque<usize> = in_degree
        .iter()
        .enumerate()
        .filter_map(|(idx, &deg)| if deg == 0 { Some(idx) } else { None })
        .collect();

    let mut ordered = Vec::with_capacity(rules.len());
    while let Some(node) = queue.pop_front() {
        ordered.push(node);
        if let Some(next_nodes) = dependents.get(&node) {
            for &next in next_nodes {
                in_degree[next] -= 1;
                if in_degree[next] == 0 {
                    queue.push_back(next);
                }
            }
        }
    }

    if ordered.len() != rules.len() {
        let cycle_nodes: Vec<&str> = rules
            .iter()
            .enumerate()
            .filter_map(|(idx, r)| if in_degree[idx] > 0 { Some(r.id.as_str()) } else { None })
            .collect();
        return Err(QueryRewriterError::CycleDetected(format!(
            "cycle involving rules: {}",
            cycle_nodes.join(", ")
        )));
    }

    Ok(ordered)
}

/// Redacts email patterns (containing `@`) and digit sequences of length >= 7.
fn redact_pii(raw: &str) -> String {
    raw.split_whitespace()
        .map(|token| {
            if token.contains('@') {
                "[REDACTED_EMAIL]".to_string()
            } else {
                let digit_count = token.chars().filter(|c| c.is_ascii_digit()).count();
                if digit_count >= 7 && has_digit_run(token, 7) {
                    "[REDACTED_NUMBER]".to_string()
                } else {
                    token.to_string()
                }
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn has_digit_run(token: &str, min_len: usize) -> bool {
    let mut run = 0usize;
    for ch in token.chars() {
        if ch.is_ascii_digit() {
            run += 1;
            if run >= min_len {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}

fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

/// Computes the Optimal String Alignment (Damerau-Levenshtein) distance.
fn damerau_levenshtein(a: &str, b: &str) -> usize {
    let a_chars: Vec<char> = a.chars().collect();
    let b_chars: Vec<char> = b.chars().collect();
    let m = a_chars.len();
    let n = b_chars.len();

    if m == 0 {
        return n;
    }
    if n == 0 {
        return m;
    }

    let mut dp = vec![vec![0usize; n + 1]; m + 1];
    for (i, row) in dp.iter_mut().enumerate().take(m + 1) {
        row[0] = i;
    }
    for (j, cell) in dp[0].iter_mut().enumerate().take(n + 1) {
        *cell = j;
    }

    for i in 1..=m {
        for j in 1..=n {
            let cost = usize::from(a_chars[i - 1] != b_chars[j - 1]);
            let deletion = dp[i - 1][j] + 1;
            let insertion = dp[i][j - 1] + 1;
            let substitution = dp[i - 1][j - 1] + cost;
            let mut best = deletion.min(insertion).min(substitution);

            if i > 1
                && j > 1
                && a_chars[i - 1] == b_chars[j - 2]
                && a_chars[i - 2] == b_chars[j - 1]
            {
                best = best.min(dp[i - 2][j - 2] + 1);
            }
            dp[i][j] = best;
        }
    }

    dp[m][n]
}

fn semantic_fallback_tokens(token: &str) -> &'static [&'static str] {
    match token.to_lowercase().as_str() {
        "meeting" => &["sync", "notes"],
        "invoice" => &["billing", "receipt"],
        "laptop" => &["notebook", "computer"],
        "auth" => &["authentication", "login"],
        "db" => &["database", "storage"],
        _ => &[],
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn sample_req(name: &str) -> CreateRewritePolicyRequest {
        CreateRewritePolicyRequest {
            name: name.to_string(),
            max_edit_distance: 2,
            fallback_hit_threshold: 3,
            enable_semantic_fallback: true,
            rules: vec![],
            pii_redaction_enabled: true,
        }
    }

    #[test]
    fn test_crud_lifecycle() {
        let dir = tempdir().expect("tempdir");
        let store = QueryRewriterStore::open(dir.path()).expect("open");
        assert_eq!(store.schema_version().expect("schema"), "1");

        let created = store
            .create("tenant-a", "actor-1", None, sample_req("Default Policy"))
            .expect("create");
        assert_eq!(created.version, 1);
        assert_eq!(created.tenant_id, "tenant-a");

        let fetched = store.get("tenant-a", &created.id).expect("get");
        assert_eq!(fetched.name, "Default Policy");

        let listed = store.list("tenant-a").expect("list");
        assert_eq!(listed.len(), 1);

        let updated = store
            .update(
                "tenant-a",
                "actor-1",
                &created.id,
                UpdateRewritePolicyRequest {
                    expected_version: 1,
                    name: Some("Updated Policy".to_string()),
                    max_edit_distance: Some(1),
                    fallback_hit_threshold: None,
                    enable_semantic_fallback: Some(false),
                    rules: None,
                    pii_redaction_enabled: None,
                },
            )
            .expect("update");
        assert_eq!(updated.version, 2);
        assert_eq!(updated.name, "Updated Policy");
        assert_eq!(updated.max_edit_distance, 1);
        assert!(!updated.enable_semantic_fallback);

        store.delete("tenant-a", "actor-1", &created.id).expect("delete");
        assert!(matches!(store.get("tenant-a", &created.id), Err(QueryRewriterError::NotFound(_))));
    }

    #[test]
    fn test_persistence_across_reopen() {
        let dir = tempdir().expect("tempdir");
        let id = {
            let store = QueryRewriterStore::open(dir.path()).expect("open 1");
            let rec = store
                .create("tenant-a", "actor-1", None, sample_req("Persistent"))
                .expect("create");
            store.set_degraded_mode("tenant-a", "actor-1", true).expect("set degraded");
            rec.id
        };

        let store2 = QueryRewriterStore::open(dir.path()).expect("open 2");
        let rec = store2.get("tenant-a", &id).expect("get after reopen");
        assert_eq!(rec.name, "Persistent");
        assert!(store2.is_degraded("tenant-a").expect("is_degraded"));
        assert!(!store2.list_events("tenant-a").expect("events").is_empty());
    }

    #[test]
    fn test_cross_tenant_idor_isolation() {
        let dir = tempdir().expect("tempdir");
        let store = QueryRewriterStore::open(dir.path()).expect("open");

        let rec_a = store
            .create("tenant-a", "actor-a", None, sample_req("Tenant A Policy"))
            .expect("create a");

        assert!(matches!(store.get("tenant-b", &rec_a.id), Err(QueryRewriterError::NotFound(_))));
        assert!(store.list("tenant-b").expect("list b").is_empty());
        assert!(matches!(
            store.delete("tenant-b", "actor-b", &rec_a.id),
            Err(QueryRewriterError::NotFound(_))
        ));
        assert!(matches!(
            store.rewrite_query(
                "tenant-b",
                &rec_a.id,
                RewriteQueryRequest {
                    raw_query: "test".to_string(),
                    initial_hits: 0,
                    vocabulary: vec![],
                }
            ),
            Err(QueryRewriterError::NotFound(_))
        ));
    }

    #[test]
    fn test_idempotency_deduplication() {
        let dir = tempdir().expect("tempdir");
        let store = QueryRewriterStore::open(dir.path()).expect("open");

        let first = store
            .create("tenant-a", "actor-1", Some("idem-123"), sample_req("Once"))
            .expect("first create");
        let second = store
            .create("tenant-a", "actor-1", Some("idem-123"), sample_req("Twice"))
            .expect("second create");

        assert_eq!(first.id, second.id);
        assert_eq!(second.name, "Once");
        assert_eq!(store.list("tenant-a").expect("list").len(), 1);
    }

    #[test]
    fn test_optimistic_lock_version_conflict() {
        let dir = tempdir().expect("tempdir");
        let store = QueryRewriterStore::open(dir.path()).expect("open");

        let created =
            store.create("tenant-a", "actor-1", None, sample_req("Lock Test")).expect("create");

        let err = store
            .update(
                "tenant-a",
                "actor-1",
                &created.id,
                UpdateRewritePolicyRequest {
                    expected_version: 99,
                    name: Some("Should Fail".to_string()),
                    max_edit_distance: None,
                    fallback_hit_threshold: None,
                    enable_semantic_fallback: None,
                    rules: None,
                    pii_redaction_enabled: None,
                },
            )
            .expect_err("expected version conflict");

        assert!(matches!(err, QueryRewriterError::VersionConflict { expected: 99, actual: 1 }));
    }

    #[test]
    fn test_kahn_dag_cycle_detection() {
        let dir = tempdir().expect("tempdir");
        let store = QueryRewriterStore::open(dir.path()).expect("open");

        let mut req = sample_req("Cyclic Policy");
        req.rules = vec![
            RewriteRuleNode {
                id: "r1".to_string(),
                trigger_term: "foo".to_string(),
                replacement_term: "bar".to_string(),
                depends_on: vec!["r2".to_string()],
            },
            RewriteRuleNode {
                id: "r2".to_string(),
                trigger_term: "bar".to_string(),
                replacement_term: "baz".to_string(),
                depends_on: vec!["r1".to_string()],
            },
        ];

        let err = store.create("tenant-a", "actor-1", None, req).expect_err("expected cycle");
        assert!(matches!(err, QueryRewriterError::CycleDetected(_)));
    }

    #[test]
    fn test_threshold_trigger_vs_skip() {
        let dir = tempdir().expect("tempdir");
        let store = QueryRewriterStore::open(dir.path()).expect("open");
        let policy =
            store.create("tenant-a", "actor-1", None, sample_req("Threshold")).expect("create");

        let skipped = store
            .rewrite_query(
                "tenant-a",
                &policy.id,
                RewriteQueryRequest {
                    raw_query: "mteeting".to_string(),
                    initial_hits: 3,
                    vocabulary: vec!["meeting".to_string()],
                },
            )
            .expect("rewrite skip");
        assert!(!skipped.triggered);
        assert_eq!(skipped.rewritten_query, "mteeting");
        assert!(skipped.applied_strategies.is_empty());

        let triggered = store
            .rewrite_query(
                "tenant-a",
                &policy.id,
                RewriteQueryRequest {
                    raw_query: "mteeting".to_string(),
                    initial_hits: 2,
                    vocabulary: vec!["meeting".to_string()],
                },
            )
            .expect("rewrite trigger");
        assert!(triggered.triggered);
        assert!(triggered.rewritten_query.contains("meeting"));
    }

    #[test]
    fn test_damerau_levenshtein_typo_relaxation_and_rules() {
        let dir = tempdir().expect("tempdir");
        let store = QueryRewriterStore::open(dir.path()).expect("open");

        let mut req = sample_req("Typo + Rules");
        req.rules = vec![
            RewriteRuleNode {
                id: "r1".to_string(),
                trigger_term: "invocie".to_string(),
                replacement_term: "invoice".to_string(),
                depends_on: vec![],
            },
            RewriteRuleNode {
                id: "r2".to_string(),
                trigger_term: "invoice".to_string(),
                replacement_term: "receipt".to_string(),
                depends_on: vec!["r1".to_string()],
            },
        ];
        let policy = store.create("tenant-a", "actor-1", None, req).expect("create");

        // "recieve" -> transposition of "ei" -> "receive" (distance 1)
        let resp = store
            .rewrite_query(
                "tenant-a",
                &policy.id,
                RewriteQueryRequest {
                    raw_query: "recieve invocie".to_string(),
                    initial_hits: 0,
                    vocabulary: vec!["receive".to_string()],
                },
            )
            .expect("rewrite");

        assert!(resp.triggered);
        assert_eq!(resp.rewritten_query, "receive receipt");
        assert!(resp
            .applied_strategies
            .contains(&"damerau_levenshtein_typo_relaxation".to_string()));
        assert!(resp.applied_strategies.contains(&"rule_dag_expansion".to_string()));
    }

    #[test]
    fn test_pii_redaction_and_sha256_hash() {
        let dir = tempdir().expect("tempdir");
        let store = QueryRewriterStore::open(dir.path()).expect("open");
        let policy =
            store.create("tenant-a", "actor-1", None, sample_req("PII Safe")).expect("create");

        let resp = store
            .rewrite_query(
                "tenant-a",
                &policy.id,
                RewriteQueryRequest {
                    raw_query: "invoice alice@example.com 9876543210".to_string(),
                    initial_hits: 0,
                    vocabulary: vec![],
                },
            )
            .expect("rewrite");

        assert!(!resp.rewritten_query.contains("alice@example.com"));
        assert!(!resp.rewritten_query.contains("9876543210"));
        assert!(resp.rewritten_query.contains("[REDACTED_EMAIL]"));
        assert!(resp.rewritten_query.contains("[REDACTED_NUMBER]"));

        let expected_hash = sha256_hex("invoice [REDACTED_EMAIL] [REDACTED_NUMBER]");
        assert_eq!(resp.sanitized_query_hash, expected_hash);
    }

    #[test]
    fn test_degraded_mode_skips_semantic_fallback() {
        let dir = tempdir().expect("tempdir");
        let store = QueryRewriterStore::open(dir.path()).expect("open");
        let policy =
            store.create("tenant-a", "actor-1", None, sample_req("Semantic")).expect("create");

        let normal = store
            .rewrite_query(
                "tenant-a",
                &policy.id,
                RewriteQueryRequest {
                    raw_query: "meeting".to_string(),
                    initial_hits: 0,
                    vocabulary: vec![],
                },
            )
            .expect("normal rewrite");
        assert!(!normal.degraded);
        assert!(normal.applied_strategies.contains(&"semantic_fallback".to_string()));
        assert!(normal.rewritten_query.contains("sync"));

        store.set_degraded_mode("tenant-a", "actor-1", true).expect("enable degraded");

        let degraded = store
            .rewrite_query(
                "tenant-a",
                &policy.id,
                RewriteQueryRequest {
                    raw_query: "meeting".to_string(),
                    initial_hits: 0,
                    vocabulary: vec![],
                },
            )
            .expect("degraded rewrite");
        assert!(degraded.degraded);
        assert!(!degraded.applied_strategies.contains(&"semantic_fallback".to_string()));
        assert_eq!(degraded.rewritten_query, "meeting");
    }

    #[test]
    fn test_cascading_delete_no_resurrection_and_event_survival() {
        let dir = tempdir().expect("tempdir");
        let store = QueryRewriterStore::open(dir.path()).expect("open");

        let policy = store
            .create("tenant-a", "actor-1", Some("idem-del"), sample_req("Temp"))
            .expect("create");
        store.delete("tenant-a", "actor-1", &policy.id).expect("delete");

        // Record is gone and cannot be read.
        assert!(matches!(store.get("tenant-a", &policy.id), Err(QueryRewriterError::NotFound(_))));

        // Reusing the same idempotency key creates a brand-new policy instead of resurrecting.
        let recreated = store
            .create("tenant-a", "actor-1", Some("idem-del"), sample_req("New"))
            .expect("recreate");
        assert_ne!(recreated.id, policy.id);

        // CloudEvents remain intact including policy_deleted.
        let events = store.list_events("tenant-a").expect("list events");
        assert!(events
            .iter()
            .any(|e| e.r#type.ends_with(".policy_created.v1") && e.subject == policy.id));
        assert!(events
            .iter()
            .any(|e| e.r#type.ends_with(".policy_deleted.v1") && e.subject == policy.id));
    }

    #[test]
    fn test_validation_bounds() {
        let dir = tempdir().expect("tempdir");
        let store = QueryRewriterStore::open(dir.path()).expect("open");

        let mut bad_dist = sample_req("Bad Dist");
        bad_dist.max_edit_distance = 4;
        assert!(matches!(
            store.create("tenant-a", "actor-1", None, bad_dist),
            Err(QueryRewriterError::InvalidInput(_))
        ));

        let mut bad_thresh = sample_req("Bad Thresh");
        bad_thresh.fallback_hit_threshold = 0;
        assert!(matches!(
            store.create("tenant-a", "actor-1", None, bad_thresh),
            Err(QueryRewriterError::InvalidInput(_))
        ));

        let mut bad_thresh_hi = sample_req("Bad Thresh Hi");
        bad_thresh_hi.fallback_hit_threshold = 11;
        assert!(matches!(
            store.create("tenant-a", "actor-1", None, bad_thresh_hi),
            Err(QueryRewriterError::InvalidInput(_))
        ));
    }
}
