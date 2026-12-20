//! R24-F48: Visual E-Commerce Merchandising & Pinning Studio.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use heed::types::{SerdeJson, Str};
use heed::{Database, Env, EnvOpenOptions, WithoutTls};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub const SCHEMA_VERSION: &str = "20261219_batch10_f48_v1";
pub const EVENT_TYPE: &str = "com.strataiq.r24.visual_e_commerce_merchandising_pinning_studio.v1";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum MerchandisingError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("storage error: {0}")]
    Storage(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MerchRule {
    pub rule_id: String,
    pub action: String,
    pub doc_id: String,
    pub pin_position: Option<usize>,
    pub boost_factor: Option<f64>,
    pub depends_on: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MerchRuleSetRecord {
    pub id: String,
    pub tenant_id: String,
    pub ruleset_name: String,
    pub query_pattern: String,
    pub rules: Vec<MerchRule>,
    pub topological_order: Vec<String>,
    pub ruleset_digest_sha256: String,
    pub version: u64,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CreateMerchRuleSetInput {
    pub id: Option<String>,
    pub ruleset_name: String,
    pub query_pattern: String,
    pub rules: Vec<MerchRule>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct UpdateMerchRuleSetInput {
    pub expected_version: u64,
    pub ruleset_name: Option<String>,
    pub query_pattern: Option<String>,
    pub rules: Option<Vec<MerchRule>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MerchCandidate {
    pub doc_id: String,
    pub base_score: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ApplyMerchInput {
    pub candidates: Vec<MerchCandidate>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MerchRankedDoc {
    pub doc_id: String,
    pub final_score: f64,
    pub pinned: bool,
    pub buried: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ApplyMerchResult {
    pub ruleset_id: String,
    pub ranked: Vec<MerchRankedDoc>,
    pub rules_applied: usize,
    pub degraded_mode: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DegradedModeState {
    pub tenant_id: String,
    pub degraded: bool,
    pub reason: Option<String>,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CloudEventEnvelope {
    pub id: String,
    pub specversion: String,
    pub event_type: String,
    pub source: String,
    pub subject: String,
    pub tenant_id: String,
    pub schema_version: String,
    pub time_ms: u64,
    pub data: serde_json::Value,
}

pub struct MerchandisingStore {
    env: Env<WithoutTls>,
    rulesets_db: Database<'static, Str, SerdeJson<MerchRuleSetRecord>>,
    idempotency_db: Database<'static, Str, Str>,
    events_db: Database<'static, Str, SerdeJson<CloudEventEnvelope>>,
    state_db: Database<'static, Str, SerdeJson<DegradedModeState>>,
}

impl MerchandisingStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, MerchandisingError> {
        let dir = path.as_ref();
        fs::create_dir_all(dir).map_err(|e| MerchandisingError::Storage(e.to_string()))?;

        let mut opts = EnvOpenOptions::new().read_txn_without_tls();
        opts.map_size(64 * 1024 * 1024).max_dbs(12);
        let env =
            unsafe { opts.open(dir) }.map_err(|e| MerchandisingError::Storage(e.to_string()))?;

        let wtxn = env.write_txn().map_err(|e| MerchandisingError::Storage(e.to_string()))?;
        let heed::CommitOrAbort::Commit((rulesets_db, idempotency_db, events_db, state_db)) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, heed::Error> {
                let rulesets = dbo.create_database(wtxn, Some("rulesets"))?;
                let idempotency = dbo.create_database(wtxn, Some("idempotency"))?;
                let events = dbo.create_database(wtxn, Some("events"))?;
                let state = dbo.create_database(wtxn, Some("state"))?;
                Ok(heed::CommitOrAbort::<_, ()>::Commit((rulesets, idempotency, events, state)))
            })
            .map_err(|e| MerchandisingError::Storage(e.to_string()))?
        else {
            return Err(MerchandisingError::Storage("lmdb init aborted".to_string()));
        };

        Ok(Self { env, rulesets_db, idempotency_db, events_db, state_db })
    }

    pub fn create_ruleset(
        &self,
        tenant_id: &str,
        idempotency_key: Option<&str>,
        input: CreateMerchRuleSetInput,
    ) -> Result<(MerchRuleSetRecord, bool), MerchandisingError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("ruleset_name", &input.ruleset_name)?;
        validate_non_empty("query_pattern", &input.query_pattern)?;

        let topological_order = validate_rules_and_toposort(&input.rules)?;
        let digest = compute_ruleset_digest(
            &input.ruleset_name,
            &input.query_pattern,
            &input.rules,
            &topological_order,
        )?;

        let mut wtxn =
            self.env.write_txn().map_err(|e| MerchandisingError::Storage(e.to_string()))?;

        if let Some(idem_key) = idempotency_key {
            validate_non_empty("idempotency_key", idem_key)?;
            let composite_idem = idempotency_storage_key(tenant_id, idem_key);
            if let Some(existing_id) = self
                .idempotency_db
                .get(&wtxn, &composite_idem)
                .map_err(|e| MerchandisingError::Storage(e.to_string()))?
            {
                let existing_key = ruleset_storage_key(tenant_id, existing_id);
                if let Some(record) = self
                    .rulesets_db
                    .get(&wtxn, &existing_key)
                    .map_err(|e| MerchandisingError::Storage(e.to_string()))?
                {
                    return Ok((record, false));
                }
            }
        }

        let id = match input.id {
            Some(ref provided) => {
                validate_non_empty("id", provided)?;
                provided.clone()
            }
            None => Uuid::new_v4().to_string(),
        };

        let storage_key = ruleset_storage_key(tenant_id, &id);
        if self
            .rulesets_db
            .get(&wtxn, &storage_key)
            .map_err(|e| MerchandisingError::Storage(e.to_string()))?
            .is_some()
        {
            return Err(MerchandisingError::Conflict(format!(
                "ruleset '{id}' already exists for tenant '{tenant_id}'"
            )));
        }

        let now = now_ms();
        let record = MerchRuleSetRecord {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            ruleset_name: input.ruleset_name,
            query_pattern: input.query_pattern,
            rules: input.rules,
            topological_order,
            ruleset_digest_sha256: digest,
            version: 1,
            created_at_ms: now,
            updated_at_ms: now,
        };

        self.rulesets_db
            .put(&mut wtxn, &storage_key, &record)
            .map_err(|e| MerchandisingError::Storage(e.to_string()))?;

        if let Some(idem_key) = idempotency_key {
            let composite_idem = idempotency_storage_key(tenant_id, idem_key);
            self.idempotency_db
                .put(&mut wtxn, &composite_idem, &id)
                .map_err(|e| MerchandisingError::Storage(e.to_string()))?;
        }

        let event = build_event(
            tenant_id,
            &id,
            "ruleset.created",
            now,
            serde_json::json!({
                "ruleset_id": record.id,
                "version": record.version,
                "ruleset_digest_sha256": record.ruleset_digest_sha256,
            }),
        );
        self.events_db
            .put(&mut wtxn, &event_storage_key(tenant_id, now, &event.id), &event)
            .map_err(|e| MerchandisingError::Storage(e.to_string()))?;

        wtxn.commit().map_err(|e| MerchandisingError::Storage(e.to_string()))?;

        Ok((record, true))
    }

    pub fn get_ruleset(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<MerchRuleSetRecord, MerchandisingError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("id", id)?;

        let rtxn = self.env.read_txn().map_err(|e| MerchandisingError::Storage(e.to_string()))?;
        let key = ruleset_storage_key(tenant_id, id);
        self.rulesets_db
            .get(&rtxn, &key)
            .map_err(|e| MerchandisingError::Storage(e.to_string()))?
            .ok_or_else(|| {
                MerchandisingError::NotFound(format!(
                    "ruleset '{id}' not found for tenant '{tenant_id}'"
                ))
            })
    }

    pub fn list_rulesets(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<MerchRuleSetRecord>, MerchandisingError> {
        validate_non_empty("tenant_id", tenant_id)?;

        let rtxn = self.env.read_txn().map_err(|e| MerchandisingError::Storage(e.to_string()))?;
        let prefix = tenant_prefix(tenant_id);
        let mut results = Vec::new();
        let iter = self
            .rulesets_db
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| MerchandisingError::Storage(e.to_string()))?;
        for item in iter {
            let (_, record) = item.map_err(|e| MerchandisingError::Storage(e.to_string()))?;
            results.push(record);
        }
        results.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(results)
    }

    pub fn update_ruleset(
        &self,
        tenant_id: &str,
        id: &str,
        input: UpdateMerchRuleSetInput,
    ) -> Result<MerchRuleSetRecord, MerchandisingError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("id", id)?;

        let mut wtxn =
            self.env.write_txn().map_err(|e| MerchandisingError::Storage(e.to_string()))?;
        let key = ruleset_storage_key(tenant_id, id);
        let mut record = self
            .rulesets_db
            .get(&wtxn, &key)
            .map_err(|e| MerchandisingError::Storage(e.to_string()))?
            .ok_or_else(|| {
                MerchandisingError::NotFound(format!(
                    "ruleset '{id}' not found for tenant '{tenant_id}'"
                ))
            })?;

        if record.version != input.expected_version {
            return Err(MerchandisingError::Conflict(format!(
                "version mismatch for ruleset '{id}': expected {}, actual {}",
                input.expected_version, record.version
            )));
        }

        if let Some(name) = input.ruleset_name {
            validate_non_empty("ruleset_name", &name)?;
            record.ruleset_name = name;
        }
        if let Some(pattern) = input.query_pattern {
            validate_non_empty("query_pattern", &pattern)?;
            record.query_pattern = pattern;
        }
        if let Some(rules) = input.rules {
            let topo = validate_rules_and_toposort(&rules)?;
            record.rules = rules;
            record.topological_order = topo;
        }

        record.ruleset_digest_sha256 = compute_ruleset_digest(
            &record.ruleset_name,
            &record.query_pattern,
            &record.rules,
            &record.topological_order,
        )?;
        record.version += 1;
        record.updated_at_ms = now_ms();

        self.rulesets_db
            .put(&mut wtxn, &key, &record)
            .map_err(|e| MerchandisingError::Storage(e.to_string()))?;

        let event = build_event(
            tenant_id,
            id,
            "ruleset.updated",
            record.updated_at_ms,
            serde_json::json!({
                "ruleset_id": record.id,
                "version": record.version,
                "ruleset_digest_sha256": record.ruleset_digest_sha256,
            }),
        );
        self.events_db
            .put(&mut wtxn, &event_storage_key(tenant_id, record.updated_at_ms, &event.id), &event)
            .map_err(|e| MerchandisingError::Storage(e.to_string()))?;

        wtxn.commit().map_err(|e| MerchandisingError::Storage(e.to_string()))?;

        Ok(record)
    }

    pub fn delete_ruleset(&self, tenant_id: &str, id: &str) -> Result<(), MerchandisingError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("id", id)?;

        let mut wtxn =
            self.env.write_txn().map_err(|e| MerchandisingError::Storage(e.to_string()))?;
        let key = ruleset_storage_key(tenant_id, id);
        let existed = self
            .rulesets_db
            .delete(&mut wtxn, &key)
            .map_err(|e| MerchandisingError::Storage(e.to_string()))?;
        if !existed {
            return Err(MerchandisingError::NotFound(format!(
                "ruleset '{id}' not found for tenant '{tenant_id}'"
            )));
        }

        // Cascade delete idempotency entries referencing this ruleset.
        let prefix = tenant_prefix(tenant_id);
        let mut keys_to_delete = Vec::new();
        {
            let iter = self
                .idempotency_db
                .prefix_iter(&wtxn, &prefix)
                .map_err(|e| MerchandisingError::Storage(e.to_string()))?;
            for item in iter {
                let (k, target_id) =
                    item.map_err(|e| MerchandisingError::Storage(e.to_string()))?;
                if target_id == id {
                    keys_to_delete.push(k.to_string());
                }
            }
        }
        for k in keys_to_delete {
            self.idempotency_db
                .delete(&mut wtxn, &k)
                .map_err(|e| MerchandisingError::Storage(e.to_string()))?;
        }

        let now = now_ms();
        let event = build_event(
            tenant_id,
            id,
            "ruleset.deleted",
            now,
            serde_json::json!({
                "ruleset_id": id,
            }),
        );
        self.events_db
            .put(&mut wtxn, &event_storage_key(tenant_id, now, &event.id), &event)
            .map_err(|e| MerchandisingError::Storage(e.to_string()))?;

        wtxn.commit().map_err(|e| MerchandisingError::Storage(e.to_string()))?;

        Ok(())
    }

    pub fn apply_rules(
        &self,
        tenant_id: &str,
        ruleset_id: &str,
        input: ApplyMerchInput,
    ) -> Result<ApplyMerchResult, MerchandisingError> {
        let record = self.get_ruleset(tenant_id, ruleset_id)?;
        let degraded = self.is_degraded(tenant_id)?;

        for candidate in &input.candidates {
            validate_non_empty("doc_id", &candidate.doc_id)?;
            if !candidate.base_score.is_finite() {
                return Err(MerchandisingError::Validation(format!(
                    "candidate '{}' has non-finite base_score",
                    candidate.doc_id
                )));
            }
        }

        if degraded {
            let mut ranked: Vec<MerchRankedDoc> = input
                .candidates
                .into_iter()
                .map(|c| MerchRankedDoc {
                    doc_id: c.doc_id,
                    final_score: c.base_score,
                    pinned: false,
                    buried: false,
                })
                .collect();
            ranked.sort_by(|a, b| {
                b.final_score.total_cmp(&a.final_score).then_with(|| a.doc_id.cmp(&b.doc_id))
            });
            return Ok(ApplyMerchResult {
                ruleset_id: record.id,
                ranked,
                rules_applied: 0,
                degraded_mode: true,
            });
        }

        let rule_map: HashMap<&str, &MerchRule> =
            record.rules.iter().map(|r| (r.rule_id.as_str(), r)).collect();

        let mut doc_state: HashMap<String, (f64, Option<usize>, bool)> = HashMap::new();
        for c in input.candidates {
            doc_state.insert(c.doc_id, (c.base_score, None, false));
        }

        let mut rules_applied = 0usize;
        for rule_id in &record.topological_order {
            if let Some(rule) = rule_map.get(rule_id.as_str()) {
                if let Some((score, pin_pos, buried)) = doc_state.get_mut(&rule.doc_id) {
                    match rule.action.as_str() {
                        "BOOST" => {
                            let factor = rule.boost_factor.unwrap_or(1.0);
                            *score *= factor;
                            rules_applied += 1;
                        }
                        "BURY" => {
                            *buried = true;
                            *pin_pos = None;
                            rules_applied += 1;
                        }
                        "PIN" => {
                            *pin_pos = rule.pin_position;
                            *buried = false;
                            rules_applied += 1;
                        }
                        _ => {}
                    }
                }
            }
        }

        let mut pinned_items: Vec<(usize, MerchRankedDoc)> = Vec::new();
        let mut unpinned_items: Vec<MerchRankedDoc> = Vec::new();

        for (doc_id, (final_score, pin_pos, buried)) in doc_state {
            if let Some(pos) = pin_pos {
                pinned_items.push((
                    pos,
                    MerchRankedDoc { doc_id, final_score, pinned: true, buried: false },
                ));
            } else {
                unpinned_items.push(MerchRankedDoc { doc_id, final_score, pinned: false, buried });
            }
        }

        unpinned_items.sort_by(|a, b| {
            a.buried
                .cmp(&b.buried)
                .then_with(|| b.final_score.total_cmp(&a.final_score))
                .then_with(|| a.doc_id.cmp(&b.doc_id))
        });

        pinned_items.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.doc_id.cmp(&b.1.doc_id)));

        let mut ranked = unpinned_items;
        for (pos, item) in pinned_items {
            let target = pos.min(ranked.len());
            ranked.insert(target, item);
        }

        Ok(ApplyMerchResult { ruleset_id: record.id, ranked, rules_applied, degraded_mode: false })
    }

    pub fn set_degraded_mode(
        &self,
        tenant_id: &str,
        degraded: bool,
        reason: Option<String>,
    ) -> Result<DegradedModeState, MerchandisingError> {
        validate_non_empty("tenant_id", tenant_id)?;

        let state = DegradedModeState {
            tenant_id: tenant_id.to_string(),
            degraded,
            reason,
            updated_at_ms: now_ms(),
        };

        let mut wtxn =
            self.env.write_txn().map_err(|e| MerchandisingError::Storage(e.to_string()))?;
        self.state_db
            .put(&mut wtxn, tenant_id, &state)
            .map_err(|e| MerchandisingError::Storage(e.to_string()))?;

        let event = build_event(
            tenant_id,
            tenant_id,
            "tenant.degraded_mode.updated",
            state.updated_at_ms,
            serde_json::json!({
                "degraded": state.degraded,
                "reason": state.reason,
            }),
        );
        self.events_db
            .put(&mut wtxn, &event_storage_key(tenant_id, state.updated_at_ms, &event.id), &event)
            .map_err(|e| MerchandisingError::Storage(e.to_string()))?;

        wtxn.commit().map_err(|e| MerchandisingError::Storage(e.to_string()))?;

        Ok(state)
    }

    pub fn is_degraded(&self, tenant_id: &str) -> Result<bool, MerchandisingError> {
        validate_non_empty("tenant_id", tenant_id)?;

        let rtxn = self.env.read_txn().map_err(|e| MerchandisingError::Storage(e.to_string()))?;
        Ok(self
            .state_db
            .get(&rtxn, tenant_id)
            .map_err(|e| MerchandisingError::Storage(e.to_string()))?
            .map(|s| s.degraded)
            .unwrap_or(false))
    }

    pub fn list_events(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<CloudEventEnvelope>, MerchandisingError> {
        validate_non_empty("tenant_id", tenant_id)?;

        let rtxn = self.env.read_txn().map_err(|e| MerchandisingError::Storage(e.to_string()))?;
        let prefix = tenant_prefix(tenant_id);
        let mut events = Vec::new();
        let iter = self
            .events_db
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| MerchandisingError::Storage(e.to_string()))?;
        for item in iter {
            let (_, ev) = item.map_err(|e| MerchandisingError::Storage(e.to_string()))?;
            events.push(ev);
        }
        Ok(events)
    }
}

fn validate_non_empty(field: &str, value: &str) -> Result<(), MerchandisingError> {
    if value.trim().is_empty() {
        return Err(MerchandisingError::Validation(format!("{field} must not be empty")));
    }
    Ok(())
}

fn validate_rules_and_toposort(rules: &[MerchRule]) -> Result<Vec<String>, MerchandisingError> {
    let mut rule_ids = HashSet::with_capacity(rules.len());
    let mut used_pin_positions = HashSet::new();

    for rule in rules {
        validate_non_empty("rule_id", &rule.rule_id)?;
        validate_non_empty("doc_id", &rule.doc_id)?;

        if !rule_ids.insert(rule.rule_id.as_str()) {
            return Err(MerchandisingError::Validation(format!(
                "duplicate rule_id '{}'",
                rule.rule_id
            )));
        }

        match rule.action.as_str() {
            "PIN" => {
                let pos = rule.pin_position.ok_or_else(|| {
                    MerchandisingError::Validation(format!(
                        "PIN rule '{}' requires pin_position",
                        rule.rule_id
                    ))
                })?;
                if !used_pin_positions.insert(pos) {
                    return Err(MerchandisingError::Validation(format!(
                        "duplicate pin_position {pos} in ruleset"
                    )));
                }
            }
            "BOOST" => {
                let factor = rule.boost_factor.ok_or_else(|| {
                    MerchandisingError::Validation(format!(
                        "BOOST rule '{}' requires boost_factor",
                        rule.rule_id
                    ))
                })?;
                if !factor.is_finite() || factor <= 0.0 {
                    return Err(MerchandisingError::Validation(format!(
                        "BOOST rule '{}' requires finite positive boost_factor",
                        rule.rule_id
                    )));
                }
            }
            "BURY" => {
                if let Some(factor) = rule.boost_factor {
                    if !factor.is_finite() || factor <= 0.0 {
                        return Err(MerchandisingError::Validation(format!(
                            "BURY rule '{}' has invalid boost_factor",
                            rule.rule_id
                        )));
                    }
                }
            }
            other => {
                return Err(MerchandisingError::Validation(format!(
                    "unsupported rule action '{other}' for rule '{}'",
                    rule.rule_id
                )));
            }
        }
    }

    // Kahn's algorithm for DAG validation and deterministic topological ordering.
    let mut indegree: HashMap<&str, usize> =
        rules.iter().map(|r| (r.rule_id.as_str(), 0usize)).collect();
    let mut adjacency: HashMap<&str, Vec<&str>> =
        rules.iter().map(|r| (r.rule_id.as_str(), Vec::new())).collect();

    for rule in rules {
        let mut seen_deps = HashSet::new();
        for dep in &rule.depends_on {
            if !rule_ids.contains(dep.as_str()) {
                return Err(MerchandisingError::Validation(format!(
                    "rule '{}' depends on unknown rule '{dep}'",
                    rule.rule_id
                )));
            }
            if dep == &rule.rule_id {
                return Err(MerchandisingError::Validation(format!(
                    "dependency cycle detected involving rule '{}'",
                    rule.rule_id
                )));
            }
            if seen_deps.insert(dep.as_str()) {
                if let Some(children) = adjacency.get_mut(dep.as_str()) {
                    children.push(rule.rule_id.as_str());
                }
                if let Some(deg) = indegree.get_mut(rule.rule_id.as_str()) {
                    *deg += 1;
                }
            }
        }
    }

    let mut ready: BTreeSet<&str> =
        indegree.iter().filter_map(|(&id, &deg)| if deg == 0 { Some(id) } else { None }).collect();

    let mut order = Vec::with_capacity(rules.len());
    while let Some(current) = ready.pop_first() {
        order.push(current.to_string());
        if let Some(children) = adjacency.get(current) {
            for &child in children {
                if let Some(deg) = indegree.get_mut(child) {
                    *deg -= 1;
                    if *deg == 0 {
                        ready.insert(child);
                    }
                }
            }
        }
    }

    if order.len() != rules.len() {
        return Err(MerchandisingError::Validation(
            "dependency cycle detected in ruleset".to_string(),
        ));
    }

    Ok(order)
}

fn compute_ruleset_digest(
    ruleset_name: &str,
    query_pattern: &str,
    rules: &[MerchRule],
    topological_order: &[String],
) -> Result<String, MerchandisingError> {
    let payload = serde_json::json!({
        "schema_version": SCHEMA_VERSION,
        "ruleset_name": ruleset_name,
        "query_pattern": query_pattern,
        "rules": rules,
        "topological_order": topological_order,
    });
    let serialized =
        serde_json::to_vec(&payload).map_err(|e| MerchandisingError::Storage(e.to_string()))?;
    let mut hasher = Sha256::new();
    hasher.update(serialized);
    Ok(hex::encode(hasher.finalize()))
}

fn build_event(
    tenant_id: &str,
    subject: &str,
    action: &str,
    time_ms: u64,
    data: serde_json::Value,
) -> CloudEventEnvelope {
    CloudEventEnvelope {
        id: Uuid::new_v4().to_string(),
        specversion: "1.0".to_string(),
        event_type: EVENT_TYPE.to_string(),
        source: format!("granola-merchandising-studio/{action}"),
        subject: subject.to_string(),
        tenant_id: tenant_id.to_string(),
        schema_version: SCHEMA_VERSION.to_string(),
        time_ms,
        data,
    }
}

fn tenant_prefix(tenant_id: &str) -> String {
    format!("{tenant_id}\0")
}

fn ruleset_storage_key(tenant_id: &str, id: &str) -> String {
    format!("{tenant_id}\0{id}")
}

fn idempotency_storage_key(tenant_id: &str, key: &str) -> String {
    format!("{tenant_id}\0{key}")
}

fn event_storage_key(tenant_id: &str, time_ms: u64, event_id: &str) -> String {
    format!("{tenant_id}\0{time_ms:020}\0{event_id}")
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn open_temp_store() -> (TempDir, MerchandisingStore) {
        let dir = TempDir::new().expect("create temp dir");
        let store = MerchandisingStore::open(dir.path()).expect("open store");
        (dir, store)
    }

    fn sample_rule_pin(rule_id: &str, doc_id: &str, pos: usize) -> MerchRule {
        MerchRule {
            rule_id: rule_id.to_string(),
            action: "PIN".to_string(),
            doc_id: doc_id.to_string(),
            pin_position: Some(pos),
            boost_factor: None,
            depends_on: Vec::new(),
        }
    }

    fn sample_rule_boost(rule_id: &str, doc_id: &str, factor: f64) -> MerchRule {
        MerchRule {
            rule_id: rule_id.to_string(),
            action: "BOOST".to_string(),
            doc_id: doc_id.to_string(),
            pin_position: None,
            boost_factor: Some(factor),
            depends_on: Vec::new(),
        }
    }

    fn sample_rule_bury(rule_id: &str, doc_id: &str) -> MerchRule {
        MerchRule {
            rule_id: rule_id.to_string(),
            action: "BURY".to_string(),
            doc_id: doc_id.to_string(),
            pin_position: None,
            boost_factor: None,
            depends_on: Vec::new(),
        }
    }

    #[test]
    fn crud_and_reopen_persistence() {
        let dir = TempDir::new().expect("temp dir");
        let created = {
            let store = MerchandisingStore::open(dir.path()).expect("open");
            let input = CreateMerchRuleSetInput {
                id: Some("rs-1".to_string()),
                ruleset_name: "Winter Sale".to_string(),
                query_pattern: "jacket*".to_string(),
                rules: vec![sample_rule_pin("r1", "sku-a", 0)],
            };
            let (rec, is_new) =
                store.create_ruleset("tenant-a", Some("idem-1"), input).expect("create");
            assert!(is_new);
            assert_eq!(rec.version, 1);
            rec
        };

        let store = MerchandisingStore::open(dir.path()).expect("reopen");
        let fetched = store.get_ruleset("tenant-a", "rs-1").expect("get");
        assert_eq!(fetched.id, created.id);
        assert_eq!(fetched.ruleset_digest_sha256, created.ruleset_digest_sha256);

        let listed = store.list_rulesets("tenant-a").expect("list");
        assert_eq!(listed.len(), 1);

        let updated = store
            .update_ruleset(
                "tenant-a",
                "rs-1",
                UpdateMerchRuleSetInput {
                    expected_version: 1,
                    ruleset_name: Some("Winter Sale v2".to_string()),
                    query_pattern: None,
                    rules: None,
                },
            )
            .expect("update");
        assert_eq!(updated.version, 2);
        assert_eq!(updated.ruleset_name, "Winter Sale v2");
    }

    #[test]
    fn kahn_dag_cycle_rejected() {
        let (_dir, store) = open_temp_store();
        let rules = vec![
            MerchRule {
                rule_id: "r1".to_string(),
                action: "BOOST".to_string(),
                doc_id: "d1".to_string(),
                pin_position: None,
                boost_factor: Some(1.5),
                depends_on: vec!["r2".to_string()],
            },
            MerchRule {
                rule_id: "r2".to_string(),
                action: "BOOST".to_string(),
                doc_id: "d2".to_string(),
                pin_position: None,
                boost_factor: Some(2.0),
                depends_on: vec!["r1".to_string()],
            },
        ];

        let err = store
            .create_ruleset(
                "tenant-a",
                None,
                CreateMerchRuleSetInput {
                    id: None,
                    ruleset_name: "Cyclic".to_string(),
                    query_pattern: "shoes".to_string(),
                    rules,
                },
            )
            .expect_err("cycle must fail");
        assert!(matches!(err, MerchandisingError::Validation(_)));
    }

    #[test]
    fn kahn_dag_unknown_dependency_rejected() {
        let (_dir, store) = open_temp_store();
        let rules = vec![MerchRule {
            rule_id: "r1".to_string(),
            action: "BOOST".to_string(),
            doc_id: "d1".to_string(),
            pin_position: None,
            boost_factor: Some(1.2),
            depends_on: vec!["missing".to_string()],
        }];

        let err = store
            .create_ruleset(
                "tenant-a",
                None,
                CreateMerchRuleSetInput {
                    id: None,
                    ruleset_name: "Bad Dep".to_string(),
                    query_pattern: "hats".to_string(),
                    rules,
                },
            )
            .expect_err("unknown dependency must fail");
        assert!(matches!(err, MerchandisingError::Validation(_)));
    }

    #[test]
    fn duplicate_pin_position_rejected() {
        let (_dir, store) = open_temp_store();
        let err = store
            .create_ruleset(
                "tenant-a",
                None,
                CreateMerchRuleSetInput {
                    id: None,
                    ruleset_name: "Dup Pins".to_string(),
                    query_pattern: "boots".to_string(),
                    rules: vec![sample_rule_pin("r1", "d1", 1), sample_rule_pin("r2", "d2", 1)],
                },
            )
            .expect_err("duplicate pin position must fail");
        assert!(matches!(err, MerchandisingError::Validation(_)));
    }

    #[test]
    fn pin_boost_bury_deterministic_ranking() {
        let (_dir, store) = open_temp_store();
        let (rec, _) = store
            .create_ruleset(
                "tenant-a",
                None,
                CreateMerchRuleSetInput {
                    id: Some("rank-rs".to_string()),
                    ruleset_name: "Promo".to_string(),
                    query_pattern: "sneakers".to_string(),
                    rules: vec![
                        sample_rule_boost("r_boost", "d_mid", 3.0),
                        sample_rule_bury("r_bury", "d_top"),
                        MerchRule {
                            rule_id: "r_pin".to_string(),
                            action: "PIN".to_string(),
                            doc_id: "d_low".to_string(),
                            pin_position: Some(0),
                            boost_factor: None,
                            depends_on: vec!["r_boost".to_string()],
                        },
                    ],
                },
            )
            .expect("create ruleset");
        assert_eq!(rec.topological_order, vec!["r_boost", "r_bury", "r_pin"]);

        let applied = store
            .apply_rules(
                "tenant-a",
                "rank-rs",
                ApplyMerchInput {
                    candidates: vec![
                        MerchCandidate { doc_id: "d_top".to_string(), base_score: 10.0 },
                        MerchCandidate { doc_id: "d_mid".to_string(), base_score: 4.0 },
                        MerchCandidate { doc_id: "d_plain".to_string(), base_score: 5.0 },
                        MerchCandidate { doc_id: "d_low".to_string(), base_score: 1.0 },
                    ],
                },
            )
            .expect("apply rules");

        assert_eq!(applied.rules_applied, 3);
        assert!(!applied.degraded_mode);
        let ids: Vec<&str> = applied.ranked.iter().map(|d| d.doc_id.as_str()).collect();
        assert_eq!(ids, vec!["d_low", "d_mid", "d_plain", "d_top"]);
        assert!(applied.ranked[0].pinned);
        assert_eq!(applied.ranked[1].final_score, 12.0);
        assert!(applied.ranked[3].buried);
    }

    #[test]
    fn idempotency_replay_returns_existing_record() {
        let (_dir, store) = open_temp_store();
        let input = CreateMerchRuleSetInput {
            id: Some("rs-idem".to_string()),
            ruleset_name: "Idem Test".to_string(),
            query_pattern: "bag".to_string(),
            rules: vec![sample_rule_boost("r1", "d1", 1.5)],
        };
        let (first, created_first) = store
            .create_ruleset("tenant-a", Some("same-key"), input.clone())
            .expect("first create");
        let (second, created_second) =
            store.create_ruleset("tenant-a", Some("same-key"), input).expect("replay create");

        assert!(created_first);
        assert!(!created_second);
        assert_eq!(first.id, second.id);
        assert_eq!(first.ruleset_digest_sha256, second.ruleset_digest_sha256);
    }

    #[test]
    fn optimistic_lock_conflict_on_stale_version() {
        let (_dir, store) = open_temp_store();
        store
            .create_ruleset(
                "tenant-a",
                None,
                CreateMerchRuleSetInput {
                    id: Some("rs-lock".to_string()),
                    ruleset_name: "Lock Test".to_string(),
                    query_pattern: "watch".to_string(),
                    rules: vec![],
                },
            )
            .expect("create");

        let err = store
            .update_ruleset(
                "tenant-a",
                "rs-lock",
                UpdateMerchRuleSetInput {
                    expected_version: 99,
                    ruleset_name: Some("Stale".to_string()),
                    query_pattern: None,
                    rules: None,
                },
            )
            .expect_err("stale version must conflict");
        assert!(matches!(err, MerchandisingError::Conflict(_)));
    }

    #[test]
    fn update_revalidates_kahn_dag() {
        let (_dir, store) = open_temp_store();
        store
            .create_ruleset(
                "tenant-a",
                None,
                CreateMerchRuleSetInput {
                    id: Some("rs-upd-dag".to_string()),
                    ruleset_name: "DAG".to_string(),
                    query_pattern: "lamp".to_string(),
                    rules: vec![sample_rule_boost("r1", "d1", 1.2)],
                },
            )
            .expect("create");

        let err = store
            .update_ruleset(
                "tenant-a",
                "rs-upd-dag",
                UpdateMerchRuleSetInput {
                    expected_version: 1,
                    ruleset_name: None,
                    query_pattern: None,
                    rules: Some(vec![MerchRule {
                        rule_id: "r1".to_string(),
                        action: "BOOST".to_string(),
                        doc_id: "d1".to_string(),
                        pin_position: None,
                        boost_factor: Some(1.2),
                        depends_on: vec!["r1".to_string()],
                    }]),
                },
            )
            .expect_err("self-cycle must fail");
        assert!(matches!(err, MerchandisingError::Validation(_)));
    }

    #[test]
    fn cross_tenant_isolation() {
        let (_dir, store) = open_temp_store();
        store
            .create_ruleset(
                "tenant-a",
                None,
                CreateMerchRuleSetInput {
                    id: Some("shared-id".to_string()),
                    ruleset_name: "A Set".to_string(),
                    query_pattern: "chair".to_string(),
                    rules: vec![],
                },
            )
            .expect("create tenant a");

        assert!(matches!(
            store.get_ruleset("tenant-b", "shared-id"),
            Err(MerchandisingError::NotFound(_))
        ));
        assert!(store.list_rulesets("tenant-b").expect("list b").is_empty());
        assert!(store.list_events("tenant-b").expect("events b").is_empty());
    }

    #[test]
    fn delete_cascades_idempotency_and_preserves_events() {
        let (_dir, store) = open_temp_store();
        store
            .create_ruleset(
                "tenant-a",
                Some("idem-del"),
                CreateMerchRuleSetInput {
                    id: Some("rs-del".to_string()),
                    ruleset_name: "To Delete".to_string(),
                    query_pattern: "sofa".to_string(),
                    rules: vec![],
                },
            )
            .expect("create");

        store.delete_ruleset("tenant-a", "rs-del").expect("delete");
        assert!(matches!(
            store.get_ruleset("tenant-a", "rs-del"),
            Err(MerchandisingError::NotFound(_))
        ));

        let events = store.list_events("tenant-a").expect("list events");
        assert_eq!(events.len(), 2);
        assert!(events.iter().all(|e| e.event_type == EVENT_TYPE));

        // Reusing the deleted ruleset's idempotency key creates a fresh record without resurrection.
        let (recreated, is_new) = store
            .create_ruleset(
                "tenant-a",
                Some("idem-del"),
                CreateMerchRuleSetInput {
                    id: Some("rs-new".to_string()),
                    ruleset_name: "Fresh".to_string(),
                    query_pattern: "sofa".to_string(),
                    rules: vec![],
                },
            )
            .expect("recreate");
        assert!(is_new);
        assert_eq!(recreated.id, "rs-new");
    }

    #[test]
    fn degraded_mode_bypasses_rules() {
        let (_dir, store) = open_temp_store();
        store
            .create_ruleset(
                "tenant-a",
                None,
                CreateMerchRuleSetInput {
                    id: Some("rs-deg".to_string()),
                    ruleset_name: "Degraded".to_string(),
                    query_pattern: "desk".to_string(),
                    rules: vec![
                        sample_rule_pin("r1", "d_low", 0),
                        sample_rule_bury("r2", "d_high"),
                    ],
                },
            )
            .expect("create");

        assert!(!store.is_degraded("tenant-a").expect("initial degraded"));
        let state = store
            .set_degraded_mode("tenant-a", true, Some("maintenance".to_string()))
            .expect("set degraded");
        assert!(state.degraded);
        assert!(store.is_degraded("tenant-a").expect("check degraded"));

        let res = store
            .apply_rules(
                "tenant-a",
                "rs-deg",
                ApplyMerchInput {
                    candidates: vec![
                        MerchCandidate { doc_id: "d_low".to_string(), base_score: 1.0 },
                        MerchCandidate { doc_id: "d_high".to_string(), base_score: 9.0 },
                    ],
                },
            )
            .expect("apply degraded");

        assert!(res.degraded_mode);
        assert_eq!(res.rules_applied, 0);
        assert_eq!(res.ranked[0].doc_id, "d_high");
        assert!(!res.ranked[0].buried);
        assert!(!res.ranked[1].pinned);
    }
}
