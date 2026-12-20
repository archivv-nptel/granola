//! Granola `R24-F36` — Active-Active Multi-Region Geo-Replication (`internal.core.v1`).
//!
//! ACID LMDB (`heed 0.23.0`) persistence for tenant-scoped multi-region shard
//! topologies with `< 80ms` p95 TTFB SLA tracking, HTTPS endpoint enforcement,
//! conflict-resolution policy validation (`lww`, `crdt_merge`, `home_primary`),
//! deterministic SHA-256 topology digests, lowest-latency healthy failover routing
//! with HMAC-SHA256 route attestations, `Idempotency-Key` deduplication, optimistic
//! locking (`expected_version` -> 409 Conflict), cascading deletes without
//! resurrection, per-tenant degraded mode, and an immutable CloudEvents 1.0 audit
//! ledger.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use heed::types::{SerdeJson, Str};
use heed::{Database, Env, EnvOpenOptions, WithoutTls};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub const FEATURE_ID: &str = "R24-F36";
pub const CONTRACT_ID: &str = "internal.core.v1";
pub const CLOUDEVENT_TYPE: &str = "com.strataiq.r24.active_active_multi_region_geo_replication.v1";
pub const TABLE_NAME: &str = "granola_regional_shard_directory_f36";

const MAX_LMDB_DBS: u32 = 8;
const LMDB_MAP_SIZE: usize = 64 * 1024 * 1024;
const TTFB_SLA_MS: u32 = 80;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Error)]
pub enum GeoReplicationError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("topology not found: {0}")]
    NotFound(String),
    #[error("version conflict: expected {expected}, actual {actual}")]
    VersionConflict { expected: u64, actual: u64 },
    #[error("storage error: {0}")]
    Storage(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RegionEndpoint {
    pub region_code: String,
    pub endpoint_url: String,
    pub healthy: bool,
    pub latency_ms: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CreateTopologyInput {
    pub home_region: String,
    pub replica_regions: Vec<RegionEndpoint>,
    pub conflict_policy: String,
    pub p95_ttfb_ms: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct UpdateTopologyInput {
    pub expected_version: u64,
    pub status: Option<String>,
    pub p95_ttfb_ms: Option<u32>,
    pub replica_regions: Option<Vec<RegionEndpoint>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RouteLookupInput {
    pub client_region: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RouteLookupResult {
    pub topology_id: String,
    pub selected_region: String,
    pub endpoint_url: String,
    pub estimated_ttfb_ms: u32,
    pub failover_used: bool,
    pub route_hmac: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct GeoTopologyRecord {
    pub id: String,
    pub tenant_id: String,
    pub home_region: String,
    pub replica_regions: Vec<RegionEndpoint>,
    pub conflict_policy: String,
    pub p95_ttfb_ms: u32,
    pub sla_met: bool,
    pub topology_sha256: String,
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

pub struct GeoReplicationStore {
    env: Env<WithoutTls>,
    topologies: Database<'static, Str, SerdeJson<GeoTopologyRecord>>,
    idempotency: Database<'static, Str, SerdeJson<String>>,
    events: Database<'static, Str, SerdeJson<CloudEventEnvelope>>,
    degraded: Database<'static, Str, SerdeJson<bool>>,
}

impl GeoReplicationStore {
    pub fn open(path: &Path) -> Result<Self, GeoReplicationError> {
        fs::create_dir_all(path).map_err(|e| GeoReplicationError::Storage(e.to_string()))?;
        let mut options = EnvOpenOptions::new().read_txn_without_tls();
        options.map_size(LMDB_MAP_SIZE).max_dbs(MAX_LMDB_DBS);
        // SAFETY: Environment is owned exclusively by this store instance with WithoutTls enabled.
        let env = unsafe { options.open(path) }
            .map_err(|e| GeoReplicationError::Storage(e.to_string()))?;
        let wtxn = env.write_txn().map_err(|e| GeoReplicationError::Storage(e.to_string()))?;
        let heed::CommitOrAbort::Commit((topologies, idempotency, events, degraded)) = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, heed::Error> {
                let topologies = dbo.create_database(wtxn, Some("granola_f36_topologies"))?;
                let idempotency = dbo.create_database(wtxn, Some("granola_f36_idempotency"))?;
                let events = dbo.create_database(wtxn, Some("granola_f36_events"))?;
                let degraded = dbo.create_database(wtxn, Some("granola_f36_degraded"))?;
                Ok(heed::CommitOrAbort::<_, ()>::Commit((
                    topologies,
                    idempotency,
                    events,
                    degraded,
                )))
            })
            .map_err(|e| GeoReplicationError::Storage(format!("lmdb init failed: {e:?}")))?
        else {
            return Err(GeoReplicationError::Storage("lmdb init aborted".to_string()));
        };
        Ok(Self { env, topologies, idempotency, events, degraded })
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

    fn validate_identifier(field: &str, value: &str) -> Result<(), GeoReplicationError> {
        if value.trim().is_empty() {
            return Err(GeoReplicationError::Validation(format!("{field} must not be empty")));
        }
        if value.contains('\0') {
            return Err(GeoReplicationError::Validation(format!(
                "{field} must not contain null bytes"
            )));
        }
        Ok(())
    }

    fn validate_conflict_policy(policy: &str) -> Result<(), GeoReplicationError> {
        if matches!(policy, "lww" | "crdt_merge" | "home_primary") {
            Ok(())
        } else {
            Err(GeoReplicationError::Validation(format!(
                "invalid conflict_policy: {policy} (expected lww, crdt_merge, or home_primary)"
            )))
        }
    }

    fn validate_replica_regions(regions: &[RegionEndpoint]) -> Result<(), GeoReplicationError> {
        if regions.is_empty() {
            return Err(GeoReplicationError::Validation(
                "replica_regions must contain at least one region".to_string(),
            ));
        }

        let mut seen = BTreeSet::new();
        for region in regions {
            Self::validate_identifier("region_code", &region.region_code)?;
            if !seen.insert(region.region_code.as_str()) {
                return Err(GeoReplicationError::Validation(format!(
                    "duplicate region_code in replica_regions: {}",
                    region.region_code
                )));
            }
            if !region.endpoint_url.starts_with("https://")
                || region.endpoint_url.len() <= "https://".len()
            {
                return Err(GeoReplicationError::Validation(format!(
                    "endpoint_url for region {} must start with https://",
                    region.region_code
                )));
            }
        }
        Ok(())
    }

    fn compute_topology_sha256(
        home_region: &str,
        conflict_policy: &str,
        p95_ttfb_ms: u32,
        replica_regions: &[RegionEndpoint],
    ) -> String {
        let mut sorted: Vec<&RegionEndpoint> = replica_regions.iter().collect();
        sorted.sort_by(|a, b| a.region_code.cmp(&b.region_code));

        let mut hasher = Sha256::new();
        hasher.update(home_region.as_bytes());
        hasher.update(b"|");
        hasher.update(conflict_policy.as_bytes());
        hasher.update(b"|");
        hasher.update(p95_ttfb_ms.to_be_bytes());
        for region in sorted {
            hasher.update(b"|");
            hasher.update(region.region_code.as_bytes());
            hasher.update(b":");
            hasher.update(region.endpoint_url.as_bytes());
            hasher.update(b":");
            hasher.update([u8::from(region.healthy)]);
            hasher.update(b":");
            hasher.update(region.latency_ms.to_be_bytes());
        }
        hex::encode(hasher.finalize())
    }

    fn sign_route(signing_secret: &[u8], payload: &str) -> Result<String, GeoReplicationError> {
        if signing_secret.is_empty() {
            return Err(GeoReplicationError::Validation(
                "signing_secret must not be empty".to_string(),
            ));
        }
        let mut mac = HmacSha256::new_from_slice(signing_secret)
            .map_err(|e| GeoReplicationError::Validation(format!("hmac init failed: {e}")))?;
        mac.update(payload.as_bytes());
        Ok(hex::encode(mac.finalize().into_bytes()))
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
    ) -> Result<(), GeoReplicationError> {
        let key = format!("{}\0{:020}\0{}", event.tenant_id, Self::now_secs(), event.id);
        self.events.put(wtxn, &key, event).map_err(|e| GeoReplicationError::Storage(e.to_string()))
    }

    pub fn create_topology(
        &self,
        tenant_id: &str,
        actor_id: &str,
        idempotency_key: Option<&str>,
        input: CreateTopologyInput,
    ) -> Result<(GeoTopologyRecord, bool), GeoReplicationError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("actor_id", actor_id)?;
        Self::validate_identifier("home_region", &input.home_region)?;
        Self::validate_conflict_policy(&input.conflict_policy)?;
        Self::validate_replica_regions(&input.replica_regions)?;

        let mut wtxn =
            self.env.write_txn().map_err(|e| GeoReplicationError::Storage(e.to_string()))?;

        if let Some(idem) = idempotency_key {
            Self::validate_identifier("idempotency_key", idem)?;
            let ikey = Self::tenant_key(tenant_id, idem);
            if let Some(existing_id) = self
                .idempotency
                .get(&wtxn, &ikey)
                .map_err(|e| GeoReplicationError::Storage(e.to_string()))?
            {
                let tkey = Self::tenant_key(tenant_id, &existing_id);
                if let Some(existing) = self
                    .topologies
                    .get(&wtxn, &tkey)
                    .map_err(|e| GeoReplicationError::Storage(e.to_string()))?
                {
                    return Ok((existing, true));
                }
            }
        }

        let now = Self::now_secs();
        let id = Uuid::new_v4().to_string();
        let sla_met = input.p95_ttfb_ms < TTFB_SLA_MS;
        let topology_sha256 = Self::compute_topology_sha256(
            &input.home_region,
            &input.conflict_policy,
            input.p95_ttfb_ms,
            &input.replica_regions,
        );

        let record = GeoTopologyRecord {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            home_region: input.home_region,
            replica_regions: input.replica_regions,
            conflict_policy: input.conflict_policy,
            p95_ttfb_ms: input.p95_ttfb_ms,
            sla_met,
            topology_sha256,
            status: "active".to_string(),
            version: 1,
            created_by: actor_id.to_string(),
            updated_by: actor_id.to_string(),
            created_at: now,
            updated_at: now,
        };

        let tkey = Self::tenant_key(tenant_id, &id);
        self.topologies
            .put(&mut wtxn, &tkey, &record)
            .map_err(|e| GeoReplicationError::Storage(e.to_string()))?;

        if let Some(idem) = idempotency_key {
            let ikey = Self::tenant_key(tenant_id, idem);
            self.idempotency
                .put(&mut wtxn, &ikey, &id)
                .map_err(|e| GeoReplicationError::Storage(e.to_string()))?;
        }

        let ev = Self::build_event(
            tenant_id,
            actor_id,
            &id,
            "topology.created",
            serde_json::json!({
                "home_region": record.home_region,
                "conflict_policy": record.conflict_policy,
                "p95_ttfb_ms": record.p95_ttfb_ms,
                "sla_met": record.sla_met,
                "topology_sha256": record.topology_sha256,
                "replica_count": record.replica_regions.len(),
            }),
        );
        self.append_event(&mut wtxn, &ev)?;
        wtxn.commit().map_err(|e| GeoReplicationError::Storage(e.to_string()))?;
        Ok((record, false))
    }

    pub fn get_topology(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<GeoTopologyRecord, GeoReplicationError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("id", id)?;
        let rtxn = self.env.read_txn().map_err(|e| GeoReplicationError::Storage(e.to_string()))?;
        let tkey = Self::tenant_key(tenant_id, id);
        self.topologies
            .get(&rtxn, &tkey)
            .map_err(|e| GeoReplicationError::Storage(e.to_string()))?
            .ok_or_else(|| GeoReplicationError::NotFound(id.to_string()))
    }

    pub fn list_topologies(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<GeoTopologyRecord>, GeoReplicationError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        let rtxn = self.env.read_txn().map_err(|e| GeoReplicationError::Storage(e.to_string()))?;
        let prefix = Self::tenant_prefix(tenant_id);
        let mut out = Vec::new();
        let iter = self
            .topologies
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| GeoReplicationError::Storage(e.to_string()))?;
        for item in iter {
            let (_, val) = item.map_err(|e| GeoReplicationError::Storage(e.to_string()))?;
            out.push(val);
        }
        Ok(out)
    }

    pub fn update_topology(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        input: UpdateTopologyInput,
    ) -> Result<GeoTopologyRecord, GeoReplicationError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("actor_id", actor_id)?;
        Self::validate_identifier("id", id)?;

        let mut wtxn =
            self.env.write_txn().map_err(|e| GeoReplicationError::Storage(e.to_string()))?;
        let tkey = Self::tenant_key(tenant_id, id);
        let mut record = self
            .topologies
            .get(&wtxn, &tkey)
            .map_err(|e| GeoReplicationError::Storage(e.to_string()))?
            .ok_or_else(|| GeoReplicationError::NotFound(id.to_string()))?;

        if record.version != input.expected_version {
            return Err(GeoReplicationError::VersionConflict {
                expected: input.expected_version,
                actual: record.version,
            });
        }

        if let Some(status) = input.status {
            if !matches!(
                status.as_str(),
                "active" | "draining" | "degraded" | "paused" | "archived"
            ) {
                return Err(GeoReplicationError::Validation(format!(
                    "invalid topology status: {status}"
                )));
            }
            record.status = status;
        }
        if let Some(p95_ttfb_ms) = input.p95_ttfb_ms {
            record.p95_ttfb_ms = p95_ttfb_ms;
            record.sla_met = p95_ttfb_ms < TTFB_SLA_MS;
        }
        if let Some(replica_regions) = input.replica_regions {
            Self::validate_replica_regions(&replica_regions)?;
            record.replica_regions = replica_regions;
        }

        record.topology_sha256 = Self::compute_topology_sha256(
            &record.home_region,
            &record.conflict_policy,
            record.p95_ttfb_ms,
            &record.replica_regions,
        );
        record.version += 1;
        record.updated_by = actor_id.to_string();
        record.updated_at = Self::now_secs();

        self.topologies
            .put(&mut wtxn, &tkey, &record)
            .map_err(|e| GeoReplicationError::Storage(e.to_string()))?;

        let ev = Self::build_event(
            tenant_id,
            actor_id,
            id,
            "topology.updated",
            serde_json::json!({
                "status": record.status,
                "version": record.version,
                "p95_ttfb_ms": record.p95_ttfb_ms,
                "sla_met": record.sla_met,
                "topology_sha256": record.topology_sha256,
            }),
        );
        self.append_event(&mut wtxn, &ev)?;
        wtxn.commit().map_err(|e| GeoReplicationError::Storage(e.to_string()))?;
        Ok(record)
    }

    pub fn delete_topology(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
    ) -> Result<(), GeoReplicationError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("actor_id", actor_id)?;
        Self::validate_identifier("id", id)?;

        let mut wtxn =
            self.env.write_txn().map_err(|e| GeoReplicationError::Storage(e.to_string()))?;
        let tkey = Self::tenant_key(tenant_id, id);
        let existed = self
            .topologies
            .delete(&mut wtxn, &tkey)
            .map_err(|e| GeoReplicationError::Storage(e.to_string()))?;
        if !existed {
            return Err(GeoReplicationError::NotFound(id.to_string()));
        }

        // Cascade delete idempotency pointers to prevent resurrection.
        let prefix = Self::tenant_prefix(tenant_id);
        let keys_to_remove: Vec<String> = {
            let iter = self
                .idempotency
                .prefix_iter(&wtxn, &prefix)
                .map_err(|e| GeoReplicationError::Storage(e.to_string()))?;
            let mut found = Vec::new();
            for item in iter {
                let (k, v) = item.map_err(|e| GeoReplicationError::Storage(e.to_string()))?;
                if v == id {
                    found.push(k.to_string());
                }
            }
            found
        };
        for k in keys_to_remove {
            self.idempotency
                .delete(&mut wtxn, &k)
                .map_err(|e| GeoReplicationError::Storage(e.to_string()))?;
        }

        let ev = Self::build_event(
            tenant_id,
            actor_id,
            id,
            "topology.deleted",
            serde_json::json!({ "deleted_id": id }),
        );
        self.append_event(&mut wtxn, &ev)?;
        wtxn.commit().map_err(|e| GeoReplicationError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn resolve_route(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        signing_secret: &[u8],
        input: RouteLookupInput,
    ) -> Result<RouteLookupResult, GeoReplicationError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("actor_id", actor_id)?;
        Self::validate_identifier("id", id)?;
        Self::validate_identifier("client_region", &input.client_region)?;

        let mut wtxn =
            self.env.write_txn().map_err(|e| GeoReplicationError::Storage(e.to_string()))?;
        let tkey = Self::tenant_key(tenant_id, id);
        let record = self
            .topologies
            .get(&wtxn, &tkey)
            .map_err(|e| GeoReplicationError::Storage(e.to_string()))?
            .ok_or_else(|| GeoReplicationError::NotFound(id.to_string()))?;

        let (selected, failover_used) = if let Some(exact) = record
            .replica_regions
            .iter()
            .find(|r| r.healthy && r.region_code == input.client_region)
        {
            (exact, false)
        } else if let Some(fallback) = record
            .replica_regions
            .iter()
            .filter(|r| r.healthy)
            .min_by_key(|r| (r.latency_ms, r.region_code.as_str()))
        {
            (fallback, true)
        } else {
            return Err(GeoReplicationError::Validation(
                "no healthy replica regions available for routing".to_string(),
            ));
        };

        let payload = format!(
            "{}|{}|{}|{}|{}|{}",
            tenant_id,
            id,
            selected.region_code,
            selected.endpoint_url,
            selected.latency_ms,
            failover_used
        );
        let route_hmac = Self::sign_route(signing_secret, &payload)?;

        let ev = Self::build_event(
            tenant_id,
            actor_id,
            id,
            "topology.route_resolved",
            serde_json::json!({
                "client_region": input.client_region,
                "selected_region": selected.region_code,
                "estimated_ttfb_ms": selected.latency_ms,
                "failover_used": failover_used,
            }),
        );
        self.append_event(&mut wtxn, &ev)?;
        wtxn.commit().map_err(|e| GeoReplicationError::Storage(e.to_string()))?;

        Ok(RouteLookupResult {
            topology_id: id.to_string(),
            selected_region: selected.region_code.clone(),
            endpoint_url: selected.endpoint_url.clone(),
            estimated_ttfb_ms: selected.latency_ms,
            failover_used,
            route_hmac,
        })
    }

    pub fn set_degraded_mode(
        &self,
        tenant_id: &str,
        actor_id: &str,
        enabled: bool,
    ) -> Result<bool, GeoReplicationError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        Self::validate_identifier("actor_id", actor_id)?;
        let mut wtxn =
            self.env.write_txn().map_err(|e| GeoReplicationError::Storage(e.to_string()))?;
        self.degraded
            .put(&mut wtxn, tenant_id, &enabled)
            .map_err(|e| GeoReplicationError::Storage(e.to_string()))?;
        let ev = Self::build_event(
            tenant_id,
            actor_id,
            tenant_id,
            "tenant.degraded_mode_updated",
            serde_json::json!({ "degraded": enabled }),
        );
        self.append_event(&mut wtxn, &ev)?;
        wtxn.commit().map_err(|e| GeoReplicationError::Storage(e.to_string()))?;
        Ok(enabled)
    }

    pub fn is_degraded(&self, tenant_id: &str) -> Result<bool, GeoReplicationError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        let rtxn = self.env.read_txn().map_err(|e| GeoReplicationError::Storage(e.to_string()))?;
        Ok(self
            .degraded
            .get(&rtxn, tenant_id)
            .map_err(|e| GeoReplicationError::Storage(e.to_string()))?
            .unwrap_or(false))
    }

    pub fn list_events(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<CloudEventEnvelope>, GeoReplicationError> {
        Self::validate_identifier("tenant_id", tenant_id)?;
        let rtxn = self.env.read_txn().map_err(|e| GeoReplicationError::Storage(e.to_string()))?;
        let prefix = Self::tenant_prefix(tenant_id);
        let mut out = Vec::new();
        let iter = self
            .events
            .prefix_iter(&rtxn, &prefix)
            .map_err(|e| GeoReplicationError::Storage(e.to_string()))?;
        for item in iter {
            let (_, ev) = item.map_err(|e| GeoReplicationError::Storage(e.to_string()))?;
            out.push(ev);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn sample_regions() -> Vec<RegionEndpoint> {
        vec![
            RegionEndpoint {
                region_code: "us-east-1".to_string(),
                endpoint_url: "https://us-east-1.granola.example.com".to_string(),
                healthy: true,
                latency_ms: 28,
            },
            RegionEndpoint {
                region_code: "eu-central-1".to_string(),
                endpoint_url: "https://eu-central-1.granola.example.com".to_string(),
                healthy: true,
                latency_ms: 42,
            },
            RegionEndpoint {
                region_code: "ap-south-1".to_string(),
                endpoint_url: "https://ap-south-1.granola.example.com".to_string(),
                healthy: true,
                latency_ms: 61,
            },
        ]
    }

    fn sample_input(p95_ttfb_ms: u32) -> CreateTopologyInput {
        CreateTopologyInput {
            home_region: "us-east-1".to_string(),
            replica_regions: sample_regions(),
            conflict_policy: "crdt_merge".to_string(),
            p95_ttfb_ms,
        }
    }

    #[test]
    fn constants_match_r24_f36_contract() {
        assert_eq!(FEATURE_ID, "R24-F36");
        assert_eq!(CONTRACT_ID, "internal.core.v1");
        assert_eq!(
            CLOUDEVENT_TYPE,
            "com.strataiq.r24.active_active_multi_region_geo_replication.v1"
        );
        assert_eq!(TABLE_NAME, "granola_regional_shard_directory_f36");
    }

    #[test]
    fn crud_lifecycle_and_sha256_digest() {
        let dir = tempdir().expect("tempdir");
        let store = GeoReplicationStore::open(dir.path()).expect("open");

        let (created, replayed) =
            store.create_topology("tenant-a", "actor-1", None, sample_input(55)).expect("create");
        assert!(!replayed);
        assert_eq!(created.version, 1);
        assert_eq!(created.status, "active");
        assert_eq!(created.topology_sha256.len(), 64);

        let fetched = store.get_topology("tenant-a", &created.id).expect("get");
        assert_eq!(fetched, created);

        let listed = store.list_topologies("tenant-a").expect("list");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, created.id);

        let updated = store
            .update_topology(
                "tenant-a",
                "actor-2",
                &created.id,
                UpdateTopologyInput {
                    expected_version: 1,
                    status: Some("draining".to_string()),
                    p95_ttfb_ms: Some(92),
                    replica_regions: None,
                },
            )
            .expect("update");
        assert_eq!(updated.version, 2);
        assert_eq!(updated.status, "draining");
        assert_eq!(updated.p95_ttfb_ms, 92);
        assert!(!updated.sla_met);
        assert_ne!(updated.topology_sha256, created.topology_sha256);

        store.delete_topology("tenant-a", "actor-2", &created.id).expect("delete");
        assert!(matches!(
            store.get_topology("tenant-a", &created.id),
            Err(GeoReplicationError::NotFound(_))
        ));
    }

    #[test]
    fn ttfb_sla_threshold_is_strictly_under_80ms() {
        let dir = tempdir().expect("tempdir");
        let store = GeoReplicationStore::open(dir.path()).expect("open");

        let (ok_rec, _) =
            store.create_topology("tenant-a", "actor-1", None, sample_input(79)).expect("79ms");
        assert!(ok_rec.sla_met);

        let (miss_rec, _) =
            store.create_topology("tenant-a", "actor-1", None, sample_input(80)).expect("80ms");
        assert!(!miss_rec.sla_met);
    }

    #[test]
    fn validation_rejects_non_https_endpoints_and_bad_policies() {
        let dir = tempdir().expect("tempdir");
        let store = GeoReplicationStore::open(dir.path()).expect("open");

        let mut http_input = sample_input(50);
        http_input.replica_regions[0].endpoint_url =
            "http://us-east-1.granola.example.com".to_string();
        assert!(matches!(
            store.create_topology("tenant-a", "actor-1", None, http_input),
            Err(GeoReplicationError::Validation(_))
        ));

        let mut bad_policy = sample_input(50);
        bad_policy.conflict_policy = "manual_override".to_string();
        assert!(matches!(
            store.create_topology("tenant-a", "actor-1", None, bad_policy),
            Err(GeoReplicationError::Validation(_))
        ));

        let mut empty_regions = sample_input(50);
        empty_regions.replica_regions.clear();
        assert!(matches!(
            store.create_topology("tenant-a", "actor-1", None, empty_regions),
            Err(GeoReplicationError::Validation(_))
        ));
    }

    #[test]
    fn resolve_route_prefers_healthy_client_region_with_hmac() {
        let dir = tempdir().expect("tempdir");
        let store = GeoReplicationStore::open(dir.path()).expect("open");
        let secret = b"super-secret-signing-key";

        let (rec, _) =
            store.create_topology("tenant-a", "actor-1", None, sample_input(48)).expect("create");
        let res = store
            .resolve_route(
                "tenant-a",
                "router-1",
                &rec.id,
                secret,
                RouteLookupInput { client_region: "eu-central-1".to_string() },
            )
            .expect("resolve");

        assert_eq!(res.topology_id, rec.id);
        assert_eq!(res.selected_region, "eu-central-1");
        assert_eq!(res.endpoint_url, "https://eu-central-1.granola.example.com");
        assert_eq!(res.estimated_ttfb_ms, 42);
        assert!(!res.failover_used);
        assert_eq!(res.route_hmac.len(), 64);

        let expected_payload = format!(
            "tenant-a|{}|eu-central-1|https://eu-central-1.granola.example.com|42|false",
            rec.id
        );
        let expected_hmac =
            GeoReplicationStore::sign_route(secret, &expected_payload).expect("sign");
        assert_eq!(res.route_hmac, expected_hmac);
    }

    #[test]
    fn resolve_route_failover_selects_lowest_latency_healthy_region() {
        let dir = tempdir().expect("tempdir");
        let store = GeoReplicationStore::open(dir.path()).expect("open");

        let mut input = sample_input(50);
        input.replica_regions[0].healthy = false; // us-east-1 (28ms) unhealthy
        input.replica_regions[1].latency_ms = 55; // eu-central-1
        input.replica_regions[2].latency_ms = 39; // ap-south-1 lowest healthy

        let (rec, _) = store.create_topology("tenant-a", "actor-1", None, input).expect("create");
        let res = store
            .resolve_route(
                "tenant-a",
                "router-1",
                &rec.id,
                b"secret-key",
                RouteLookupInput { client_region: "us-east-1".to_string() },
            )
            .expect("failover resolve");

        assert_eq!(res.selected_region, "ap-south-1");
        assert_eq!(res.estimated_ttfb_ms, 39);
        assert!(res.failover_used);
        assert_eq!(res.route_hmac.len(), 64);
    }

    #[test]
    fn resolve_route_rejects_when_all_regions_unhealthy() {
        let dir = tempdir().expect("tempdir");
        let store = GeoReplicationStore::open(dir.path()).expect("open");

        let mut input = sample_input(50);
        for region in &mut input.replica_regions {
            region.healthy = false;
        }
        let (rec, _) = store.create_topology("tenant-a", "actor-1", None, input).expect("create");

        let err = store.resolve_route(
            "tenant-a",
            "router-1",
            &rec.id,
            b"secret-key",
            RouteLookupInput { client_region: "us-east-1".to_string() },
        );
        assert!(matches!(err, Err(GeoReplicationError::Validation(_))));
    }

    #[test]
    fn idempotency_deduplicates_within_tenant() {
        let dir = tempdir().expect("tempdir");
        let store = GeoReplicationStore::open(dir.path()).expect("open");

        let (first, replayed_first) = store
            .create_topology("tenant-a", "actor-1", Some("idem-key-1"), sample_input(45))
            .expect("first create");
        let (second, replayed_second) = store
            .create_topology("tenant-a", "actor-1", Some("idem-key-1"), sample_input(70))
            .expect("second create");

        assert!(!replayed_first);
        assert!(replayed_second);
        assert_eq!(first.id, second.id);
        assert_eq!(second.p95_ttfb_ms, 45);
        assert_eq!(store.list_topologies("tenant-a").expect("list").len(), 1);
    }

    #[test]
    fn optimistic_locking_returns_version_conflict() {
        let dir = tempdir().expect("tempdir");
        let store = GeoReplicationStore::open(dir.path()).expect("open");

        let (rec, _) =
            store.create_topology("tenant-a", "actor-1", None, sample_input(40)).expect("create");
        let err = store.update_topology(
            "tenant-a",
            "actor-1",
            &rec.id,
            UpdateTopologyInput {
                expected_version: 9,
                status: Some("paused".to_string()),
                p95_ttfb_ms: None,
                replica_regions: None,
            },
        );
        assert!(matches!(
            err,
            Err(GeoReplicationError::VersionConflict { expected: 9, actual: 1 })
        ));
    }

    #[test]
    fn cross_tenant_isolation_blocks_reads_updates_and_deletes() {
        let dir = tempdir().expect("tempdir");
        let store = GeoReplicationStore::open(dir.path()).expect("open");

        let (rec_a, _) =
            store.create_topology("tenant-a", "actor-1", None, sample_input(35)).expect("create a");
        let (rec_b, _) =
            store.create_topology("tenant-b", "actor-2", None, sample_input(50)).expect("create b");

        assert!(matches!(
            store.get_topology("tenant-b", &rec_a.id),
            Err(GeoReplicationError::NotFound(_))
        ));
        assert!(matches!(
            store.update_topology(
                "tenant-b",
                "actor-2",
                &rec_a.id,
                UpdateTopologyInput {
                    expected_version: 1,
                    status: Some("paused".to_string()),
                    p95_ttfb_ms: None,
                    replica_regions: None,
                }
            ),
            Err(GeoReplicationError::NotFound(_))
        ));
        assert!(matches!(
            store.delete_topology("tenant-b", "actor-2", &rec_a.id),
            Err(GeoReplicationError::NotFound(_))
        ));

        assert_eq!(store.list_topologies("tenant-a").expect("list a").len(), 1);
        assert_eq!(store.list_topologies("tenant-b").expect("list b").len(), 1);
        assert_ne!(rec_a.id, rec_b.id);
    }

    #[test]
    fn cascading_delete_removes_idempotency_and_preserves_events() {
        let dir = tempdir().expect("tempdir");
        let store = GeoReplicationStore::open(dir.path()).expect("open");

        let (first, replayed_first) = store
            .create_topology("tenant-a", "actor-1", Some("idem-cascade"), sample_input(40))
            .expect("create");
        assert!(!replayed_first);

        store.delete_topology("tenant-a", "actor-1", &first.id).expect("delete");

        // Reusing the same idempotency key after delete creates a brand-new record (no resurrection).
        let (recreated, replayed_after_delete) = store
            .create_topology("tenant-a", "actor-1", Some("idem-cascade"), sample_input(42))
            .expect("recreate");
        assert!(!replayed_after_delete);
        assert_ne!(recreated.id, first.id);

        let events = store.list_events("tenant-a").expect("events");
        let actions: Vec<&str> = events.iter().map(|e| e.action.as_str()).collect();
        assert!(actions.contains(&"topology.created"));
        assert!(actions.contains(&"topology.deleted"));
        assert_eq!(events.len(), 3);
        assert!(events.iter().all(|e| e.event_type == CLOUDEVENT_TYPE));
        assert!(events.iter().all(|e| e.contract_id == CONTRACT_ID));
    }

    #[test]
    fn degraded_mode_is_isolated_per_tenant() {
        let dir = tempdir().expect("tempdir");
        let store = GeoReplicationStore::open(dir.path()).expect("open");

        assert!(!store.is_degraded("tenant-a").expect("initial a"));
        assert!(!store.is_degraded("tenant-b").expect("initial b"));

        assert!(store.set_degraded_mode("tenant-a", "ops-1", true).expect("enable a"));
        assert!(store.is_degraded("tenant-a").expect("check a"));
        assert!(!store.is_degraded("tenant-b").expect("check b"));

        assert!(!store.set_degraded_mode("tenant-a", "ops-1", false).expect("disable a"));
        assert!(!store.is_degraded("tenant-a").expect("check a disabled"));

        let events = store.list_events("tenant-a").expect("events a");
        assert_eq!(events.len(), 2);
        assert!(events.iter().all(|e| e.action == "tenant.degraded_mode_updated"));
    }
}
