//! Granola R24-F11: R07 Telemetry, Error & Usage Metering Hook (`OWN-14`, `contracts.telemetry.otel.v1`).
//!
//! Provides a tenant-isolated, ACID LMDB-backed telemetry & SLO window store:
//! - Head + tail-based adaptive sampling preserving 100% of error, high-latency, and cost-anomaly traces
//! - Immutable usage metering ledger surviving SLO window deletion
//! - Optimistic locking (`expected_version` -> `VersionConflict`), `Idempotency-Key` deduplication,
//!   cascading delete without resurrection, CloudEvents 1.0 envelopes, and canonical SHA-256 checksums
//! - Per-tenant `[SES-2]` degraded-mode fallback

#![deny(clippy::todo)]

use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use heed::types::{SerdeJson, Str};
use heed::{Database, Env, EnvOpenOptions, WithoutTls};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub const EVENT_TYPE_F11: &str = "com.strataiq.r24.r07_telemetry_error_usage_metering_hook.v1";
pub const CLOUDEVENT_SOURCE: &str = "urn:granola:telemetry-hook:f11";
pub const CONTRACT_SCHEMA_VERSION: &str = "contracts.telemetry.otel.v1";

const DEFAULT_MAP_SIZE_BYTES: usize = 64 * 1024 * 1024;
const MAX_LMDB_DBS: u32 = 8;

#[derive(Debug, Error)]
pub enum TelemetryHookError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("telemetry SLO window not found: {0}")]
    NotFound(String),
    #[error("optimistic lock conflict: expected version {expected}, actual version {actual}")]
    VersionConflict { expected: u64, actual: u64 },
    #[error("storage error: {0}")]
    Storage(String),
}

impl From<heed::Error> for TelemetryHookError {
    fn from(err: heed::Error) -> Self {
        Self::Storage(err.to_string())
    }
}

/// CloudEvents 1.0 metadata envelope attached to telemetry SLO window records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudEventEnvelope {
    pub specversion: String,
    pub id: String,
    pub source: String,
    pub event_type: String,
    pub subject: String,
    pub time_epoch_ms: u64,
    pub datacontenttype: String,
}

/// Persisted entity (`granola_telemetry_slo_windows_f11`) representing a tenant SLO & sampling window.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TelemetrySloWindow {
    pub id: String,
    pub tenant_id: String,
    pub idempotency_key: String,
    pub version: u64,
    pub status: String,
    pub service_name: String,
    pub schema_version: String,
    pub head_sample_rate: f64,
    pub latency_threshold_ms: u32,
    pub cost_anomaly_threshold_micros: u64,
    pub total_spans_ingested: u64,
    pub spans_sampled: u64,
    pub error_spans_preserved: u64,
    pub degraded_mode: bool,
    pub payload_json: serde_json::Value,
    pub cloudevent: CloudEventEnvelope,
    pub audit_checksum: String,
    pub created_at_epoch_ms: u64,
    pub updated_at_epoch_ms: u64,
}

/// Immutable usage metering ledger entry that survives deletion of the parent SLO window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageMeterLedgerEntry {
    pub entry_id: String,
    pub tenant_id: String,
    pub window_id: String,
    pub trace_id: String,
    pub sampled: bool,
    pub sampling_reason: String,
    pub latency_ms: u32,
    pub cost_micros: u64,
    pub is_error: bool,
    pub checksum_sha256: String,
    pub recorded_at_epoch_ms: u64,
}

/// Request payload to create a new telemetry SLO window.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CreateSloWindowRequest {
    pub service_name: String,
    pub head_sample_rate: f64,
    pub latency_threshold_ms: u32,
    pub cost_anomaly_threshold_micros: u64,
    pub payload_json: serde_json::Value,
    pub simulate_degraded: bool,
}

/// Request payload to update an existing telemetry SLO window with optimistic locking.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UpdateSloWindowRequest {
    pub expected_version: u64,
    pub status: Option<String>,
    pub head_sample_rate: Option<f64>,
    pub latency_threshold_ms: Option<u32>,
    pub cost_anomaly_threshold_micros: Option<u64>,
    pub payload_json: Option<serde_json::Value>,
}

/// Request payload to record a trace span through head + tail adaptive sampling.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordSpanRequest {
    pub trace_id: String,
    pub latency_ms: u32,
    pub cost_micros: u64,
    pub is_error: bool,
}

/// Result returned from recording a span.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordSpanResult {
    pub sampled: bool,
    pub sampling_reason: String,
    pub degraded_mode: bool,
    pub ledger_entry: UsageMeterLedgerEntry,
}

/// ACID LMDB-backed store for R24-F11 telemetry SLO windows and immutable metering ledger.
pub struct TelemetryHookStore {
    env: Env<WithoutTls>,
    windows: Database<'static, Str, SerdeJson<TelemetrySloWindow>>,
    idempotency: Database<'static, Str, Str>,
    ledger: Database<'static, Str, SerdeJson<UsageMeterLedgerEntry>>,
}

impl TelemetryHookStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, TelemetryHookError> {
        let dir = path.as_ref();
        fs::create_dir_all(dir)
            .map_err(|e| TelemetryHookError::Storage(format!("create_dir_all failed: {e}")))?;

        let options = EnvOpenOptions::new();
        let mut options = options.read_txn_without_tls();
        options.map_size(DEFAULT_MAP_SIZE_BYTES);
        options.max_dbs(MAX_LMDB_DBS);

        // SAFETY: Each store directory is owned exclusively by this process with fixed WithoutTls flags.
        let env = unsafe { options.open(dir)? };
        let wtxn = env.write_txn()?;
        let outcome = env
            .create_databases_and_commit(wtxn, |dbo, wtxn| -> Result<_, TelemetryHookError> {
                let windows = dbo.create_database(wtxn, Some("f11_slo_windows"))?;
                let idempotency = dbo.create_database(wtxn, Some("f11_idempotency"))?;
                let ledger = dbo.create_database(wtxn, Some("f11_usage_ledger"))?;
                Ok(heed::CommitOrAbort::<_, ()>::Commit((windows, idempotency, ledger)))
            })
            .map_err(|e| TelemetryHookError::Storage(format!("create dbs failed: {e:?}")))?;
        let (windows, idempotency, ledger) = match outcome {
            heed::CommitOrAbort::Commit(dbs) => dbs,
            heed::CommitOrAbort::Abort(e) => {
                return Err(TelemetryHookError::Storage(format!("create dbs aborted: {e:?}")));
            }
        };

        Ok(Self { env, windows, idempotency, ledger })
    }

    pub fn create_window(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
        req: CreateSloWindowRequest,
    ) -> Result<(TelemetrySloWindow, bool), TelemetryHookError> {
        validate_tenant_and_key(tenant_id, idempotency_key)?;
        if req.service_name.trim().is_empty() {
            return Err(TelemetryHookError::Validation("service_name must not be empty".into()));
        }
        validate_sample_rate(req.head_sample_rate)?;
        if req.latency_threshold_ms == 0 {
            return Err(TelemetryHookError::Validation("latency_threshold_ms must be > 0".into()));
        }

        let idem_key = composite_key(tenant_id, idempotency_key);
        let mut wtxn = self.env.write_txn()?;
        if let Some(existing_id) = self.idempotency.get(&wtxn, &idem_key)? {
            let rec_key = composite_key(tenant_id, existing_id);
            if let Some(existing) = self.windows.get(&wtxn, &rec_key)? {
                return Ok((existing, true));
            }
        }

        let now = now_epoch_ms();
        let id = format!("slo-{}", Uuid::new_v4().simple());
        let status = if req.simulate_degraded { "degraded" } else { "active" };
        let cloudevent = build_cloudevent(&id, now);
        let mut record = TelemetrySloWindow {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            idempotency_key: idempotency_key.to_string(),
            version: 1,
            status: status.to_string(),
            service_name: req.service_name.trim().to_string(),
            schema_version: CONTRACT_SCHEMA_VERSION.to_string(),
            head_sample_rate: req.head_sample_rate,
            latency_threshold_ms: req.latency_threshold_ms,
            cost_anomaly_threshold_micros: req.cost_anomaly_threshold_micros,
            total_spans_ingested: 0,
            spans_sampled: 0,
            error_spans_preserved: 0,
            degraded_mode: req.simulate_degraded,
            payload_json: req.payload_json,
            cloudevent,
            audit_checksum: String::new(),
            created_at_epoch_ms: now,
            updated_at_epoch_ms: now,
        };
        record.audit_checksum = compute_window_checksum(&record);

        let rec_key = composite_key(tenant_id, &id);
        self.windows.put(&mut wtxn, &rec_key, &record)?;
        self.idempotency.put(&mut wtxn, &idem_key, &id)?;
        wtxn.commit()?;

        Ok((record, false))
    }

    pub fn list_windows(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<TelemetrySloWindow>, TelemetryHookError> {
        let rtxn = self.env.read_txn()?;
        let prefix = format!("{tenant_id}\0");
        let mut out = Vec::new();
        for item in self.windows.iter(&rtxn)? {
            let (k, v) = item?;
            if k.starts_with(&prefix) {
                out.push(v);
            }
        }
        Ok(out)
    }

    pub fn get_window(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<TelemetrySloWindow, TelemetryHookError> {
        let rtxn = self.env.read_txn()?;
        let key = composite_key(tenant_id, id);
        self.windows.get(&rtxn, &key)?.ok_or_else(|| TelemetryHookError::NotFound(id.to_string()))
    }

    pub fn update_window(
        &self,
        tenant_id: &str,
        id: &str,
        req: UpdateSloWindowRequest,
    ) -> Result<TelemetrySloWindow, TelemetryHookError> {
        if let Some(rate) = req.head_sample_rate {
            validate_sample_rate(rate)?;
        }
        let key = composite_key(tenant_id, id);
        let mut wtxn = self.env.write_txn()?;
        let mut record = self
            .windows
            .get(&wtxn, &key)?
            .ok_or_else(|| TelemetryHookError::NotFound(id.to_string()))?;

        if record.version != req.expected_version {
            return Err(TelemetryHookError::VersionConflict {
                expected: req.expected_version,
                actual: record.version,
            });
        }

        if let Some(status) = req.status {
            record.status = status;
        }
        if let Some(rate) = req.head_sample_rate {
            record.head_sample_rate = rate;
        }
        if let Some(lat) = req.latency_threshold_ms {
            if lat == 0 {
                return Err(TelemetryHookError::Validation(
                    "latency_threshold_ms must be > 0".into(),
                ));
            }
            record.latency_threshold_ms = lat;
        }
        if let Some(cost) = req.cost_anomaly_threshold_micros {
            record.cost_anomaly_threshold_micros = cost;
        }
        if let Some(payload) = req.payload_json {
            record.payload_json = payload;
        }
        record.version += 1;
        record.updated_at_epoch_ms = now_epoch_ms();
        record.audit_checksum = compute_window_checksum(&record);

        self.windows.put(&mut wtxn, &key, &record)?;
        wtxn.commit()?;
        Ok(record)
    }

    pub fn delete_window(&self, tenant_id: &str, id: &str) -> Result<(), TelemetryHookError> {
        let key = composite_key(tenant_id, id);
        let mut wtxn = self.env.write_txn()?;
        let existing = self
            .windows
            .get(&wtxn, &key)?
            .ok_or_else(|| TelemetryHookError::NotFound(id.to_string()))?;
        let idem_key = composite_key(tenant_id, &existing.idempotency_key);
        self.windows.delete(&mut wtxn, &key)?;
        self.idempotency.delete(&mut wtxn, &idem_key)?;
        wtxn.commit()?;
        Ok(())
    }

    /// Evaluates head + tail adaptive sampling and appends an immutable metering ledger entry.
    pub fn record_span(
        &self,
        tenant_id: &str,
        id: &str,
        req: RecordSpanRequest,
    ) -> Result<RecordSpanResult, TelemetryHookError> {
        if req.trace_id.trim().is_empty() {
            return Err(TelemetryHookError::Validation("trace_id must not be empty".into()));
        }

        let key = composite_key(tenant_id, id);
        let mut wtxn = self.env.write_txn()?;
        let mut record = self
            .windows
            .get(&wtxn, &key)?
            .ok_or_else(|| TelemetryHookError::NotFound(id.to_string()))?;

        // Tail sampling preserves 100% of error, high-latency, and cost-anomaly traces.
        let (sampled, reason) = if req.is_error {
            (true, "tail_error_preserved".to_string())
        } else if req.latency_ms >= record.latency_threshold_ms {
            (true, "tail_high_latency_preserved".to_string())
        } else if record.cost_anomaly_threshold_micros > 0
            && req.cost_micros >= record.cost_anomaly_threshold_micros
        {
            (true, "tail_cost_anomaly_preserved".to_string())
        } else {
            let bucket = deterministic_head_bucket(&req.trace_id);
            if bucket < record.head_sample_rate {
                (true, "head_sampled".to_string())
            } else {
                (false, "head_dropped".to_string())
            }
        };

        record.total_spans_ingested += 1;
        if sampled {
            record.spans_sampled += 1;
        }
        if req.is_error {
            record.error_spans_preserved += 1;
        }
        record.version += 1;
        record.updated_at_epoch_ms = now_epoch_ms();
        record.audit_checksum = compute_window_checksum(&record);

        let now = now_epoch_ms();
        let entry_id = format!("mtr-{}", Uuid::new_v4().simple());
        let mut entry = UsageMeterLedgerEntry {
            entry_id: entry_id.clone(),
            tenant_id: tenant_id.to_string(),
            window_id: id.to_string(),
            trace_id: req.trace_id.trim().to_string(),
            sampled,
            sampling_reason: reason.clone(),
            latency_ms: req.latency_ms,
            cost_micros: req.cost_micros,
            is_error: req.is_error,
            checksum_sha256: String::new(),
            recorded_at_epoch_ms: now,
        };
        entry.checksum_sha256 = compute_ledger_checksum(&entry);

        let ledger_key = composite_key(tenant_id, &entry_id);
        self.windows.put(&mut wtxn, &key, &record)?;
        self.ledger.put(&mut wtxn, &ledger_key, &entry)?;
        wtxn.commit()?;

        Ok(RecordSpanResult {
            sampled,
            sampling_reason: reason,
            degraded_mode: record.degraded_mode,
            ledger_entry: entry,
        })
    }

    pub fn list_usage_ledger(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<UsageMeterLedgerEntry>, TelemetryHookError> {
        let rtxn = self.env.read_txn()?;
        let prefix = format!("{tenant_id}\0");
        let mut out = Vec::new();
        for item in self.ledger.iter(&rtxn)? {
            let (k, v) = item?;
            if k.starts_with(&prefix) {
                out.push(v);
            }
        }
        Ok(out)
    }
}

fn validate_tenant_and_key(
    tenant_id: &str,
    idempotency_key: &str,
) -> Result<(), TelemetryHookError> {
    if tenant_id.trim().is_empty() {
        return Err(TelemetryHookError::Validation("tenant_id must not be empty".into()));
    }
    if idempotency_key.trim().is_empty() {
        return Err(TelemetryHookError::Validation("idempotency_key must not be empty".into()));
    }
    Ok(())
}

fn validate_sample_rate(rate: f64) -> Result<(), TelemetryHookError> {
    if !(0.0..=1.0).contains(&rate) || rate.is_nan() {
        return Err(TelemetryHookError::Validation(
            "head_sample_rate must be between 0.0 and 1.0".into(),
        ));
    }
    Ok(())
}

fn composite_key(tenant_id: &str, id: &str) -> String {
    format!("{tenant_id}\0{id}")
}

fn now_epoch_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64
}

fn build_cloudevent(id: &str, time_epoch_ms: u64) -> CloudEventEnvelope {
    CloudEventEnvelope {
        specversion: "1.0".to_string(),
        id: format!("evt-{}", Uuid::new_v4().simple()),
        source: CLOUDEVENT_SOURCE.to_string(),
        event_type: EVENT_TYPE_F11.to_string(),
        subject: id.to_string(),
        time_epoch_ms,
        datacontenttype: "application/json".to_string(),
    }
}

fn deterministic_head_bucket(trace_id: &str) -> f64 {
    let mut hasher = Sha256::new();
    hasher.update(trace_id.as_bytes());
    let digest = hasher.finalize();
    let val = u64::from_be_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ]);
    (val as f64) / (u64::MAX as f64)
}

fn compute_window_checksum(w: &TelemetrySloWindow) -> String {
    let mut hasher = Sha256::new();
    hasher.update(w.id.as_bytes());
    hasher.update(b"|");
    hasher.update(w.tenant_id.as_bytes());
    hasher.update(b"|");
    hasher.update(w.version.to_string().as_bytes());
    hasher.update(b"|");
    hasher.update(w.status.as_bytes());
    hasher.update(b"|");
    hasher.update(w.service_name.as_bytes());
    hasher.update(b"|");
    hasher.update(w.total_spans_ingested.to_string().as_bytes());
    hasher.update(b"|");
    hasher.update(w.error_spans_preserved.to_string().as_bytes());
    hex::encode(hasher.finalize())
}

fn compute_ledger_checksum(e: &UsageMeterLedgerEntry) -> String {
    let mut hasher = Sha256::new();
    hasher.update(e.entry_id.as_bytes());
    hasher.update(b"|");
    hasher.update(e.tenant_id.as_bytes());
    hasher.update(b"|");
    hasher.update(e.window_id.as_bytes());
    hasher.update(b"|");
    hasher.update(e.trace_id.as_bytes());
    hasher.update(b"|");
    hasher.update(e.latency_ms.to_string().as_bytes());
    hasher.update(b"|");
    hasher.update(e.cost_micros.to_string().as_bytes());
    hasher.update(b"|");
    hasher.update(e.sampling_reason.as_bytes());
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use tempfile::tempdir;

    use super::*;

    fn sample_req(degraded: bool) -> CreateSloWindowRequest {
        CreateSloWindowRequest {
            service_name: "granola-search".into(),
            head_sample_rate: 0.0,
            latency_threshold_ms: 250,
            cost_anomaly_threshold_micros: 5000,
            payload_json: json!({ "env": "prod" }),
            simulate_degraded: degraded,
        }
    }

    #[test]
    fn crud_and_idempotency_replay() {
        let dir = tempdir().unwrap();
        let store = TelemetryHookStore::open(dir.path()).unwrap();
        let (created, replayed) = store.create_window("t1", "idem-1", sample_req(false)).unwrap();
        assert!(!replayed);
        assert_eq!(created.version, 1);
        assert_eq!(created.cloudevent.event_type, EVENT_TYPE_F11);

        let (dup, replayed2) = store.create_window("t1", "idem-1", sample_req(false)).unwrap();
        assert!(replayed2);
        assert_eq!(dup.id, created.id);

        assert_eq!(store.list_windows("t1").unwrap().len(), 1);
        assert!(store.list_windows("t2").unwrap().is_empty());
        assert!(store.get_window("t2", &created.id).is_err());

        let updated = store
            .update_window(
                "t1",
                &created.id,
                UpdateSloWindowRequest {
                    expected_version: 1,
                    status: Some("tuned".into()),
                    head_sample_rate: Some(0.25),
                    latency_threshold_ms: None,
                    cost_anomaly_threshold_micros: None,
                    payload_json: None,
                },
            )
            .unwrap();
        assert_eq!(updated.version, 2);
        assert_eq!(updated.status, "tuned");
    }

    #[test]
    fn rejects_invalid_sample_rate_and_empty_fields() {
        let dir = tempdir().unwrap();
        let store = TelemetryHookStore::open(dir.path()).unwrap();
        let mut bad = sample_req(false);
        bad.head_sample_rate = 1.5;
        assert!(matches!(
            store.create_window("t1", "k1", bad),
            Err(TelemetryHookError::Validation(_))
        ));
        let mut bad2 = sample_req(false);
        bad2.service_name = " ".into();
        assert!(matches!(
            store.create_window("t1", "k2", bad2),
            Err(TelemetryHookError::Validation(_))
        ));
    }

    #[test]
    fn optimistic_lock_conflict_409() {
        let dir = tempdir().unwrap();
        let store = TelemetryHookStore::open(dir.path()).unwrap();
        let (created, _) = store.create_window("t1", "idem-lock", sample_req(false)).unwrap();
        let err = store.update_window(
            "t1",
            &created.id,
            UpdateSloWindowRequest {
                expected_version: 99,
                status: Some("stale".into()),
                head_sample_rate: None,
                latency_threshold_ms: None,
                cost_anomaly_threshold_micros: None,
                payload_json: None,
            },
        );
        assert!(matches!(
            err,
            Err(TelemetryHookError::VersionConflict { expected: 99, actual: 1 })
        ));
    }

    #[test]
    fn tail_sampling_preserves_errors_latency_and_cost_anomalies() {
        let dir = tempdir().unwrap();
        let store = TelemetryHookStore::open(dir.path()).unwrap();
        let (w, _) = store.create_window("t1", "idem-tail", sample_req(false)).unwrap();

        let normal = store
            .record_span(
                "t1",
                &w.id,
                RecordSpanRequest {
                    trace_id: "tr-normal".into(),
                    latency_ms: 40,
                    cost_micros: 100,
                    is_error: false,
                },
            )
            .unwrap();
        assert!(!normal.sampled);
        assert_eq!(normal.sampling_reason, "head_dropped");

        let err_span = store
            .record_span(
                "t1",
                &w.id,
                RecordSpanRequest {
                    trace_id: "tr-err".into(),
                    latency_ms: 20,
                    cost_micros: 50,
                    is_error: true,
                },
            )
            .unwrap();
        assert!(err_span.sampled);
        assert_eq!(err_span.sampling_reason, "tail_error_preserved");

        let slow_span = store
            .record_span(
                "t1",
                &w.id,
                RecordSpanRequest {
                    trace_id: "tr-slow".into(),
                    latency_ms: 350,
                    cost_micros: 50,
                    is_error: false,
                },
            )
            .unwrap();
        assert!(slow_span.sampled);
        assert_eq!(slow_span.sampling_reason, "tail_high_latency_preserved");

        let costly = store
            .record_span(
                "t1",
                &w.id,
                RecordSpanRequest {
                    trace_id: "tr-cost".into(),
                    latency_ms: 20,
                    cost_micros: 9000,
                    is_error: false,
                },
            )
            .unwrap();
        assert!(costly.sampled);
        assert_eq!(costly.sampling_reason, "tail_cost_anomaly_preserved");
    }

    #[test]
    fn immutable_ledger_survives_window_delete_without_resurrection() {
        let dir = tempdir().unwrap();
        let store = TelemetryHookStore::open(dir.path()).unwrap();
        let (w, _) = store.create_window("t1", "idem-del", sample_req(false)).unwrap();
        store
            .record_span(
                "t1",
                &w.id,
                RecordSpanRequest {
                    trace_id: "tr-1".into(),
                    latency_ms: 300,
                    cost_micros: 100,
                    is_error: false,
                },
            )
            .unwrap();
        store.delete_window("t1", &w.id).unwrap();
        assert!(store.get_window("t1", &w.id).is_err());

        // Immutable metering ledger entry must remain intact
        let ledger = store.list_usage_ledger("t1").unwrap();
        assert_eq!(ledger.len(), 1);
        assert_eq!(ledger[0].trace_id, "tr-1");
        assert!(store.list_usage_ledger("t2").unwrap().is_empty());

        // Re-creating with same idempotency key creates a fresh ID (no resurrection)
        let (fresh, replayed) = store.create_window("t1", "idem-del", sample_req(false)).unwrap();
        assert!(!replayed);
        assert_ne!(fresh.id, w.id);
    }

    #[test]
    fn degraded_mode_envelope_flag() {
        let dir = tempdir().unwrap();
        let store = TelemetryHookStore::open(dir.path()).unwrap();
        let (w, _) = store.create_window("t1", "idem-deg", sample_req(true)).unwrap();
        assert!(w.degraded_mode);
        assert_eq!(w.status, "degraded");
        let span = store
            .record_span(
                "t1",
                &w.id,
                RecordSpanRequest {
                    trace_id: "tr-d".into(),
                    latency_ms: 500,
                    cost_micros: 100,
                    is_error: false,
                },
            )
            .unwrap();
        assert!(span.degraded_mode);
    }

    #[test]
    fn head_sampling_rate_one_samples_all() {
        let dir = tempdir().unwrap();
        let store = TelemetryHookStore::open(dir.path()).unwrap();
        let mut req = sample_req(false);
        req.head_sample_rate = 1.0;
        let (w, _) = store.create_window("t1", "idem-all", req).unwrap();
        let res = store
            .record_span(
                "t1",
                &w.id,
                RecordSpanRequest {
                    trace_id: "tr-h".into(),
                    latency_ms: 10,
                    cost_micros: 10,
                    is_error: false,
                },
            )
            .unwrap();
        assert!(res.sampled);
        assert_eq!(res.sampling_reason, "head_sampled");
    }

    #[test]
    fn checksum_changes_on_update() {
        let dir = tempdir().unwrap();
        let store = TelemetryHookStore::open(dir.path()).unwrap();
        let (w, _) = store.create_window("t1", "idem-chk", sample_req(false)).unwrap();
        let updated = store
            .update_window(
                "t1",
                &w.id,
                UpdateSloWindowRequest {
                    expected_version: 1,
                    status: Some("changed".into()),
                    head_sample_rate: None,
                    latency_threshold_ms: None,
                    cost_anomaly_threshold_micros: None,
                    payload_json: None,
                },
            )
            .unwrap();
        assert_ne!(w.audit_checksum, updated.audit_checksum);
        assert_eq!(updated.audit_checksum.len(), 64);
    }
}
