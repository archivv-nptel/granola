-- Isolated SQL Migration for R24-F64: Real-Time Anomaly & Relevance Drift Monitor (R07) (granola-drift-monitor)
-- Mirrors ACID LMDB (heed) versioned databases for PostgreSQL/SQL parity

CREATE TABLE IF NOT EXISTS granola_f64_drift_monitor_records (
    tenant_id TEXT NOT NULL,
    record_id TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    payload_json JSONB NOT NULL,
    digest_sha256 TEXT NOT NULL,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, record_id)
);

CREATE TABLE IF NOT EXISTS granola_f64_drift_monitor_idempotency (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_hash_sha256 TEXT NOT NULL,
    response_json JSONB NOT NULL,
    created_at_ms BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_granola_f64_drift_monitor_updated ON granola_f64_drift_monitor_records (tenant_id, updated_at_ms DESC);
