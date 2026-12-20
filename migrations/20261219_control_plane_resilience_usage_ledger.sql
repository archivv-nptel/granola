-- Shared Granola Control Plane Resilience & Immutable Metering DDL
-- Applies across all implemented features (R24-F01..R24-F55, Batches 1-11)

CREATE TABLE IF NOT EXISTS granola_usage_ledger (
    tenant_id TEXT NOT NULL,
    seq BIGINT NOT NULL,
    id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    feature_id TEXT NOT NULL,
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    status_code INTEGER NOT NULL,
    occurred_at_unix BIGINT NOT NULL,
    hmac_sha256_hex TEXT NOT NULL,
    PRIMARY KEY (tenant_id, seq)
);

CREATE INDEX IF NOT EXISTS idx_granola_usage_ledger_feature
    ON granola_usage_ledger (tenant_id, feature_id, seq DESC);

CREATE TABLE IF NOT EXISTS granola_circuit_breakers (
    tenant_id TEXT NOT NULL,
    feature_id TEXT NOT NULL,
    failure_timestamps_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    open_until_epoch BIGINT,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, feature_id)
);

CREATE TABLE IF NOT EXISTS granola_rate_limit_buckets (
    tenant_id TEXT NOT NULL,
    feature_id TEXT NOT NULL,
    tokens DOUBLE PRECISION NOT NULL,
    last_refill_epoch BIGINT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, feature_id)
);
