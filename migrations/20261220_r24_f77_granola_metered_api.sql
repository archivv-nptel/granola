-- Isolated SQL Migration for R24-F77: Metered High-Volume Hybrid Search & Rerank API (granola-metered-api)
-- Extracted from migrations/20261219_batch16_r24_f76_to_f80.sql

CREATE TABLE IF NOT EXISTS granola_f77_api_plans (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    price_per_1k_usd DOUBLE PRECISION NOT NULL,
    monthly_quota BIGINT NOT NULL,
    used_requests BIGINT NOT NULL DEFAULT 0,
    burst_limit_per_min INTEGER NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, id)
);

CREATE TABLE IF NOT EXISTS granola_f77_usage_ledger (
    tenant_id TEXT NOT NULL,
    plan_id TEXT NOT NULL,
    id TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    request_count BIGINT NOT NULL,
    cost_usd DOUBLE PRECISION NOT NULL,
    hmac_signature TEXT NOT NULL,
    created_at_ms BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, plan_id, id)
);
