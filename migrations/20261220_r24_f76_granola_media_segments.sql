-- Isolated SQL Migration for R24-F76: Multi-Vector Audio/Video Timestamp Segment Index (granola-media-segments)
-- Extracted from migrations/20261219_batch16_r24_f76_to_f80.sql

-- Granola Batch 16 (R24-F76..R24-F80, Part of #7)
-- Final batch SQL migration DDL mirroring ACID LMDB (heed) tables.

CREATE TABLE IF NOT EXISTS granola_f76_media_assets (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    title TEXT NOT NULL,
    media_type TEXT NOT NULL,
    duration_ms BIGINT NOT NULL,
    manifest_sha256 TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    payload_json TEXT NOT NULL,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, id)
);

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

CREATE TABLE IF NOT EXISTS granola_f78_ltr_models (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    learning_rate DOUBLE PRECISION NOT NULL,
    ips_exponent DOUBLE PRECISION NOT NULL,
    trained_clicks BIGINT NOT NULL DEFAULT 0,
    model_sha256 TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    payload_json TEXT NOT NULL,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, id)
);

CREATE TABLE IF NOT EXISTS granola_f79_open_weight_models (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    task TEXT NOT NULL,
    license TEXT NOT NULL,
    quantization TEXT NOT NULL,
    dimensions INTEGER NOT NULL,
    sha256_digest TEXT NOT NULL,
    promoted BOOLEAN NOT NULL DEFAULT FALSE,
    version BIGINT NOT NULL DEFAULT 1,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, id)
);

CREATE TABLE IF NOT EXISTS granola_f80_nl_ai_plans (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    goal TEXT NOT NULL,
    estimated_cost_usd DOUBLE PRECISION NOT NULL,
    max_embed_usd DOUBLE PRECISION NOT NULL,
    p99_latency_ms_sla INTEGER NOT NULL,
    jwt_tenant_isolation_enforced BOOLEAN NOT NULL DEFAULT TRUE,
    status TEXT NOT NULL,
    approved_by TEXT,
    plan_sha256 TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    payload_json TEXT NOT NULL,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, id)
);
