-- Isolated SQL Migration for R24-F78: Adaptive Per-Tenant Learned Ranking (LTR) Engine (granola-ltr-engine)
-- Extracted from migrations/20261219_batch16_r24_f76_to_f80.sql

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
