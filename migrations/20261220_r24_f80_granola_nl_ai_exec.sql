-- Isolated SQL Migration for R24-F80: Autonomous Natural-Language AI Execution (granola-nl-ai-exec)
-- Extracted from migrations/20261219_batch16_r24_f76_to_f80.sql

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
