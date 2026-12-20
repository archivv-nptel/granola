-- Isolated SQL Migration for R24-F15: Automated Contract, Load & Regression CI Suite (granola-ci-suite)
-- Extracted from migrations/20261219_batch3_telemetry_mcp_cloudevents_hybrid_ci.sql

CREATE TABLE IF NOT EXISTS granola_ci_quality_snapshots_f15 (
    id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    status TEXT NOT NULL,
    suite_name TEXT NOT NULL,
    target_contract TEXT NOT NULL,
    expected_endpoints JSONB NOT NULL DEFAULT '[]'::jsonb,
    observed_endpoints JSONB NOT NULL DEFAULT '[]'::jsonb,
    drift_detected BOOLEAN NOT NULL DEFAULT FALSE,
    missing_endpoints JSONB NOT NULL DEFAULT '[]'::jsonb,
    p95_latency_ms INTEGER NOT NULL,
    sla_budget_ms INTEGER NOT NULL,
    idor_matrix_passed BOOLEAN NOT NULL,
    runs_executed BIGINT NOT NULL DEFAULT 0,
    degraded_mode BOOLEAN NOT NULL DEFAULT FALSE,
    payload_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    cloudevent JSONB NOT NULL,
    audit_checksum TEXT NOT NULL,
    created_at_epoch_ms BIGINT NOT NULL,
    updated_at_epoch_ms BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, idempotency_key)
);
