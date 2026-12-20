-- Isolated SQL Migration for R24-F13: R03 CloudEvents Durable Workflow Bridge (granola-cloudevents-bridge)
-- Extracted from migrations/20261219_batch3_telemetry_mcp_cloudevents_hybrid_ci.sql

CREATE TABLE IF NOT EXISTS granola_cloudevents_outbox_f13 (
    id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    status TEXT NOT NULL,
    workflow_name TEXT NOT NULL,
    target_topic TEXT NOT NULL,
    nodes JSONB NOT NULL DEFAULT '[]'::jsonb,
    edges JSONB NOT NULL DEFAULT '[]'::jsonb,
    topological_order JSONB NOT NULL DEFAULT '[]'::jsonb,
    enqueued_count BIGINT NOT NULL DEFAULT 0,
    delivered_count BIGINT NOT NULL DEFAULT 0,
    degraded_mode BOOLEAN NOT NULL DEFAULT FALSE,
    payload_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    cloudevent JSONB NOT NULL,
    audit_checksum TEXT NOT NULL,
    created_at_epoch_ms BIGINT NOT NULL,
    updated_at_epoch_ms BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, idempotency_key)
);
