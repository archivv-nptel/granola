-- Isolated SQL Migration for R24-F14: R24 Hybrid Lexical+Vector Search Adapter (granola-hybrid-adapter)
-- Extracted from migrations/20261219_batch3_telemetry_mcp_cloudevents_hybrid_ci.sql

CREATE TABLE IF NOT EXISTS granola_search_sync_checkpoints_f14 (
    id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    status TEXT NOT NULL,
    index_name TEXT NOT NULL,
    cursor_token TEXT,
    synced_docs BIGINT NOT NULL DEFAULT 0,
    quantization_mode TEXT NOT NULL,
    rrf_k DOUBLE PRECISION NOT NULL,
    queries_executed BIGINT NOT NULL DEFAULT 0,
    degraded_mode BOOLEAN NOT NULL DEFAULT FALSE,
    payload_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    cloudevent JSONB NOT NULL,
    audit_checksum TEXT NOT NULL,
    created_at_epoch_ms BIGINT NOT NULL,
    updated_at_epoch_ms BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, idempotency_key)
);
