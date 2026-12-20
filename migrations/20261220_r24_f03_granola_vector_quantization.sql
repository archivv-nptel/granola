-- Isolated SQL Migration for R24-F03: Binary / PQ 8x Vector Quantization (granola-vector-quantization)
-- Extracted from migrations/20261218_batch1_core_retrieval.sql

-- R24-F03: Binary & PQ 8x Vector Quantization
CREATE TABLE IF NOT EXISTS granola_core_f03_state_f03 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NULL,
    status TEXT NOT NULL,
    lamport_clock BIGINT NOT NULL DEFAULT 1,
    mode TEXT NOT NULL,
    payload_json JSONB NOT NULL,
    audit_checksum CHAR(64) NOT NULL,
    degraded_fallback_used BOOLEAN NOT NULL DEFAULT FALSE,
    created_at_epoch BIGINT NOT NULL,
    updated_at_epoch BIGINT NOT NULL,
    UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_f03_tenant_clock
    ON granola_core_f03_state_f03 (tenant_id, lamport_clock DESC);
