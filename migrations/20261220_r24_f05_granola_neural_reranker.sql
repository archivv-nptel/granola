-- Isolated SQL Migration for R24-F05: R38 Cross-Encoder Neural Reranker (granola-neural-reranker)
-- Extracted from migrations/20261218_batch1_core_retrieval.sql

-- R24-F05: R38 Cross-Encoder Neural Reranker
CREATE TABLE IF NOT EXISTS granola_core_f05_state_f05 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NULL,
    status TEXT NOT NULL,
    model_id TEXT NOT NULL,
    payload_json JSONB NOT NULL,
    prev_audit_checksum CHAR(64) NOT NULL,
    audit_checksum CHAR(64) NOT NULL,
    degraded_fallback_used BOOLEAN NOT NULL DEFAULT FALSE,
    created_at_epoch BIGINT NOT NULL,
    updated_at_epoch BIGINT NOT NULL,
    UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_f05_tenant_created
    ON granola_core_f05_state_f05 (tenant_id, created_at_epoch DESC);
