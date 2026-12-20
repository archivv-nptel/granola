-- Isolated SQL Migration for R24-F04: SPLADE + BM25 + Dense Hybrid Fusion (granola-hybrid-fusion)
-- Extracted from migrations/20261218_batch1_core_retrieval.sql

-- R24-F04: SPLADE + BM25 + Dense Hybrid Fusion
CREATE TABLE IF NOT EXISTS granola_core_f04_state_f04 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NULL,
    status TEXT NOT NULL,
    strategy TEXT NOT NULL,
    payload_json JSONB NOT NULL,
    audit_checksum CHAR(64) NOT NULL,
    degraded_fallback_used BOOLEAN NOT NULL DEFAULT FALSE,
    created_at_epoch BIGINT NOT NULL,
    updated_at_epoch BIGINT NOT NULL,
    UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_f04_tenant_created
    ON granola_core_f04_state_f04 (tenant_id, created_at_epoch DESC);
