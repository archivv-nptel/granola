-- Isolated SQL Migration for R24-F02: R22 ReBAC RoaringBitmap Pre-Filter ACL Engine (granola-rebac-prefilter)
-- Extracted from migrations/20261218_batch1_core_retrieval.sql

-- R24-F02: R22 ReBAC RoaringBitmap Pre-Filter
CREATE TABLE IF NOT EXISTS granola_core_f02_state_f02 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NULL,
    status TEXT NOT NULL,
    zed_token BIGINT NOT NULL DEFAULT 1,
    payload_json JSONB NOT NULL,
    audit_checksum CHAR(64) NOT NULL,
    degraded_fallback_used BOOLEAN NOT NULL DEFAULT FALSE,
    created_at_epoch BIGINT NOT NULL,
    updated_at_epoch BIGINT NOT NULL,
    UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_f02_tenant_zed
    ON granola_core_f02_state_f02 (tenant_id, zed_token DESC);
