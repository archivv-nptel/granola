-- Isolated SQL Migration for R24-F01: Distributed Raft Sharding & Multi-Node Replicas (granola-raft-sharding)
-- Extracted from migrations/20261218_batch1_core_retrieval.sql

-- R24-F01: Distributed Raft Sharding & Replicas
CREATE TABLE IF NOT EXISTS granola_core_f01_state_f01 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NULL,
    status TEXT NOT NULL,
    term BIGINT NOT NULL DEFAULT 1,
    commit_index BIGINT NOT NULL DEFAULT 0,
    quorum_size INTEGER NOT NULL DEFAULT 1,
    payload_json JSONB NOT NULL,
    audit_checksum CHAR(64) NOT NULL,
    degraded_fallback_used BOOLEAN NOT NULL DEFAULT FALSE,
    created_at_epoch BIGINT NOT NULL,
    updated_at_epoch BIGINT NOT NULL,
    UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_f01_tenant_created
    ON granola_core_f01_state_f01 (tenant_id, created_at_epoch DESC);
