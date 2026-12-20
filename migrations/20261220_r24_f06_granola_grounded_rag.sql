-- Isolated SQL Migration for R24-F06: R38-Backed Grounded Chats / RAG (granola-grounded-rag)
-- Extracted from migrations/20261218_batch2_rag_mcp_ingest_security.sql

-- R24-F06: R38-Backed Grounded /chats RAG
CREATE TABLE IF NOT EXISTS granola_core_f06_state_f06 (
    id                  TEXT        NOT NULL,
    tenant_id           TEXT        NOT NULL,
    idempotency_key     TEXT        NOT NULL,
    version             BIGINT      NOT NULL DEFAULT 1,
    status              TEXT        NOT NULL,
    query_plan_cost     DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    memory_budget_mb    INTEGER     NOT NULL DEFAULT 512,
    spill_to_disk       BOOLEAN     NOT NULL DEFAULT FALSE,
    degraded_mode       BOOLEAN     NOT NULL DEFAULT FALSE,
    payload_json        JSONB       NOT NULL,
    cloudevent_json     JSONB       NOT NULL,
    audit_checksum      CHAR(64)    NOT NULL,
    created_at_epoch_ms BIGINT      NOT NULL,
    updated_at_epoch_ms BIGINT      NOT NULL,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_granola_f06_tenant_status
    ON granola_core_f06_state_f06 (tenant_id, status);
