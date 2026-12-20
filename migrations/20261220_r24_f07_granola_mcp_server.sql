-- Isolated SQL Migration for R24-F07: Enterprise MCP Knowledge Server v2 (granola-mcp-server)
-- Extracted from migrations/20261218_batch2_rag_mcp_ingest_security.sql

-- R24-F07: Enterprise MCP Knowledge Server v2
CREATE TABLE IF NOT EXISTS granola_core_f07_state_f07 (
    id                  TEXT        NOT NULL,
    tenant_id           TEXT        NOT NULL,
    idempotency_key     TEXT        NOT NULL,
    version             BIGINT      NOT NULL DEFAULT 1,
    status              TEXT        NOT NULL,
    server_name         TEXT        NOT NULL,
    target_endpoint     TEXT        NOT NULL,
    max_retries         INTEGER     NOT NULL DEFAULT 3,
    base_backoff_ms     BIGINT      NOT NULL DEFAULT 250,
    delivery_attempts   INTEGER     NOT NULL DEFAULT 0,
    degraded_mode       BOOLEAN     NOT NULL DEFAULT FALSE,
    payload_json        JSONB       NOT NULL,
    cloudevent_json     JSONB       NOT NULL,
    audit_checksum      CHAR(64)    NOT NULL,
    created_at_epoch_ms BIGINT      NOT NULL,
    updated_at_epoch_ms BIGINT      NOT NULL,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_granola_f07_tenant_status
    ON granola_core_f07_state_f07 (tenant_id, status);
