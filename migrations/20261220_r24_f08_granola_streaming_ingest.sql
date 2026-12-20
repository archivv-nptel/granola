-- Isolated SQL Migration for R24-F08: Streaming gRPC & Arrow Bulk Ingest (granola-streaming-ingest)
-- Extracted from migrations/20261218_batch2_rag_mcp_ingest_security.sql

-- R24-F08: Streaming gRPC / Arrow Bulk Ingest
CREATE TABLE IF NOT EXISTS granola_core_f08_state_f08 (
    id                  TEXT        NOT NULL,
    tenant_id           TEXT        NOT NULL,
    idempotency_key     TEXT        NOT NULL,
    version             BIGINT      NOT NULL DEFAULT 1,
    status              TEXT        NOT NULL,
    pipeline_name       TEXT        NOT NULL,
    abi_version         TEXT        NOT NULL,
    cpu_quota_ms        BIGINT      NOT NULL,
    ram_quota_mb        BIGINT      NOT NULL,
    ingested_rows       BIGINT      NOT NULL DEFAULT 0,
    degraded_mode       BOOLEAN     NOT NULL DEFAULT FALSE,
    payload_json        JSONB       NOT NULL,
    cloudevent_json     JSONB       NOT NULL,
    audit_checksum      CHAR(64)    NOT NULL,
    created_at_epoch_ms BIGINT      NOT NULL,
    updated_at_epoch_ms BIGINT      NOT NULL,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_granola_f08_tenant_status
    ON granola_core_f08_state_f08 (tenant_id, status);
