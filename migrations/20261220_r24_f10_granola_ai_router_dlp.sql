-- Isolated SQL Migration for R24-F10: R38 Unified AI Router & DLP Guardrails (granola-ai-router-dlp)
-- Extracted from migrations/20261218_batch2_rag_mcp_ingest_security.sql

-- R24-F10: R38 Unified AI Router & DLP Guardrails + Immutable Usage Ledger
CREATE TABLE IF NOT EXISTS granola_ai_routing_traces_f10 (
    id                   TEXT        NOT NULL,
    tenant_id            TEXT        NOT NULL,
    idempotency_key      TEXT        NOT NULL,
    version              BIGINT      NOT NULL DEFAULT 1,
    status               TEXT        NOT NULL,
    route_profile        TEXT        NOT NULL,
    selected_model       TEXT        NOT NULL,
    dlp_mode             TEXT        NOT NULL,
    redactions_applied   INTEGER     NOT NULL DEFAULT 0,
    total_tokens_metered BIGINT      NOT NULL DEFAULT 0,
    total_cost_micros    BIGINT      NOT NULL DEFAULT 0,
    degraded_mode        BOOLEAN     NOT NULL DEFAULT FALSE,
    payload_json         JSONB       NOT NULL,
    cloudevent_json      JSONB       NOT NULL,
    audit_checksum       CHAR(64)    NOT NULL,
    created_at_epoch_ms  BIGINT      NOT NULL,
    updated_at_epoch_ms  BIGINT      NOT NULL,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, idempotency_key)
);
CREATE TABLE IF NOT EXISTS granola_f10_immutable_usage_ledger (
    entry_id            TEXT        NOT NULL,
    tenant_id           TEXT        NOT NULL,
    profile_id          TEXT        NOT NULL,
    selected_model      TEXT        NOT NULL,
    tokens              BIGINT      NOT NULL,
    cost_micros         BIGINT      NOT NULL,
    dlp_findings_count  INTEGER     NOT NULL DEFAULT 0,
    entry_checksum      CHAR(64)    NOT NULL,
    timestamp_epoch_ms  BIGINT      NOT NULL,
    PRIMARY KEY (tenant_id, entry_id)
);

COMMIT;
