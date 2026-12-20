-- Isolated SQL Migration for R24-F09: R22 Authzed ReBAC Tenant Isolation (granola-authzed-isolation)
-- Extracted from migrations/20261218_batch2_rag_mcp_ingest_security.sql

-- R24-F09: R22 Authzed ReBAC & Tenant Isolation + Transactional Outbox
CREATE TABLE IF NOT EXISTS granola_reliability_incidents_f09 (
    id                      TEXT             NOT NULL,
    tenant_id               TEXT             NOT NULL,
    idempotency_key         TEXT             NOT NULL,
    version                 BIGINT           NOT NULL DEFAULT 1,
    status                  TEXT             NOT NULL,
    policy_namespace        TEXT             NOT NULL,
    zed_token               TEXT             NOT NULL,
    rate_limit_capacity     INTEGER          NOT NULL,
    rate_limit_refill_sec   DOUBLE PRECISION NOT NULL,
    outbox_pending          INTEGER          NOT NULL DEFAULT 0,
    degraded_mode           BOOLEAN          NOT NULL DEFAULT FALSE,
    payload_json            JSONB            NOT NULL,
    cloudevent_json         JSONB            NOT NULL,
    audit_checksum          CHAR(64)         NOT NULL,
    created_at_epoch_ms     BIGINT           NOT NULL,
    updated_at_epoch_ms     BIGINT           NOT NULL,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, idempotency_key)
);
CREATE TABLE IF NOT EXISTS granola_f09_transactional_outbox (
    event_id            TEXT        NOT NULL,
    tenant_id           TEXT        NOT NULL,
    policy_id           TEXT        NOT NULL,
    payload_json        JSONB       NOT NULL,
    replayed            BOOLEAN     NOT NULL DEFAULT FALSE,
    audit_checksum      CHAR(64)    NOT NULL,
    created_at_epoch_ms BIGINT      NOT NULL,
    PRIMARY KEY (tenant_id, event_id)
);
