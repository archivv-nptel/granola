-- Isolated SQL Migration for R24-F26: R25 Branded Email & Edge Inbound Reply Pipe (granola-email-edge)
-- Extracted from migrations/20261219_batch6_email_sso_graph_voice_ocr.sql

CREATE TABLE IF NOT EXISTS granola_comms_delivery_log_f26 (
    id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    from_domain TEXT NOT NULL,
    recipient_email TEXT NOT NULL,
    subject TEXT NOT NULL,
    body_sha256 TEXT NOT NULL,
    mta_sts_enforced BOOLEAN NOT NULL DEFAULT TRUE,
    dkim_hmac_signature TEXT NOT NULL,
    reply_pipe_token TEXT NOT NULL,
    enqueue_latency_ms BIGINT NOT NULL,
    sla_met BOOLEAN NOT NULL,
    status TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    created_by TEXT NOT NULL,
    updated_by TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, id)
);
