-- Isolated SQL Migration for R24-F30: R34 Neural OCR & R43 Attachment Ingestion (granola-neural-ocr)
-- Extracted from migrations/20261219_batch6_email_sso_graph_voice_ocr.sql

--   R24-F30: granola_ocr_extraction_jobs_f30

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

CREATE TABLE IF NOT EXISTS granola_enterprise_scim_sync_f27 (
    id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    protocol TEXT NOT NULL,
    idp_issuer TEXT NOT NULL,
    scim_group_name TEXT NOT NULL,
    target_resource TEXT NOT NULL,
    target_relation TEXT NOT NULL,
    member_principals_json JSONB NOT NULL,
    rebac_tuples_json JSONB NOT NULL,
    propagation_latency_ms BIGINT NOT NULL,
    sla_met BOOLEAN NOT NULL,
    status TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    created_by TEXT NOT NULL,
    updated_by TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, id)
);

CREATE TABLE IF NOT EXISTS granola_enterprise_immutable_audit_f27 (
    tenant_id TEXT NOT NULL,
    seq BIGINT NOT NULL,
    entry_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    action TEXT NOT NULL,
    subject_id TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    chain_hmac TEXT NOT NULL,
    recorded_at BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, seq)
);

CREATE TABLE IF NOT EXISTS granola_graph_sync_entities_f28 (
    id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    namespace TEXT NOT NULL,
    entities_json JSONB NOT NULL,
    edges_json JSONB NOT NULL,
    enforce_dag BOOLEAN NOT NULL DEFAULT FALSE,
    graph_digest_sha256 TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    created_by TEXT NOT NULL,
    updated_by TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, id)
);

CREATE TABLE IF NOT EXISTS granola_audio_media_sessions_f29 (
    id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    locale TEXT NOT NULL,
    codec TEXT NOT NULL,
    sample_rate_hz INTEGER NOT NULL,
    vad_threshold REAL NOT NULL,
    text_prompt TEXT NOT NULL,
    chunk_count INTEGER NOT NULL,
    ttfa_ms BIGINT NOT NULL,
    sla_met BOOLEAN NOT NULL,
    manifest_sha256 TEXT NOT NULL,
    status TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    created_by TEXT NOT NULL,
    updated_by TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, id)
);

CREATE TABLE IF NOT EXISTS granola_ocr_extraction_jobs_f30 (
    id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    filename TEXT NOT NULL,
    mime_type TEXT NOT NULL,
    page_count INTEGER NOT NULL,
    avg_confidence REAL NOT NULL,
    routed_engine TEXT NOT NULL,
    ms_per_page BIGINT NOT NULL,
    sla_met BOOLEAN NOT NULL,
    words_json JSONB NOT NULL,
    markdown_tables TEXT NOT NULL,
    content_sha256 TEXT NOT NULL,
    status TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    created_by TEXT NOT NULL,
    updated_by TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, id)
);
