-- Isolated SQL Migration for R24-F27: SSO (SAML/OIDC), SCIM & Immutable Audit Log (granola-sso-scim)
-- Extracted from migrations/20261219_batch6_email_sso_graph_voice_ocr.sql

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
