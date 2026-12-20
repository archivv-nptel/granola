-- Isolated SQL Migration for R24-F19: Zero-Friction Importer & Interactive Templates (granola-onboarding-importer)
-- Extracted from migrations/20261219_batch4_sdk_partitions_e2ee_onboarding_billing.sql

-- R24-F19: Zero-Friction Importer & Interactive Templates
CREATE TABLE IF NOT EXISTS granola_onboarding_progress_f19 (
    tenant_id TEXT NOT NULL,
    onboarding_id TEXT NOT NULL,
    template_slug TEXT NOT NULL,
    source_format TEXT NOT NULL,
    stage TEXT NOT NULL,
    steps JSONB NOT NULL DEFAULT '[]'::jsonb,
    topological_order JSONB NOT NULL DEFAULT '[]'::jsonb,
    payload_sha256 CHAR(64) NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, onboarding_id)
);
