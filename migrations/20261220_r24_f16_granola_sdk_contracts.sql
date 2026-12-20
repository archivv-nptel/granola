-- Isolated SQL Migration for R24-F16: Frozen v1.0 OpenAPI/gRPC Typed Client SDKs (granola-sdk-contracts)
-- Extracted from migrations/20261219_batch4_sdk_partitions_e2ee_onboarding_billing.sql

-- R24-F16: Frozen v1.0 OpenAPI/gRPC & Typed Client SDKs
CREATE TABLE IF NOT EXISTS granola_api_key_grants_f16 (
    tenant_id TEXT NOT NULL,
    grant_id TEXT NOT NULL,
    name TEXT NOT NULL,
    sdk_target TEXT NOT NULL,
    schema_version TEXT NOT NULL CHECK (schema_version LIKE '1.0.%'),
    scopes JSONB NOT NULL DEFAULT '[]'::jsonb,
    token_fingerprint_sha256 CHAR(64) NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    version BIGINT NOT NULL DEFAULT 1,
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, grant_id)
);

CREATE INDEX IF NOT EXISTS idx_granola_api_key_grants_f16_tenant_status
    ON granola_api_key_grants_f16 (tenant_id, status);
