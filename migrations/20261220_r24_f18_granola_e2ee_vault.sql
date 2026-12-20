-- Isolated SQL Migration for R24-F18: R08 Zero-Knowledge E2EE Sensitive Vault Mode (granola-e2ee-vault)
-- Extracted from migrations/20261219_batch4_sdk_partitions_e2ee_onboarding_billing.sql

-- R24-F18: R08 Zero-Knowledge E2EE Sensitive Vault Mode
CREATE TABLE IF NOT EXISTS granola_security_audit_ledger_f18 (
    tenant_id TEXT NOT NULL,
    vault_id TEXT NOT NULL,
    label TEXT NOT NULL,
    key_id TEXT NOT NULL,
    cipher_alg TEXT NOT NULL DEFAULT 'AES-256-GCM',
    nonce_b64 TEXT NOT NULL,
    ciphertext_b64 TEXT NOT NULL,
    ciphertext_sha256 CHAR(64) NOT NULL,
    rebac_tuples JSONB NOT NULL DEFAULT '[]'::jsonb,
    version BIGINT NOT NULL DEFAULT 1,
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, vault_id)
);

CREATE TABLE IF NOT EXISTS granola_security_immutable_events_f18 (
    tenant_id TEXT NOT NULL,
    event_id TEXT NOT NULL,
    vault_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    payload JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, event_id)
);
