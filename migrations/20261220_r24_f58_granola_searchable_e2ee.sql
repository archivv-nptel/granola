-- Isolated SQL Migration for R24-F58: R08 Field-Level Searchable Encryption & E2EE Vault (granola-searchable-e2ee)
-- Extracted from migrations/20261219_batch12_r24_f56_to_f60.sql

CREATE TABLE IF NOT EXISTS granola_searchable_e2ee_vaults (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    key_version INTEGER NOT NULL DEFAULT 1,
    ngram_size SMALLINT NOT NULL DEFAULT 3 CHECK (ngram_size BETWEEN 2 AND 5),
    encrypted_docs_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    blind_index_count BIGINT NOT NULL DEFAULT 0,
    version BIGINT NOT NULL DEFAULT 1,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, id)
);
