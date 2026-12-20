-- Isolated SQL Migration for R24-F59: Native Late-Interaction ColBERT / MaxSim Scoring (granola-colbert-maxsim)
-- Extracted from migrations/20261219_batch12_r24_f56_to_f60.sql

CREATE TABLE IF NOT EXISTS granola_colbert_maxsim_collections (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    token_dims INTEGER NOT NULL CHECK (token_dims BETWEEN 2 AND 1024),
    residual_bits SMALLINT NOT NULL DEFAULT 2 CHECK (residual_bits = 2),
    documents_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    version BIGINT NOT NULL DEFAULT 1,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, id)
);
