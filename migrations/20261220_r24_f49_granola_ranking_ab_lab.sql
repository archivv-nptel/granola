-- Isolated SQL Migration for R24-F49: R16 Search Ranking & Relevance A/B Experiment Lab (granola-ranking-ab-lab)
-- Extracted from migrations/20261219_batch10_federated_rag_cdc_merch_swap.sql

-- R24-F49: R16 Search Ranking & Relevance A/B Experiment Lab
CREATE TABLE IF NOT EXISTS granola_ranking_experiments_f49 (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    experiment_name TEXT NOT NULL,
    cookie_less_hash_salt TEXT NOT NULL,
    arms_json JSONB NOT NULL,
    status TEXT NOT NULL,
    experiment_digest_sha256 TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, id)
);
