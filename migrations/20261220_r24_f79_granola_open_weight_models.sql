-- Isolated SQL Migration for R24-F79: Open-Weight AI Model Research (Hybrid Embeddings, Cross-Encoder Reranking & Query Expansion) (granola-open-weight-models)
-- Extracted from migrations/20261219_batch16_r24_f76_to_f80.sql

CREATE TABLE IF NOT EXISTS granola_f79_open_weight_models (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    task TEXT NOT NULL,
    license TEXT NOT NULL,
    quantization TEXT NOT NULL,
    dimensions INTEGER NOT NULL,
    sha256_digest TEXT NOT NULL,
    promoted BOOLEAN NOT NULL DEFAULT FALSE,
    version BIGINT NOT NULL DEFAULT 1,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, id)
);
