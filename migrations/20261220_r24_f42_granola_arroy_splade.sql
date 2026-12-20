-- Isolated SQL Migration for R24-F42: Hybrid Arroy-HNSW + Learned Sparse (SPLADE) (granola-arroy-splade)
-- Extracted from migrations/20261219_batch9_stratasearch_core_scale.sql

-- R24-F42: Hybrid Arroy-HNSW + Learned Sparse (SPLADE)
CREATE TABLE IF NOT EXISTS granola_arroy_splade_indexes_f42 (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    index_name TEXT NOT NULL,
    dense_dim INTEGER NOT NULL,
    hnsw_m INTEGER NOT NULL,
    hnsw_ef_construction INTEGER NOT NULL,
    splade_top_k_prune INTEGER NOT NULL,
    rrf_k REAL NOT NULL,
    bm25_weight REAL NOT NULL,
    dense_weight REAL NOT NULL,
    sparse_weight REAL NOT NULL,
    docs_json JSONB NOT NULL,
    index_digest_sha256 TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, id)
);
