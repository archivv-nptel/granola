-- Isolated SQL Migration for R24-F53: Semantic Query Caching & Prefix Autocomplete (granola-semantic-cache)
-- Extracted from migrations/20261219_batch11_namespaces_personalization_cache_i18n_facets.sql

CREATE TABLE IF NOT EXISTS granola_semantic_caches_f53 (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    index_uid TEXT NOT NULL,
    normalized_query TEXT NOT NULL,
    query_hash_sha256 TEXT NOT NULL,
    query_embedding_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    cached_response_json JSONB NOT NULL,
    commit_epoch BIGINT NOT NULL DEFAULT 0,
    similarity_threshold REAL NOT NULL CHECK (similarity_threshold >= 0.5 AND similarity_threshold <= 1.0),
    hit_count BIGINT NOT NULL DEFAULT 0,
    prefix_suggestions_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    version BIGINT NOT NULL DEFAULT 1,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_by TEXT NOT NULL,
    PRIMARY KEY (tenant_id, id)
);
