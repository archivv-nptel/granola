-- Isolated SQL Migration for R24-F56: Smart Query Rewriting & Zero-Result Recovery (granola-query-rewriter)
-- Extracted from migrations/20261219_batch12_r24_f56_to_f60.sql

-- Part of #7 (R24-F56, R24-F57, R24-F58, R24-F59, R24-F60)

CREATE TABLE IF NOT EXISTS granola_query_rewrite_policies (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    max_edit_distance SMALLINT NOT NULL CHECK (max_edit_distance BETWEEN 0 AND 3),
    fallback_hit_threshold INTEGER NOT NULL CHECK (fallback_hit_threshold BETWEEN 1 AND 10),
    enable_semantic_fallback BOOLEAN NOT NULL DEFAULT TRUE,
    pii_redaction_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    rules_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    version BIGINT NOT NULL DEFAULT 1,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, id)
);

CREATE TABLE IF NOT EXISTS granola_visual_search_indexes (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    model_name TEXT NOT NULL,
    vector_space_version TEXT NOT NULL,
    dimensions INTEGER NOT NULL CHECK (dimensions BETWEEN 2 AND 2048),
    image_weight REAL NOT NULL CHECK (image_weight >= 0.0 AND image_weight <= 1.0),
    items_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    version BIGINT NOT NULL DEFAULT 1,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, id)
);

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

CREATE TABLE IF NOT EXISTS granola_synonym_taxonomies (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    auto_approve_threshold DOUBLE PRECISION NOT NULL CHECK (auto_approve_threshold > 0.0 AND auto_approve_threshold <= 1.0),
    candidates_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    taxonomy_nodes_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    version BIGINT NOT NULL DEFAULT 1,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, id)
);
