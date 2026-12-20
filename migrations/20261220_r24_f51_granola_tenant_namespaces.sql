-- Isolated SQL Migration for R24-F51: Multi-Tenant Per-Customer Isolated Namespaces (granola-tenant-namespaces)
-- Extracted from migrations/20261219_batch11_namespaces_personalization_cache_i18n_facets.sql

-- Part of #7 (R24-F51, R24-F52, R24-F53, R24-F54, R24-F55)

CREATE TABLE IF NOT EXISTS granola_tenant_namespaces_f51 (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    hnsw_m INTEGER NOT NULL CHECK (hnsw_m BETWEEN 4 AND 64),
    hnsw_ef_construction INTEGER NOT NULL CHECK (hnsw_ef_construction BETWEEN 16 AND 512),
    max_vectors BIGINT NOT NULL CHECK (max_vectors > 0),
    current_vectors BIGINT NOT NULL DEFAULT 0 CHECK (current_vectors >= 0),
    qps_quota INTEGER NOT NULL CHECK (qps_quota > 0),
    burst_capacity INTEGER NOT NULL CHECK (burst_capacity >= qps_quota),
    r22_isolation_policy TEXT NOT NULL,
    key_prefix_sha256 TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_by TEXT NOT NULL,
    PRIMARY KEY (tenant_id, id)
);

CREATE TABLE IF NOT EXISTS granola_session_profiles_f52 (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    session_alias TEXT NOT NULL,
    pseudonym_sha256 TEXT NOT NULL,
    gdpr_consent BOOLEAN NOT NULL DEFAULT FALSE,
    ttl_seconds BIGINT NOT NULL CHECK (ttl_seconds BETWEEN 60 AND 86400),
    decay_half_life_secs DOUBLE PRECISION NOT NULL CHECK (decay_half_life_secs > 0),
    category_priors_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    intent_vector_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    events_observed BIGINT NOT NULL DEFAULT 0,
    r38_intent_label TEXT NOT NULL DEFAULT '',
    version BIGINT NOT NULL DEFAULT 1,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_by TEXT NOT NULL,
    PRIMARY KEY (tenant_id, id)
);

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

CREATE TABLE IF NOT EXISTS granola_tokenizer_profiles_f54 (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    supported_scripts_json JSONB NOT NULL,
    cjk_ngram_size INTEGER NOT NULL CHECK (cjk_ngram_size BETWEEN 1 AND 4),
    enable_devanagari_stemmer BOOLEAN NOT NULL DEFAULT TRUE,
    enable_arabic_normalizer BOOLEAN NOT NULL DEFAULT TRUE,
    locale_stopwords_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    lazy_mmap_budget_mb INTEGER NOT NULL CHECK (lazy_mmap_budget_mb BETWEEN 16 AND 4096),
    dict_checksum_sha256 TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_by TEXT NOT NULL,
    PRIMARY KEY (tenant_id, id)
);

CREATE TABLE IF NOT EXISTS granola_facet_configs_f55 (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    index_uid TEXT NOT NULL,
    name TEXT NOT NULL,
    facet_fields_json JSONB NOT NULL,
    range_buckets_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    geo_radius_km DOUBLE PRECISION NOT NULL DEFAULT 10.0 CHECK (geo_radius_km > 0),
    top_n_limit INTEGER NOT NULL DEFAULT 20 CHECK (top_n_limit BETWEEN 1 AND 1000),
    acl_enforcement_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    spec_digest_sha256 TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_by TEXT NOT NULL,
    PRIMARY KEY (tenant_id, id)
);

CREATE TABLE IF NOT EXISTS granola_batch11_cloudevents_audit (
    tenant_id TEXT NOT NULL,
    feature_id TEXT NOT NULL,
    seq BIGINT NOT NULL,
    event_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    source TEXT NOT NULL,
    subject TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    data_json JSONB NOT NULL,
    PRIMARY KEY (tenant_id, feature_id, seq)
);

CREATE TABLE IF NOT EXISTS granola_batch11_idempotency_keys (
    tenant_id TEXT NOT NULL,
    feature_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, feature_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS granola_batch11_degraded_modes (
    tenant_id TEXT NOT NULL,
    feature_id TEXT NOT NULL,
    degraded BOOLEAN NOT NULL DEFAULT FALSE,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, feature_id)
);
