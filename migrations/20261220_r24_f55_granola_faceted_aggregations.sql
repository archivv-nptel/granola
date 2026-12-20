-- Isolated SQL Migration for R24-F55: Structured Faceted Aggregations & Range Histograms (granola-faceted-aggregations)
-- Extracted from migrations/20261219_batch11_namespaces_personalization_cache_i18n_facets.sql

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
