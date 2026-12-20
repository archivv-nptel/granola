-- Isolated SQL Migration for R24-F52: Real-Time Session & User Behavioral Personalization (granola-session-personalization)
-- Extracted from migrations/20261219_batch11_namespaces_personalization_cache_i18n_facets.sql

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
