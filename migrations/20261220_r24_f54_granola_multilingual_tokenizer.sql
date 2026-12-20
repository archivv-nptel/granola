-- Isolated SQL Migration for R24-F54: Multilingual CJK/Indic/Arabic Tokenization Engine (granola-multilingual-tokenizer)
-- Extracted from migrations/20261219_batch11_namespaces_personalization_cache_i18n_facets.sql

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
