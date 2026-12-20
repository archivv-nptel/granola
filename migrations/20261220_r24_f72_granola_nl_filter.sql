-- Isolated SQL Migration for R24-F72: Real-Time Conversational Filter Extraction (granola-nl-filter)
-- Extracted from migrations/20261219_batch15_r24_f71_to_f75.sql

CREATE TABLE IF NOT EXISTS granola_f72_nl_filter_profiles (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    default_currency TEXT NOT NULL,
    min_confidence DOUBLE PRECISION NOT NULL,
    schema_fingerprint TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    payload_json TEXT NOT NULL,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, id)
);
