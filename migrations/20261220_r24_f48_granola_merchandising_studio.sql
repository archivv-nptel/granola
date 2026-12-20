-- Isolated SQL Migration for R24-F48: Visual E-Commerce Merchandising & Pinning Studio (granola-merchandising-studio)
-- Extracted from migrations/20261219_batch10_federated_rag_cdc_merch_swap.sql

-- R24-F48: Visual E-Commerce Merchandising & Pinning Studio
CREATE TABLE IF NOT EXISTS granola_merch_rule_sets_f48 (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    ruleset_name TEXT NOT NULL,
    query_pattern TEXT NOT NULL,
    rules_json JSONB NOT NULL,
    topological_order_json JSONB NOT NULL,
    ruleset_digest_sha256 TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, id)
);
