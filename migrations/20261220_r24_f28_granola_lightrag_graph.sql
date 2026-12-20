-- Isolated SQL Migration for R24-F28: R42 LightRAG Multi-Hop Context Enrichment (granola-lightrag-graph)
-- Extracted from migrations/20261219_batch6_email_sso_graph_voice_ocr.sql

CREATE TABLE IF NOT EXISTS granola_graph_sync_entities_f28 (
    id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    namespace TEXT NOT NULL,
    entities_json JSONB NOT NULL,
    edges_json JSONB NOT NULL,
    enforce_dag BOOLEAN NOT NULL DEFAULT FALSE,
    graph_digest_sha256 TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    created_by TEXT NOT NULL,
    updated_by TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, id)
);
