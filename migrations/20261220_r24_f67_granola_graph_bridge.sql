-- Isolated SQL Migration for R24-F67: R42 Graph-Augmented Hybrid Retrieval Bridge (granola-graph-bridge)
-- Extracted from migrations/20261219_batch14_r24_f66_to_f70.sql

CREATE TABLE IF NOT EXISTS granola_graph_bridges (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    source_index_uid TEXT NOT NULL,
    max_hops INTEGER NOT NULL DEFAULT 2,
    top_k_prefilter INTEGER NOT NULL DEFAULT 20,
    fusion_alpha REAL NOT NULL DEFAULT 0.65,
    enforce_r22_acl INTEGER NOT NULL DEFAULT 1,
    active INTEGER NOT NULL DEFAULT 1,
    version INTEGER NOT NULL DEFAULT 1,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, id)
);
