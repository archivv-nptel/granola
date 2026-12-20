-- Isolated SQL Migration for R24-F62: Geo-Distributed Edge Search Delivery Network (granola-edge-sdn)
-- Extracted from migrations/20261219_batch13_r24_f61_to_f65.sql

CREATE TABLE IF NOT EXISTS granola_edge_sdn_configs (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    primary_region TEXT NOT NULL,
    allowed_regions_json TEXT NOT NULL,
    target_p95_ms INTEGER NOT NULL,
    max_lag_ms INTEGER NOT NULL,
    nats_subject TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1,
    current_seq INTEGER NOT NULL DEFAULT 0,
    version INTEGER NOT NULL DEFAULT 1,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, id)
);
