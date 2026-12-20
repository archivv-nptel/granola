-- Isolated SQL Migration for R24-F70: Dynamic Time-Decay & Freshness Ranking Curves (granola-time-decay)
-- Extracted from migrations/20261219_batch14_r24_f66_to_f70.sql

CREATE TABLE IF NOT EXISTS granola_time_decay_profiles (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    curve TEXT NOT NULL CHECK (curve IN ('gaussian', 'exponential', 'linear')),
    scale_seconds REAL NOT NULL,
    offset_seconds REAL NOT NULL DEFAULT 0,
    decay_at_scale REAL NOT NULL DEFAULT 0.5,
    exempt_doc_types_json TEXT NOT NULL DEFAULT '[]',
    pinned_doc_ids_json TEXT NOT NULL DEFAULT '[]',
    active INTEGER NOT NULL DEFAULT 1,
    version INTEGER NOT NULL DEFAULT 1,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, id)
);
