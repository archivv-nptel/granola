-- Isolated SQL Migration for R24-F57: Multimodal Image-to-Product & Visual Search (granola-visual-search)
-- Extracted from migrations/20261219_batch12_r24_f56_to_f60.sql

CREATE TABLE IF NOT EXISTS granola_visual_search_indexes (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    model_name TEXT NOT NULL,
    vector_space_version TEXT NOT NULL,
    dimensions INTEGER NOT NULL CHECK (dimensions BETWEEN 2 AND 2048),
    image_weight REAL NOT NULL CHECK (image_weight >= 0.0 AND image_weight <= 1.0),
    items_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    version BIGINT NOT NULL DEFAULT 1,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, id)
);
