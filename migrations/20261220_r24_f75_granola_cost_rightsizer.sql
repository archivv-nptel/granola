-- Isolated SQL Migration for R24-F75: Automated Index Cost & Memory Right-Sizer (granola-cost-rightsizer)
-- Extracted from migrations/20261219_batch15_r24_f71_to_f75.sql

CREATE TABLE IF NOT EXISTS granola_f75_cost_profiles (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    index_name TEXT NOT NULL,
    vector_count BIGINT NOT NULL,
    dimensions INTEGER NOT NULL,
    current_ram_gb DOUBLE PRECISION NOT NULL,
    max_p99_ms DOUBLE PRECISION NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    payload_json TEXT NOT NULL,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, id)
);
