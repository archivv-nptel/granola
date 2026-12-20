-- Isolated SQL Migration for R24-F74: Sovereign Air-Gapped Appliance & FIPS 140-3 Build (granola-sovereign-fips)
-- Extracted from migrations/20261219_batch15_r24_f71_to_f75.sql

CREATE TABLE IF NOT EXISTS granola_f74_sovereign_appliances (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    fips_level TEXT NOT NULL,
    air_gapped BOOLEAN NOT NULL,
    egress_blocked BOOLEAN NOT NULL,
    sbom_sha256 TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    payload_json TEXT NOT NULL,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, id)
);
