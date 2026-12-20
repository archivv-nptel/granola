-- Isolated SQL Migration for R24-F73: Incremental Snapshots & Point-in-Time Recovery (granola-pitr-snapshots)
-- Extracted from migrations/20261219_batch15_r24_f71_to_f75.sql

CREATE TABLE IF NOT EXISTS granola_f73_pitr_policies (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    storage_target TEXT NOT NULL,
    rpo_seconds BIGINT NOT NULL,
    rto_seconds BIGINT NOT NULL,
    upload_throttle_mbps INTEGER NOT NULL,
    encryption_key_id TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    payload_json TEXT NOT NULL,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, id)
);

CREATE TABLE IF NOT EXISTS granola_f73_pitr_snapshots (
    tenant_id TEXT NOT NULL,
    policy_id TEXT NOT NULL,
    id TEXT NOT NULL,
    parent_snapshot_id TEXT,
    lsn BIGINT NOT NULL,
    size_bytes BIGINT NOT NULL,
    sha256_manifest TEXT NOT NULL,
    created_at_ms BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, policy_id, id)
);
