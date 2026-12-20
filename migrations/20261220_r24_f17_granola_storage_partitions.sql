-- Isolated SQL Migration for R24-F17: Postgres/Object-Store Partitioning & Backup (granola-storage-partitions)
-- Extracted from migrations/20261219_batch4_sdk_partitions_e2ee_onboarding_billing.sql

-- R24-F17: Postgres/Object-Store Partitioning & Backup
CREATE TABLE IF NOT EXISTS granola_storage_partition_catalog_f17 (
    tenant_id TEXT NOT NULL,
    partition_id TEXT NOT NULL,
    table_name TEXT NOT NULL,
    shard_count INTEGER NOT NULL CHECK (shard_count BETWEEN 1 AND 1024),
    hash_bucket INTEGER NOT NULL CHECK (hash_bucket >= 0),
    range_start TEXT NOT NULL,
    range_end TEXT NOT NULL,
    object_store_uri TEXT NOT NULL,
    retention_days INTEGER NOT NULL CHECK (retention_days > 0),
    status TEXT NOT NULL DEFAULT 'active',
    version BIGINT NOT NULL DEFAULT 1,
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, partition_id)
);

CREATE TABLE IF NOT EXISTS granola_storage_backup_ledger_f17 (
    tenant_id TEXT NOT NULL,
    backup_id TEXT NOT NULL,
    partition_id TEXT NOT NULL,
    object_key TEXT NOT NULL,
    manifest_sha256 CHAR(64) NOT NULL,
    attestation_hmac_sha256 CHAR(64) NOT NULL,
    bytes_written BIGINT NOT NULL CHECK (bytes_written >= 0),
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, backup_id)
);
