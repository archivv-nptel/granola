-- Isolated SQL Migration for R24-F61: Drop-In Algolia & Elasticsearch Migration Proxy (granola-migration-proxy)
-- Extracted from migrations/20261219_batch13_r24_f61_to_f65.sql

-- Granola Batch 13 (`R24-F61`..`R24-F65`, `Part of #7`)
-- Reference SQL schema mirroring the ACID LMDB (`heed 0.23.0`) stores.

CREATE TABLE IF NOT EXISTS granola_migration_profiles (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    source_engine TEXT NOT NULL CHECK (source_engine IN ('algolia', 'elasticsearch')),
    target_index_uid TEXT NOT NULL,
    index_map_json TEXT NOT NULL DEFAULT '{}',
    source_api_key_hmac TEXT NOT NULL DEFAULT '',
    active INTEGER NOT NULL DEFAULT 1,
    translated_count INTEGER NOT NULL DEFAULT 0,
    version INTEGER NOT NULL DEFAULT 1,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, id)
);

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

CREATE TABLE IF NOT EXISTS granola_semantic_chunk_pipelines (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    max_chunk_chars INTEGER NOT NULL,
    overlap_chars INTEGER NOT NULL,
    preserve_tables INTEGER NOT NULL DEFAULT 1,
    inject_contextual_headers INTEGER NOT NULL DEFAULT 1,
    zero_retention_raw INTEGER NOT NULL DEFAULT 1,
    version INTEGER NOT NULL DEFAULT 1,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, id)
);

CREATE TABLE IF NOT EXISTS granola_drift_policies (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    index_uid TEXT NOT NULL,
    baseline_mrr REAL NOT NULL,
    baseline_p99_ms REAL NOT NULL,
    baseline_zero_hit_rate REAL NOT NULL,
    sigma_multiplier REAL NOT NULL,
    min_samples INTEGER NOT NULL,
    active INTEGER NOT NULL DEFAULT 1,
    version INTEGER NOT NULL DEFAULT 1,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, id)
);

CREATE TABLE IF NOT EXISTS granola_byoc_clusters (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    cloud_provider TEXT NOT NULL CHECK (cloud_provider IN ('aws', 'gcp', 'azure', 'onprem')),
    vpc_id TEXT NOT NULL,
    region TEXT NOT NULL,
    namespace TEXT NOT NULL,
    replicas INTEGER NOT NULL,
    image_tag TEXT NOT NULL,
    zero_egress_enforced INTEGER NOT NULL DEFAULT 1,
    helm_values_sha256 TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, id)
);
