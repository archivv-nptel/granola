-- Isolated SQL Migration for R24-F71: Automated RAG Evaluation & Golden-Set CI Runner (granola-rag-eval)
-- Extracted from migrations/20261219_batch15_r24_f71_to_f75.sql

-- Granola Batch 15 (R24-F71..R24-F75, Part of #7)
-- Explicit versioned schema migration DDL mirroring ACID LMDB (heed) tables.

CREATE TABLE IF NOT EXISTS granola_f71_eval_suites (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    top_k INTEGER NOT NULL,
    min_ndcg DOUBLE PRECISION NOT NULL,
    min_mrr DOUBLE PRECISION NOT NULL,
    min_recall DOUBLE PRECISION NOT NULL,
    dataset_sha256 TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    payload_json TEXT NOT NULL,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, id)
);

CREATE TABLE IF NOT EXISTS granola_f71_eval_runs (
    tenant_id TEXT NOT NULL,
    suite_id TEXT NOT NULL,
    run_id TEXT NOT NULL,
    commit_sha TEXT NOT NULL,
    gate_passed BOOLEAN NOT NULL,
    report_sha256 TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    created_at_ms BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, suite_id, run_id)
);

CREATE TABLE IF NOT EXISTS granola_f72_nl_filter_profiles (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    default_currency TEXT NOT NULL,
    min_confidence DOUBLE PRECISION NOT NULL,
    schema_fingerprint TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    payload_json TEXT NOT NULL,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, id)
);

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
