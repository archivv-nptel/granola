-- Isolated SQL Migration for R24-F45: Disk-Tiered Binary Quantization (BQ/SQ8) HNSW (granola-disk-bq-hnsw)
-- Extracted from migrations/20261219_batch9_stratasearch_core_scale.sql

-- R24-F45: Disk-Tiered Binary Quantization (BQ/SQ8) HNSW
CREATE TABLE IF NOT EXISTS granola_disk_bq_sq8_hnsw_f45 (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    index_name TEXT NOT NULL,
    dimension INTEGER NOT NULL,
    quantization_mode TEXT NOT NULL CHECK (quantization_mode IN ('BQ_1BIT', 'SQ8', 'BQ_SQ8_HYBRID')),
    nvme_encrypted BOOLEAN NOT NULL DEFAULT TRUE,
    io_uring_prefetch_depth INTEGER NOT NULL,
    rescore_oversample_factor INTEGER NOT NULL,
    ram_reduction_ratio DOUBLE PRECISION NOT NULL,
    estimated_recall_at_10 DOUBLE PRECISION NOT NULL,
    vectors_json JSONB NOT NULL,
    index_digest_sha256 TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, id)
);

-- Shared Batch 9 Idempotency, Degraded Mode & Immutable CloudEvents 1.0 Audit Ledger
CREATE TABLE IF NOT EXISTS granola_batch9_idempotency (
    tenant_id TEXT NOT NULL,
    feature_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    created_at_ms BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, feature_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS granola_batch9_degraded_mode (
    tenant_id TEXT NOT NULL,
    feature_id TEXT NOT NULL,
    degraded BOOLEAN NOT NULL DEFAULT FALSE,
    reason TEXT,
    updated_at_ms BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, feature_id)
);

CREATE TABLE IF NOT EXISTS granola_batch9_cloudevents_audit (
    tenant_id TEXT NOT NULL,
    feature_id TEXT NOT NULL,
    seq BIGSERIAL,
    event_id TEXT NOT NULL,
    specversion TEXT NOT NULL DEFAULT '1.0',
    event_type TEXT NOT NULL,
    source TEXT NOT NULL,
    subject TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    time_ms BIGINT NOT NULL,
    data_json JSONB NOT NULL,
    PRIMARY KEY (tenant_id, feature_id, seq)
);

INSERT INTO granola_schema_migrations (migration_id, batch_number)
VALUES ('20261219_batch9_stratasearch_core_scale_v1', 9)
ON CONFLICT (migration_id) DO NOTHING;
