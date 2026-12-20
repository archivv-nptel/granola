-- Isolated SQL Migration for R24-F50: Zero-Downtime Blue-Green Schema & Embedding Swap (granola-blue-green-swap)
-- Extracted from migrations/20261219_batch10_federated_rag_cdc_merch_swap.sql

-- R24-F50: Zero-Downtime Blue-Green Schema & Embedding Swap
CREATE TABLE IF NOT EXISTS granola_blue_green_swaps_f50 (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    alias_name TEXT NOT NULL,
    active_slot TEXT NOT NULL CHECK (active_slot IN ('blue', 'green')),
    blue_index_uid TEXT NOT NULL,
    green_index_uid TEXT NOT NULL,
    target_embedding_model TEXT NOT NULL,
    total_docs_to_backfill BIGINT NOT NULL,
    backfilled_docs BIGINT NOT NULL DEFAULT 0,
    shadow_write_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    ephemeral_nvme_burst_gb INTEGER NOT NULL,
    expected_cutover_sha256 TEXT NOT NULL,
    status TEXT NOT NULL,
    cutover_downtime_ms BIGINT NOT NULL DEFAULT 0,
    swap_digest_sha256 TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, id)
);

-- Shared Batch 10 Idempotency, Degraded Mode & Immutable CloudEvents 1.0 Audit Ledger
CREATE TABLE IF NOT EXISTS granola_batch10_idempotency (
    tenant_id TEXT NOT NULL,
    feature_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    created_at_ms BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, feature_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS granola_batch10_degraded_mode (
    tenant_id TEXT NOT NULL,
    feature_id TEXT NOT NULL,
    degraded BOOLEAN NOT NULL DEFAULT FALSE,
    reason TEXT,
    updated_at_ms BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, feature_id)
);

CREATE TABLE IF NOT EXISTS granola_batch10_cloudevents_audit (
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
VALUES ('20261219_batch10_federated_rag_cdc_merch_swap_v1', 10)
ON CONFLICT (migration_id) DO NOTHING;
