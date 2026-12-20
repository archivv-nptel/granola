-- Isolated SQL Migration for R24-F47: High-Throughput gRPC Streaming & CDC Ingest (granola-cdc-streaming)
-- Extracted from migrations/20261219_batch10_federated_rag_cdc_merch_swap.sql

-- R24-F47: High-Throughput gRPC Streaming & CDC Ingest
CREATE TABLE IF NOT EXISTS granola_cdc_ingest_pipelines_f47 (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    pipeline_name TEXT NOT NULL,
    source_kind TEXT NOT NULL CHECK (source_kind IN ('POSTGRES_CDC', 'KAFKA', 'R03_BUS', 'GRPC_STREAM')),
    mtls_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    micro_commit_batch_size INTEGER NOT NULL,
    target_docs_per_sec BIGINT NOT NULL,
    last_committed_lsn BIGINT NOT NULL DEFAULT 0,
    total_ingested_docs BIGINT NOT NULL DEFAULT 0,
    auto_chunking_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    pipeline_digest_sha256 TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, id)
);
