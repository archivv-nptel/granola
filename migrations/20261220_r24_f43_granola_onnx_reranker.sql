-- Isolated SQL Migration for R24-F43: Native Rust ONNX Cross-Encoder Reranker (granola-onnx-reranker)
-- Extracted from migrations/20261219_batch9_stratasearch_core_scale.sql

-- R24-F43: Native Rust ONNX Cross-Encoder Reranker
CREATE TABLE IF NOT EXISTS granola_onnx_reranker_models_f43 (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    model_name TEXT NOT NULL,
    quantization TEXT NOT NULL CHECK (quantization IN ('INT8', 'FP16', 'FP32')),
    max_candidates INTEGER NOT NULL CHECK (max_candidates BETWEEN 1 AND 50),
    pool_threads INTEGER NOT NULL CHECK (pool_threads BETWEEN 1 AND 64),
    zero_egress_enforced BOOLEAN NOT NULL DEFAULT TRUE,
    r38_fallback_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    latency_budget_ms DOUBLE PRECISION NOT NULL,
    failure_timestamps_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    circuit_open BOOLEAN NOT NULL DEFAULT FALSE,
    model_sha256 TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, id)
);
