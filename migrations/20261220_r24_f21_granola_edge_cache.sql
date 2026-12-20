-- Isolated SQL Migration for R24-F21: Edge Caching & Streaming Latency Optimization (granola-edge-cache)
-- Extracted from migrations/20261219_batch5_perf_crdt_bi_pdf_flags.sql

-- R24-F21: Edge Caching, Streaming & Latency Optimization
CREATE TABLE IF NOT EXISTS granola_perf_benchmark_runs_f21 (
    tenant_id TEXT NOT NULL,
    policy_id TEXT NOT NULL,
    route_pattern TEXT NOT NULL,
    singleflight_key_sha256 CHAR(64) NOT NULL,
    ttl_secs BIGINT NOT NULL CHECK (ttl_secs BETWEEN 1 AND 86400),
    singleflight_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    baseline_p95_ms BIGINT NOT NULL CHECK (baseline_p95_ms > 0),
    observed_p95_ms BIGINT NOT NULL CHECK (observed_p95_ms >= 0),
    reduction_pct INTEGER NOT NULL,
    sla_met BOOLEAN NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    version BIGINT NOT NULL DEFAULT 1,
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, policy_id)
);
