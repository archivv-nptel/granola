-- Isolated SQL Migration for R24-F11: R07 Telemetry, Error & Usage Metering Hook (granola-telemetry-hook)
-- Extracted from migrations/20261219_batch3_telemetry_mcp_cloudevents_hybrid_ci.sql

-- Part of #6 (R24-F11, R24-F12, R24-F13, R24-F14, R24-F15)

CREATE TABLE IF NOT EXISTS granola_telemetry_slo_windows_f11 (
    id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    status TEXT NOT NULL,
    service_name TEXT NOT NULL,
    schema_version TEXT NOT NULL DEFAULT 'contracts.telemetry.otel.v1',
    head_sample_rate DOUBLE PRECISION NOT NULL CHECK (head_sample_rate >= 0.0 AND head_sample_rate <= 1.0),
    latency_threshold_ms INTEGER NOT NULL,
    cost_anomaly_threshold_micros BIGINT NOT NULL,
    total_spans_ingested BIGINT NOT NULL DEFAULT 0,
    spans_sampled BIGINT NOT NULL DEFAULT 0,
    error_spans_preserved BIGINT NOT NULL DEFAULT 0,
    degraded_mode BOOLEAN NOT NULL DEFAULT FALSE,
    payload_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    cloudevent JSONB NOT NULL,
    audit_checksum TEXT NOT NULL,
    created_at_epoch_ms BIGINT NOT NULL,
    updated_at_epoch_ms BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS granola_mcp_tool_invocations_f12 (
    id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    status TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    schema_version TEXT NOT NULL DEFAULT 'contracts.mcp.gateway.v1',
    required_fields JSONB NOT NULL DEFAULT '[]'::jsonb,
    field_types JSONB NOT NULL DEFAULT '{}'::jsonb,
    requires_approval BOOLEAN NOT NULL DEFAULT FALSE,
    approval_state TEXT NOT NULL,
    approver_id TEXT,
    invocation_count BIGINT NOT NULL DEFAULT 0,
    degraded_mode BOOLEAN NOT NULL DEFAULT FALSE,
    payload_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    cloudevent JSONB NOT NULL,
    audit_checksum TEXT NOT NULL,
    created_at_epoch_ms BIGINT NOT NULL,
    updated_at_epoch_ms BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS granola_cloudevents_outbox_f13 (
    id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    status TEXT NOT NULL,
    workflow_name TEXT NOT NULL,
    target_topic TEXT NOT NULL,
    nodes JSONB NOT NULL DEFAULT '[]'::jsonb,
    edges JSONB NOT NULL DEFAULT '[]'::jsonb,
    topological_order JSONB NOT NULL DEFAULT '[]'::jsonb,
    enqueued_count BIGINT NOT NULL DEFAULT 0,
    delivered_count BIGINT NOT NULL DEFAULT 0,
    degraded_mode BOOLEAN NOT NULL DEFAULT FALSE,
    payload_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    cloudevent JSONB NOT NULL,
    audit_checksum TEXT NOT NULL,
    created_at_epoch_ms BIGINT NOT NULL,
    updated_at_epoch_ms BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS granola_search_sync_checkpoints_f14 (
    id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    status TEXT NOT NULL,
    index_name TEXT NOT NULL,
    cursor_token TEXT,
    synced_docs BIGINT NOT NULL DEFAULT 0,
    quantization_mode TEXT NOT NULL,
    rrf_k DOUBLE PRECISION NOT NULL,
    queries_executed BIGINT NOT NULL DEFAULT 0,
    degraded_mode BOOLEAN NOT NULL DEFAULT FALSE,
    payload_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    cloudevent JSONB NOT NULL,
    audit_checksum TEXT NOT NULL,
    created_at_epoch_ms BIGINT NOT NULL,
    updated_at_epoch_ms BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS granola_ci_quality_snapshots_f15 (
    id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    status TEXT NOT NULL,
    suite_name TEXT NOT NULL,
    target_contract TEXT NOT NULL,
    expected_endpoints JSONB NOT NULL DEFAULT '[]'::jsonb,
    observed_endpoints JSONB NOT NULL DEFAULT '[]'::jsonb,
    drift_detected BOOLEAN NOT NULL DEFAULT FALSE,
    missing_endpoints JSONB NOT NULL DEFAULT '[]'::jsonb,
    p95_latency_ms INTEGER NOT NULL,
    sla_budget_ms INTEGER NOT NULL,
    idor_matrix_passed BOOLEAN NOT NULL,
    runs_executed BIGINT NOT NULL DEFAULT 0,
    degraded_mode BOOLEAN NOT NULL DEFAULT FALSE,
    payload_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    cloudevent JSONB NOT NULL,
    audit_checksum TEXT NOT NULL,
    created_at_epoch_ms BIGINT NOT NULL,
    updated_at_epoch_ms BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, idempotency_key)
);
