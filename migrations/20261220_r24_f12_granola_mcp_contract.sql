-- Isolated SQL Migration for R24-F12: Typed MCP Server Tool Schema Contract (granola-mcp-contract)
-- Extracted from migrations/20261219_batch3_telemetry_mcp_cloudevents_hybrid_ci.sql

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
