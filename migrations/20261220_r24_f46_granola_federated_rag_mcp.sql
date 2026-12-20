-- Isolated SQL Migration for R24-F46: Ecosystem Federated 43-Repo RAG & MCP Server (granola-federated-rag-mcp)
-- Extracted from migrations/20261219_batch10_federated_rag_cdc_merch_swap.sql

-- R24-F46: Ecosystem Federated 43-Repo RAG & MCP Server
CREATE TABLE IF NOT EXISTS granola_federated_rag_meshes_f46 (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    mesh_name TEXT NOT NULL,
    mcp_firewall_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    hedged_timeout_ms BIGINT NOT NULL,
    max_fanout_repos INTEGER NOT NULL CHECK (max_fanout_repos BETWEEN 1 AND 43),
    repos_json JSONB NOT NULL,
    mesh_digest_sha256 TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, id)
);
