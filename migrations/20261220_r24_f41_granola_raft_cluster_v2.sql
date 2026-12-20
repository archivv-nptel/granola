-- Isolated SQL Migration for R24-F41: Distributed Raft Sharding & Multi-Node Cluster (granola-raft-cluster-v2)
-- Extracted from migrations/20261219_batch9_stratasearch_core_scale.sql

-- R24-F41: Distributed Raft Sharding & Multi-Node Cluster
CREATE TABLE IF NOT EXISTS granola_raft_cluster_shards_f41 (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    shard_name TEXT NOT NULL,
    cluster_id TEXT NOT NULL,
    term BIGINT NOT NULL DEFAULT 1,
    quorum_lease_ttl_ms BIGINT NOT NULL,
    leader_node_id TEXT NOT NULL,
    replicas_json JSONB NOT NULL,
    hash_ring_vnodes INTEGER NOT NULL,
    doc_count BIGINT NOT NULL DEFAULT 0,
    p99_latency_ms DOUBLE PRECISION NOT NULL,
    sla_compliant BOOLEAN NOT NULL,
    split_brain_protected BOOLEAN NOT NULL DEFAULT TRUE,
    config_digest_sha256 TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, id)
);
