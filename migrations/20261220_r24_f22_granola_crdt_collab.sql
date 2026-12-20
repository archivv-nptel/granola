-- Isolated SQL Migration for R24-F22: R11 CRDT Multiplayer Co-Editing & Presence (granola-crdt-collab)
-- Extracted from migrations/20261219_batch5_perf_crdt_bi_pdf_flags.sql

-- R24-F22: R11 CRDT Multiplayer Co-Editing & Presence
CREATE TABLE IF NOT EXISTS granola_collab_crdt_snapshots_f22 (
    tenant_id TEXT NOT NULL,
    snapshot_id TEXT NOT NULL,
    doc_id TEXT NOT NULL,
    state_vector JSONB NOT NULL DEFAULT '{}'::jsonb,
    active_editors JSONB NOT NULL DEFAULT '[]'::jsonb,
    state_digest_sha256 CHAR(64) NOT NULL,
    payload_delta_b64 TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, snapshot_id)
);
