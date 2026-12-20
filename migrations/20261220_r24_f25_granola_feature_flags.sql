-- Isolated SQL Migration for R24-F25: R16 Feature Flags & Controlled Rollout SDK (granola-feature-flags)
-- Extracted from migrations/20261219_batch5_perf_crdt_bi_pdf_flags.sql

-- R24-F25: R16 Feature Flags & Controlled Rollout SDK
CREATE TABLE IF NOT EXISTS granola_experiment_assignments_f25 (
    tenant_id TEXT NOT NULL,
    flag_id TEXT NOT NULL,
    flag_key TEXT NOT NULL,
    salt TEXT NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    kill_switch BOOLEAN NOT NULL DEFAULT FALSE,
    rollout_bps INTEGER NOT NULL CHECK (rollout_bps BETWEEN 0 AND 10000),
    variants JSONB NOT NULL DEFAULT '[]'::jsonb,
    version BIGINT NOT NULL DEFAULT 1,
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, flag_id)
);

CREATE TABLE IF NOT EXISTS granola_experiment_exposure_ledger_f25 (
    tenant_id TEXT NOT NULL,
    exposure_id TEXT NOT NULL,
    flag_id TEXT NOT NULL,
    subject_id TEXT NOT NULL,
    bucket_bps INTEGER NOT NULL,
    variant TEXT NOT NULL,
    served BOOLEAN NOT NULL,
    reason TEXT NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, exposure_id)
);

COMMIT;
