-- Isolated SQL Migration for R24-F23: R37 Embedded Analytics & Executive Dashboards (granola-embedded-bi)
-- Extracted from migrations/20261219_batch5_perf_crdt_bi_pdf_flags.sql

-- R24-F23: R37 Embedded Analytics & Executive Dashboards
CREATE TABLE IF NOT EXISTS granola_report_schedules_f23 (
    tenant_id TEXT NOT NULL,
    schedule_id TEXT NOT NULL,
    dashboard_id TEXT NOT NULL,
    title TEXT NOT NULL,
    cron_expr TEXT NOT NULL,
    widget_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    embed_ttl_secs BIGINT NOT NULL CHECK (embed_ttl_secs BETWEEN 1 AND 900),
    status TEXT NOT NULL DEFAULT 'active',
    version BIGINT NOT NULL DEFAULT 1,
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, schedule_id)
);
