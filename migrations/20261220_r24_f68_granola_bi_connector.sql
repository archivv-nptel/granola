-- Isolated SQL Migration for R24-F68: SQL-Query & R37 BI Search Analytics Connector (granola-bi-connector)
-- Extracted from migrations/20261219_batch14_r24_f66_to_f70.sql

CREATE TABLE IF NOT EXISTS granola_bi_connectors (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    target_bi_engine TEXT NOT NULL,
    export_format TEXT NOT NULL CHECK (export_format IN ('parquet', 'arrow_ipc', 'ndjson')),
    compaction_interval_mins INTEGER NOT NULL DEFAULT 60,
    strip_pii INTEGER NOT NULL DEFAULT 1,
    active INTEGER NOT NULL DEFAULT 1,
    exported_rows INTEGER NOT NULL DEFAULT 0,
    version INTEGER NOT NULL DEFAULT 1,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, id)
);
