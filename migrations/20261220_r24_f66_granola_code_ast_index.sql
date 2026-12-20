-- Isolated SQL Migration for R24-F66: Code-Aware AST & Symbol Hybrid Search Index (granola-code-ast-index)
-- Extracted from migrations/20261219_batch14_r24_f66_to_f70.sql

-- Granola Batch 14 (`R24-F66`..`R24-F70`, `Part of #7`)
-- Reference SQL schema mirroring the ACID LMDB (`heed 0.23.0`) stores.

CREATE TABLE IF NOT EXISTS granola_code_ast_repos (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    repo_url TEXT NOT NULL,
    default_branch TEXT NOT NULL DEFAULT 'main',
    allowed_principals_json TEXT NOT NULL DEFAULT '[]',
    symbol_count INTEGER NOT NULL DEFAULT 0,
    last_commit_sha TEXT NOT NULL DEFAULT '',
    active INTEGER NOT NULL DEFAULT 1,
    version INTEGER NOT NULL DEFAULT 1,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, id)
);

CREATE TABLE IF NOT EXISTS granola_graph_bridges (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    source_index_uid TEXT NOT NULL,
    max_hops INTEGER NOT NULL DEFAULT 2,
    top_k_prefilter INTEGER NOT NULL DEFAULT 20,
    fusion_alpha REAL NOT NULL DEFAULT 0.65,
    enforce_r22_acl INTEGER NOT NULL DEFAULT 1,
    active INTEGER NOT NULL DEFAULT 1,
    version INTEGER NOT NULL DEFAULT 1,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, id)
);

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

CREATE TABLE IF NOT EXISTS granola_wasm_edge_sdk_profiles (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    target_platform TEXT NOT NULL CHECK (target_platform IN ('wasm32', 'ios-uniffi', 'android-uniffi', 'desktop-native')),
    feature_flags_json TEXT NOT NULL DEFAULT '[]',
    max_bundle_kb INTEGER NOT NULL DEFAULT 2048,
    estimated_bundle_kb INTEGER NOT NULL,
    on_device_only INTEGER NOT NULL DEFAULT 1,
    active INTEGER NOT NULL DEFAULT 1,
    version INTEGER NOT NULL DEFAULT 1,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, id)
);

CREATE TABLE IF NOT EXISTS granola_time_decay_profiles (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    curve TEXT NOT NULL CHECK (curve IN ('gaussian', 'exponential', 'linear')),
    scale_seconds REAL NOT NULL,
    offset_seconds REAL NOT NULL DEFAULT 0,
    decay_at_scale REAL NOT NULL DEFAULT 0.5,
    exempt_doc_types_json TEXT NOT NULL DEFAULT '[]',
    pinned_doc_ids_json TEXT NOT NULL DEFAULT '[]',
    active INTEGER NOT NULL DEFAULT 1,
    version INTEGER NOT NULL DEFAULT 1,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, id)
);
