-- Isolated SQL Migration for R24-F69: Embedded Local WASM & Mobile Edge Search SDK (granola-wasm-edge-sdk)
-- Extracted from migrations/20261219_batch14_r24_f66_to_f70.sql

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
