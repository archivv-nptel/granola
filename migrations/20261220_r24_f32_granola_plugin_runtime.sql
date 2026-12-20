-- Isolated SQL Migration for R24-F32: Sandboxed Plugin Marketplace & Hook Runtime (granola-plugin-runtime)
-- Extracted from migrations/20261219_batch7_sovereign_plugins_i18n_pwa_agent.sql

CREATE TABLE IF NOT EXISTS granola_installed_extensions_f32 (
    tenant_id               TEXT NOT NULL,
    id                      UUID NOT NULL,
    plugin_slug             TEXT NOT NULL,
    semver                  TEXT NOT NULL,
    hook_point              TEXT NOT NULL,
    capabilities_json       JSONB NOT NULL DEFAULT '[]'::jsonb,
    wasm_sha256             CHAR(64) NOT NULL,
    manifest_signature_hmac CHAR(64) NOT NULL,
    cold_start_ms           INTEGER NOT NULL CHECK (cold_start_ms >= 0),
    sla_met                 BOOLEAN NOT NULL,
    memory_limit_mb         INTEGER NOT NULL CHECK (memory_limit_mb BETWEEN 1 AND 256),
    status                  TEXT NOT NULL,
    version                 BIGINT NOT NULL DEFAULT 1,
    created_by              TEXT NOT NULL,
    updated_by              TEXT NOT NULL,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, id)
);

CREATE TABLE IF NOT EXISTS granola_batch7_cloudevents_ledger (
    tenant_id       TEXT NOT NULL,
    event_id        UUID NOT NULL,
    feature_id      TEXT NOT NULL CHECK (feature_id IN ('R24-F31','R24-F32','R24-F33','R24-F34','R24-F35')),
    event_type      TEXT NOT NULL,
    subject         TEXT NOT NULL,
    actor_id        TEXT NOT NULL,
    contract_id     TEXT NOT NULL,
    action          TEXT NOT NULL,
    payload_json    JSONB NOT NULL,
    recorded_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, event_id)
);

CREATE INDEX IF NOT EXISTS idx_granola_f31_tenant_status ON granola_deployment_release_meta_f31 (tenant_id, status);
CREATE INDEX IF NOT EXISTS idx_granola_f32_tenant_hook ON granola_installed_extensions_f32 (tenant_id, hook_point);
CREATE INDEX IF NOT EXISTS idx_granola_f33_tenant_locale ON granola_i18n_override_bundles_f33 (tenant_id, locale);
CREATE INDEX IF NOT EXISTS idx_granola_f34_tenant_device ON granola_mobile_sync_cursors_f34 (tenant_id, device_id);
CREATE INDEX IF NOT EXISTS idx_granola_f35_tenant_domain ON granola_autonomous_agent_runs_f35 (tenant_id, domain);
CREATE INDEX IF NOT EXISTS idx_granola_b7_events_tenant_time ON granola_batch7_cloudevents_ledger (tenant_id, recorded_at DESC);
