-- Isolated SQL Migration for R24-F34: Offline-First Responsive PWA & Push Alerts (granola-pwa-sync)
-- Extracted from migrations/20261219_batch7_sovereign_plugins_i18n_pwa_agent.sql

CREATE TABLE IF NOT EXISTS granola_mobile_sync_cursors_f34 (
    tenant_id               TEXT NOT NULL,
    id                      UUID NOT NULL,
    device_id               TEXT NOT NULL,
    storage_engine          TEXT NOT NULL CHECK (storage_engine IN ('indexeddb', 'opfs')),
    push_endpoint           TEXT NOT NULL,
    lighthouse_pwa_score    SMALLINT NOT NULL CHECK (lighthouse_pwa_score BETWEEN 0 AND 100),
    sla_met                 BOOLEAN NOT NULL,
    checkpoint_seq          BIGINT NOT NULL DEFAULT 0,
    applied_op_ids_json     JSONB NOT NULL DEFAULT '[]'::jsonb,
    queue_sha256            CHAR(64) NOT NULL,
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
