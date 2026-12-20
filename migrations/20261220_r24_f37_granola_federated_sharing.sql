-- Isolated SQL Migration for R24-F37: Cross-Org Federated Sharing & Data Marketplace (granola-federated-sharing)
-- Extracted from migrations/20261219_batch8_geo_federation_web_desktop_platform.sql

CREATE TABLE IF NOT EXISTS granola_ecosystem_federation_links_f37 (
    tenant_id               TEXT NOT NULL,
    id                      UUID NOT NULL,
    partner_org_id          TEXT NOT NULL,
    dataset_slug            TEXT NOT NULL,
    offered_capabilities    JSONB NOT NULL DEFAULT '[]'::jsonb,
    negotiation_latency_ms  INTEGER NOT NULL CHECK (negotiation_latency_ms >= 0),
    sla_met                 BOOLEAN NOT NULL,
    require_e2ee            BOOLEAN NOT NULL DEFAULT TRUE,
    policy_sha256           CHAR(64) NOT NULL,
    attestation_hmac        CHAR(64) NOT NULL,
    status                  TEXT NOT NULL,
    version                 BIGINT NOT NULL DEFAULT 1,
    created_by              TEXT NOT NULL,
    updated_by              TEXT NOT NULL,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, id)
);

CREATE TABLE IF NOT EXISTS granola_batch8_cloudevents_ledger (
    tenant_id       TEXT NOT NULL,
    event_id        UUID NOT NULL,
    feature_id      TEXT NOT NULL CHECK (feature_id IN ('R24-F36','R24-F37','R24-F38','R24-F39','R24-F40')),
    event_type      TEXT NOT NULL,
    subject         TEXT NOT NULL,
    actor_id        TEXT NOT NULL,
    contract_id     TEXT NOT NULL,
    action          TEXT NOT NULL,
    payload_json    JSONB NOT NULL,
    recorded_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, event_id)
);

CREATE INDEX IF NOT EXISTS idx_granola_f36_tenant_region ON granola_regional_shard_directory_f36 (tenant_id, home_region);
CREATE INDEX IF NOT EXISTS idx_granola_f37_tenant_partner ON granola_ecosystem_federation_links_f37 (tenant_id, partner_org_id);
CREATE INDEX IF NOT EXISTS idx_granola_f38_tenant_user ON granola_web_workspace_sessions_f38 (tenant_id, user_id);
CREATE INDEX IF NOT EXISTS idx_granola_f39_tenant_device ON granola_desktop_sync_state_f39 (tenant_id, device_id);
CREATE INDEX IF NOT EXISTS idx_granola_f40_tenant_platform ON granola_platform_integration_bindings_f40 (tenant_id, platform_id);
CREATE INDEX IF NOT EXISTS idx_granola_b8_events_tenant_time ON granola_batch8_cloudevents_ledger (tenant_id, recorded_at DESC);
