-- Isolated SQL Migration for R24-F36: Active-Active Multi-Region Geo-Replication (granola-geo-replication)
-- Extracted from migrations/20261219_batch8_geo_federation_web_desktop_platform.sql

-- Part of #6 (R24-F36, R24-F37, R24-F38, R24-F39, R24-F40)
-- Mirrors ACID LMDB (heed 0.23.0) tenant-scoped composite-key stores and immutable CloudEvents 1.0 ledgers.

BEGIN;

CREATE TABLE IF NOT EXISTS granola_regional_shard_directory_f36 (
    tenant_id           TEXT NOT NULL,
    id                  UUID NOT NULL,
    home_region         TEXT NOT NULL,
    replica_regions     JSONB NOT NULL DEFAULT '[]'::jsonb,
    conflict_policy     TEXT NOT NULL,
    p95_ttfb_ms         INTEGER NOT NULL CHECK (p95_ttfb_ms >= 0),
    sla_met             BOOLEAN NOT NULL,
    topology_sha256     CHAR(64) NOT NULL,
    status              TEXT NOT NULL,
    version             BIGINT NOT NULL DEFAULT 1,
    created_by          TEXT NOT NULL,
    updated_by          TEXT NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, id)
);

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

CREATE TABLE IF NOT EXISTS granola_web_workspace_sessions_f38 (
    tenant_id           TEXT NOT NULL,
    id                  UUID NOT NULL,
    user_id             TEXT NOT NULL,
    active_route        TEXT NOT NULL,
    theme_token         TEXT NOT NULL,
    sso_provider        TEXT NOT NULL,
    wcag_aa_verified    BOOLEAN NOT NULL DEFAULT TRUE,
    onboarding_seconds  INTEGER NOT NULL CHECK (onboarding_seconds >= 0),
    sla_met             BOOLEAN NOT NULL,
    prefs_jsonb         JSONB NOT NULL DEFAULT '{}'::jsonb,
    prefs_sha256        CHAR(64) NOT NULL,
    status              TEXT NOT NULL,
    version             BIGINT NOT NULL DEFAULT 1,
    created_by          TEXT NOT NULL,
    updated_by          TEXT NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, id)
);

CREATE TABLE IF NOT EXISTS granola_desktop_sync_state_f39 (
    tenant_id           TEXT NOT NULL,
    id                  UUID NOT NULL,
    device_id           TEXT NOT NULL,
    os_platform         TEXT NOT NULL,
    keychain_backend    TEXT NOT NULL,
    air_gapped_mode     BOOLEAN NOT NULL DEFAULT FALSE,
    tls_pinned          BOOLEAN NOT NULL DEFAULT TRUE,
    sla_met             BOOLEAN NOT NULL,
    watched_folders     JSONB NOT NULL DEFAULT '[]'::jsonb,
    last_seq            BIGINT NOT NULL DEFAULT 0,
    pending_ops_jsonb   JSONB NOT NULL DEFAULT '[]'::jsonb,
    state_sha256        CHAR(64) NOT NULL,
    status              TEXT NOT NULL,
    version             BIGINT NOT NULL DEFAULT 1,
    created_by          TEXT NOT NULL,
    updated_by          TEXT NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, id)
);

CREATE TABLE IF NOT EXISTS granola_platform_integration_bindings_f40 (
    tenant_id                   TEXT NOT NULL,
    id                          UUID NOT NULL,
    platform_id                 TEXT NOT NULL,
    binding_status              TEXT NOT NULL,
    zed_token                   TEXT NOT NULL,
    standalone_fallback_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    pipeline_stages_json        JSONB NOT NULL DEFAULT '[]'::jsonb,
    execution_order_json        JSONB NOT NULL DEFAULT '[]'::jsonb,
    sla_met                     BOOLEAN NOT NULL,
    binding_sha256              CHAR(64) NOT NULL,
    version                     BIGINT NOT NULL DEFAULT 1,
    created_by                  TEXT NOT NULL,
    updated_by                  TEXT NOT NULL,
    created_at                  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at                  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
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

COMMIT;
