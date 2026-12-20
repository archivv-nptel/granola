-- Isolated SQL Migration for R24-F20: Stripe Usage Metering & Self-Serve Billing (granola-billing-metering)
-- Extracted from migrations/20261219_batch4_sdk_partitions_e2ee_onboarding_billing.sql

-- R24-F20: Stripe/Usage Metering & Self-Serve Billing
CREATE TABLE IF NOT EXISTS granola_billing_entitlements_f20 (
    tenant_id TEXT NOT NULL,
    entitlement_id TEXT NOT NULL,
    plan_tier TEXT NOT NULL,
    meter_name TEXT NOT NULL,
    quota_units BIGINT NOT NULL CHECK (quota_units > 0),
    used_units BIGINT NOT NULL DEFAULT 0 CHECK (used_units >= 0),
    overage_policy TEXT NOT NULL DEFAULT 'hard_cap',
    stripe_customer_ref TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, entitlement_id)
);

CREATE TABLE IF NOT EXISTS granola_billing_usage_ledger_f20 (
    tenant_id TEXT NOT NULL,
    ledger_id TEXT NOT NULL,
    entitlement_id TEXT NOT NULL,
    units_delta BIGINT NOT NULL CHECK (units_delta > 0),
    window_key TEXT NOT NULL,
    idempotency_key TEXT,
    actor_id TEXT NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, ledger_id)
);

CREATE INDEX IF NOT EXISTS idx_granola_billing_usage_ledger_f20_tenant_window
    ON granola_billing_usage_ledger_f20 (tenant_id, window_key);

COMMIT;
