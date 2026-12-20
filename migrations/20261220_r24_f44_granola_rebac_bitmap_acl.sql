-- Isolated SQL Migration for R24-F44: Pre-Filter R22 ReBAC Roaring-Bitmap ACL Engine (granola-rebac-bitmap-acl)
-- Extracted from migrations/20261219_batch9_stratasearch_core_scale.sql

-- R24-F44: Pre-Filter R22 ReBAC Roaring-Bitmap ACL Engine
CREATE TABLE IF NOT EXISTS granola_rebac_bitmap_acls_f44 (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    index_uid TEXT NOT NULL,
    r22_sync_revision BIGINT NOT NULL,
    principals_json JSONB NOT NULL,
    bitmap_digest_sha256 TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, id)
);
