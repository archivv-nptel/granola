-- Isolated SQL Migration for R24-F24: R01 Deterministic PDF Branded Report Export (granola-pdf-export)
-- Extracted from migrations/20261219_batch5_perf_crdt_bi_pdf_flags.sql

-- R24-F24: R01 Deterministic PDF & Branded Report Export
CREATE TABLE IF NOT EXISTS granola_document_export_jobs_f24 (
    tenant_id TEXT NOT NULL,
    job_id TEXT NOT NULL,
    template_id TEXT NOT NULL,
    brand_theme TEXT NOT NULL,
    pdf_profile TEXT NOT NULL,
    sections JSONB NOT NULL DEFAULT '[]'::jsonb,
    topological_order JSONB NOT NULL DEFAULT '[]'::jsonb,
    content_sha256 CHAR(64) NOT NULL,
    attestation_hmac_sha256 CHAR(64) NOT NULL,
    status TEXT NOT NULL DEFAULT 'queued',
    version BIGINT NOT NULL DEFAULT 1,
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, job_id)
);
