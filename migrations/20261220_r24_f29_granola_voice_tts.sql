-- Isolated SQL Migration for R24-F29: R02 Multilingual TTS & R10 Voice Command Mode (granola-voice-tts)
-- Extracted from migrations/20261219_batch6_email_sso_graph_voice_ocr.sql

CREATE TABLE IF NOT EXISTS granola_audio_media_sessions_f29 (
    id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    locale TEXT NOT NULL,
    codec TEXT NOT NULL,
    sample_rate_hz INTEGER NOT NULL,
    vad_threshold REAL NOT NULL,
    text_prompt TEXT NOT NULL,
    chunk_count INTEGER NOT NULL,
    ttfa_ms BIGINT NOT NULL,
    sla_met BOOLEAN NOT NULL,
    manifest_sha256 TEXT NOT NULL,
    status TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    created_by TEXT NOT NULL,
    updated_by TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, id)
);
