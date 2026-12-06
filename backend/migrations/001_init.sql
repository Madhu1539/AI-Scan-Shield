-- AI Scam Shield PostgreSQL / Supabase Migration (spec §11, §6.3)
-- Includes Row-Level Security (RLS) as defense-in-depth on ALL tables.

CREATE TABLE IF NOT EXISTS profiles (
    id TEXT PRIMARY KEY,
    display_name VARCHAR(100),
    language VARCHAR(16) NOT NULL DEFAULT 'en',
    retention_days INTEGER NOT NULL DEFAULT 90 CHECK (retention_days BETWEEN 1 AND 365),
    save_history_consent BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
    request_id VARCHAR(64) NOT NULL,
    input_type VARCHAR(16) NOT NULL,
    safe_preview VARCHAR(240) NOT NULL,
    content_hmac VARCHAR(128),
    risk_score INTEGER,
    score_breakdown JSONB NOT NULL,
    risk_level VARCHAR(32) NOT NULL,
    category VARCHAR(64) NOT NULL,
    language VARCHAR(16) NOT NULL DEFAULT 'en',
    summary TEXT NOT NULL,
    verdict_note TEXT,
    status VARCHAR(32) NOT NULL,
    reason VARCHAR(64),
    checks JSONB NOT NULL,
    limitations JSONB NOT NULL,
    extracted_urls JSONB NOT NULL DEFAULT '[]'::jsonb,
    model_metadata JSONB NOT NULL,
    expires_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_scans_user_created ON scans(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_scans_expires_at ON scans(expires_at);

CREATE TABLE IF NOT EXISTS scan_indicators (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    type VARCHAR(64) NOT NULL,
    group_name VARCHAR(64) NOT NULL,
    counted BOOLEAN NOT NULL DEFAULT TRUE,
    severity VARCHAR(16) NOT NULL,
    evidence_snippet TEXT NOT NULL,
    explanation TEXT NOT NULL,
    source VARCHAR(16) NOT NULL
);

CREATE TABLE IF NOT EXISTS scan_recommendations (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    priority INTEGER NOT NULL,
    action_text TEXT NOT NULL,
    reason TEXT NOT NULL,
    incident_stage VARCHAR(16) NOT NULL
);

CREATE TABLE IF NOT EXISTS scan_feedback (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL,
    rating VARCHAR(32) NOT NULL,
    comment_redacted TEXT,
    consent BOOLEAN NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS awareness_articles (
    id TEXT PRIMARY KEY,
    slug VARCHAR(128) UNIQUE NOT NULL,
    title VARCHAR(200) NOT NULL,
    topic VARCHAR(64) NOT NULL,
    language VARCHAR(16) NOT NULL DEFAULT 'en',
    summary TEXT NOT NULL,
    body TEXT NOT NULL,
    source_url VARCHAR(512),
    source_date VARCHAR(32),
    published BOOLEAN NOT NULL DEFAULT TRUE,
    updated_at VARCHAR(32) NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_events (
    id TEXT PRIMARY KEY,
    actor_id TEXT NOT NULL,
    action VARCHAR(64) NOT NULL,
    resource_type VARCHAR(64) NOT NULL,
    resource_id TEXT NOT NULL,
    timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    outcome VARCHAR(32) NOT NULL
);

CREATE TABLE IF NOT EXISTS deletion_ledger (
    id TEXT PRIMARY KEY,
    entity_type VARCHAR(32) NOT NULL,
    entity_id TEXT NOT NULL,
    deleted_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Enable Row-Level Security on ALL tables (§6.3, SEC-001)
ALTER TABLE profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE scans ENABLE ROW LEVEL SECURITY;
ALTER TABLE scan_indicators ENABLE ROW LEVEL SECURITY;
ALTER TABLE scan_recommendations ENABLE ROW LEVEL SECURITY;
ALTER TABLE scan_feedback ENABLE ROW LEVEL SECURITY;
ALTER TABLE awareness_articles ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE deletion_ledger ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS profiles_owner_policy ON profiles;
CREATE POLICY profiles_owner_policy ON profiles
    USING (auth.uid()::text = id)
    WITH CHECK (auth.uid()::text = id);

DROP POLICY IF EXISTS scans_owner_policy ON scans;
CREATE POLICY scans_owner_policy ON scans
    USING (auth.uid()::text = user_id)
    WITH CHECK (auth.uid()::text = user_id);

DROP POLICY IF EXISTS scan_indicators_owner_policy ON scan_indicators;
CREATE POLICY scan_indicators_owner_policy ON scan_indicators
    USING (EXISTS (SELECT 1 FROM scans WHERE scans.id = scan_indicators.scan_id AND scans.user_id = auth.uid()::text));

DROP POLICY IF EXISTS scan_recommendations_owner_policy ON scan_recommendations;
CREATE POLICY scan_recommendations_owner_policy ON scan_recommendations
    USING (EXISTS (SELECT 1 FROM scans WHERE scans.id = scan_recommendations.scan_id AND scans.user_id = auth.uid()::text));

DROP POLICY IF EXISTS scan_feedback_owner_policy ON scan_feedback;
CREATE POLICY scan_feedback_owner_policy ON scan_feedback
    USING (auth.uid()::text = user_id)
    WITH CHECK (auth.uid()::text = user_id);

DROP POLICY IF EXISTS awareness_public_read ON awareness_articles;
CREATE POLICY awareness_public_read ON awareness_articles
    FOR SELECT USING (published = TRUE);

-- audit_events and deletion_ledger intentionally have ZERO public/anon/authenticated policies:
-- only the backend database role (postgres / service role) may read or write them.
