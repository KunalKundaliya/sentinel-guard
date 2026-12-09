CREATE TABLE IF NOT EXISTS rate_limits (
    bucket_key VARCHAR(160) PRIMARY KEY,
    hits INT NOT NULL DEFAULT 1,
    reset_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS blocked_entities (
    id SERIAL PRIMARY KEY,
    entity_type VARCHAR(20) NOT NULL CHECK (entity_type IN ('ip', 'user', 'session')),
    entity_value VARCHAR(128) NOT NULL,
    reason TEXT NOT NULL,
    blocked_by VARCHAR(64) NOT NULL DEFAULT 'system',
    expires_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_blocked_lookup ON blocked_entities (entity_type, entity_value);

CREATE TABLE IF NOT EXISTS audit_logs (
    id BIGSERIAL PRIMARY KEY,
    action VARCHAR(64) NOT NULL,
    actor VARCHAR(64) NOT NULL,
    target VARCHAR(128) NULL,
    ip_address VARCHAR(45) NULL,
    details JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_time ON audit_logs (id DESC);
