CREATE TABLE IF NOT EXISTS security_events (
    id BIGSERIAL PRIMARY KEY,
    event_id VARCHAR(128) UNIQUE NOT NULL,
    app_id VARCHAR(64) NOT NULL,
    user_id VARCHAR(128) NOT NULL,
    session_id VARCHAR(128) NULL,
    event_type VARCHAR(64) NOT NULL,
    ip_address VARCHAR(45) NOT NULL,
    user_agent TEXT NULL,
    geo_country VARCHAR(64) NOT NULL DEFAULT 'Unknown',
    geo_city VARCHAR(64) NOT NULL DEFAULT 'Unknown',
    event_timestamp TIMESTAMPTZ NOT NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    processing_status VARCHAR(20) NOT NULL DEFAULT 'pending' CHECK (processing_status IN ('pending', 'processing', 'processed', 'failed')),
    processed_at TIMESTAMPTZ NULL,
    risk_delta INT NOT NULL DEFAULT 0,
    triggered_rules JSONB NOT NULL DEFAULT '[]'::jsonb
);

CREATE INDEX IF NOT EXISTS idx_events_app_user_time ON security_events (app_id, user_id, event_timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_events_ip_time ON security_events (ip_address, event_timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_events_type_time ON security_events (event_type, event_timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_events_pending ON security_events (processing_status, id ASC) WHERE processing_status = 'pending';
