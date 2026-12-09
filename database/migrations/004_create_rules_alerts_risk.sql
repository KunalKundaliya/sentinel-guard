CREATE TABLE IF NOT EXISTS security_rules (
    id SERIAL PRIMARY KEY,
    rule_id VARCHAR(64) UNIQUE NOT NULL,
    name VARCHAR(128) NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    event_type VARCHAR(64) NOT NULL,
    condition_type VARCHAR(64) NOT NULL,
    conditions_config JSONB NOT NULL DEFAULT '{}'::jsonb,
    threshold INT NOT NULL DEFAULT 5,
    time_window_seconds INT NOT NULL DEFAULT 300,
    severity VARCHAR(20) NOT NULL DEFAULT 'medium' CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    risk_score INT NOT NULL DEFAULT 20,
    recommended_action VARCHAR(64) NOT NULL DEFAULT 'flag_review',
    is_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS monitored_users (
    user_id VARCHAR(128) PRIMARY KEY,
    account_status VARCHAR(32) NOT NULL DEFAULT 'active' CHECK (account_status IN ('active', 'flagged', 'suspended', 'locked')),
    current_risk_score INT NOT NULL DEFAULT 0 CHECK (current_risk_score >= 0 AND current_risk_score <= 100),
    risk_classification VARCHAR(20) NOT NULL DEFAULT 'low' CHECK (risk_classification IN ('low', 'moderate', 'high', 'critical')),
    first_seen TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_seen TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    total_events INT NOT NULL DEFAULT 0,
    failed_login_count INT NOT NULL DEFAULT 0,
    unique_ips JSONB NOT NULL DEFAULT '[]'::jsonb,
    unique_devices JSONB NOT NULL DEFAULT '[]'::jsonb,
    active_sessions JSONB NOT NULL DEFAULT '[]'::jsonb,
    contributing_signals JSONB NOT NULL DEFAULT '[]'::jsonb,
    risk_explanation TEXT NOT NULL DEFAULT 'No elevated risk indicators.',
    last_score_update TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_monitored_users_risk ON monitored_users (current_risk_score DESC, last_seen DESC);

CREATE TABLE IF NOT EXISTS user_risk_history (
    id BIGSERIAL PRIMARY KEY,
    user_id VARCHAR(128) NOT NULL,
    old_score INT NOT NULL,
    new_score INT NOT NULL,
    score_delta INT NOT NULL,
    reason TEXT NOT NULL,
    event_id VARCHAR(128) NULL,
    signals JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_risk_history_user ON user_risk_history (user_id, created_at DESC);

CREATE TABLE IF NOT EXISTS threat_alerts (
    id BIGSERIAL PRIMARY KEY,
    alert_id VARCHAR(64) UNIQUE NOT NULL,
    rule_id VARCHAR(64) NOT NULL,
    rule_name VARCHAR(128) NOT NULL,
    threat_category VARCHAR(64) NOT NULL,
    severity VARCHAR(20) NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    app_id VARCHAR(64) NOT NULL,
    user_id VARCHAR(128) NULL,
    ip_address VARCHAR(45) NULL,
    event_id VARCHAR(128) NULL,
    risk_score INT NOT NULL DEFAULT 0,
    description TEXT NOT NULL,
    evidence JSONB NOT NULL DEFAULT '{}'::jsonb,
    status VARCHAR(20) NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'acknowledged', 'resolved', 'dismissed')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_alerts_status_time ON threat_alerts (status, id DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_user ON threat_alerts (user_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_category ON threat_alerts (threat_category);
