CREATE TABLE IF NOT EXISTS monitored_apps (
    id SERIAL PRIMARY KEY,
    app_id VARCHAR(64) UNIQUE NOT NULL,
    name VARCHAR(128) NOT NULL,
    api_key VARCHAR(80) UNIQUE NOT NULL,
    hmac_secret VARCHAR(128) NOT NULL,
    rate_limit_rpm INT NOT NULL DEFAULT 1200,
    status VARCHAR(20) NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended', 'revoked')),
    webhook_url TEXT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_monitored_apps_api_key ON monitored_apps (api_key) WHERE status = 'active';
