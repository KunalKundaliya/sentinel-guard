ALTER TABLE threat_alerts
    ADD COLUMN IF NOT EXISTS review_outcome VARCHAR(24) NOT NULL DEFAULT 'pending'
        CHECK (review_outcome IN ('pending', 'suspicious', 'approved', 'false_positive')),
    ADD COLUMN IF NOT EXISTS review_notes TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS reviewed_by VARCHAR(128) NULL,
    ADD COLUMN IF NOT EXISTS reviewed_at TIMESTAMPTZ NULL;

CREATE INDEX IF NOT EXISTS idx_alerts_review_queue
    ON threat_alerts (status, severity, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_review_outcome
    ON threat_alerts (review_outcome, reviewed_at DESC);
CREATE INDEX IF NOT EXISTS idx_users_account_status
    ON monitored_users (account_status, current_risk_score DESC);

CREATE TABLE IF NOT EXISTS response_policies (
    id BIGSERIAL PRIMARY KEY,
    policy_id VARCHAR(64) UNIQUE NOT NULL,
    name VARCHAR(128) NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    minimum_risk_score INT NOT NULL CHECK (minimum_risk_score BETWEEN 0 AND 100),
    scope_category VARCHAR(64) NOT NULL DEFAULT '*',
    response_action VARCHAR(16) NOT NULL CHECK (response_action IN ('flag', 'suspend')),
    allow_auto_suspend BOOLEAN NOT NULL DEFAULT FALSE,
    is_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    created_by VARCHAR(128) NOT NULL,
    updated_by VARCHAR(128) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CHECK (
        (response_action = 'suspend' AND allow_auto_suspend = TRUE)
        OR (response_action = 'flag' AND allow_auto_suspend = FALSE)
    )
);

CREATE INDEX IF NOT EXISTS idx_response_policies_enabled
    ON response_policies (is_enabled, minimum_risk_score DESC);
