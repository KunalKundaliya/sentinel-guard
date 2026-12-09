CREATE INDEX IF NOT EXISTS idx_events_user_time
    ON security_events (user_id, event_timestamp DESC);