CREATE OR REPLACE FUNCTION shadowwatch_notify_dashboard_change()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    payload TEXT;
BEGIN
    IF TG_TABLE_NAME = 'security_events' THEN
        payload := json_build_object('source', 'event', 'id', NEW.id)::text;
    ELSIF TG_TABLE_NAME = 'threat_alerts' THEN
        payload := json_build_object('source', 'alert', 'id', NEW.id)::text;
    ELSE
        payload := json_build_object('source', 'user', 'user_id', NEW.user_id)::text;
    END IF;

    PERFORM pg_notify('shadowwatch_dashboard', payload);
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_security_events_dashboard_notify ON security_events;
CREATE TRIGGER trg_security_events_dashboard_notify
    AFTER INSERT OR UPDATE ON security_events
    FOR EACH ROW EXECUTE FUNCTION shadowwatch_notify_dashboard_change();

DROP TRIGGER IF EXISTS trg_threat_alerts_dashboard_notify ON threat_alerts;
CREATE TRIGGER trg_threat_alerts_dashboard_notify
    AFTER INSERT OR UPDATE ON threat_alerts
    FOR EACH ROW EXECUTE FUNCTION shadowwatch_notify_dashboard_change();

DROP TRIGGER IF EXISTS trg_monitored_users_dashboard_notify ON monitored_users;
CREATE TRIGGER trg_monitored_users_dashboard_notify
    AFTER UPDATE OF current_risk_score, risk_classification, account_status, failed_login_count ON monitored_users
    FOR EACH ROW EXECUTE FUNCTION shadowwatch_notify_dashboard_change();
