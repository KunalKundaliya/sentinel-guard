<?php
declare(strict_types=1);

namespace ShadowWatch\Services;

use ShadowWatch\Core\Config;
use ShadowWatch\Core\Database;
use ShadowWatch\Models\SecurityEvent;
use ShadowWatch\Models\ThreatAlert;

/**
 * Cursor-based telemetry & stats snapshot provider for Server-Sent Events (SSE).
 */
final class SsePublisher
{
    public static function getSnapshot(): array
    {
        $snapshot = Database::fetchOne(
            "SELECT
                (SELECT COUNT(*) FROM security_events) AS total_events,
                (SELECT COUNT(*) FROM threat_alerts WHERE status IN ('open', 'acknowledged')) AS open_alerts,
                (SELECT COUNT(*) FROM monitored_users WHERE current_risk_score >= 50) AS high_risk_users,
                (SELECT COUNT(*) FROM security_events WHERE event_type = 'login.failed') AS suspicious_logins,
                (SELECT COUNT(*) FROM threat_alerts WHERE threat_category = 'account_takeover') AS ato_alerts,
                (SELECT COUNT(*) FROM threat_alerts WHERE threat_category = 'bot_activity') AS bot_activity,
                (SELECT COUNT(*) FROM threat_alerts WHERE threat_category = 'content_spam') AS content_spam,
                (SELECT COUNT(*) FROM security_rules WHERE is_enabled = TRUE) AS active_rules,
                (SELECT COALESCE(MAX(id), 0) FROM security_events) AS last_event_id,
                (SELECT COALESCE(MAX(id), 0) FROM threat_alerts) AS last_alert_id"
        ) ?? [];
        foreach ([
            'total_events', 'open_alerts', 'high_risk_users', 'suspicious_logins', 'ato_alerts',
            'bot_activity', 'content_spam', 'active_rules', 'last_event_id', 'last_alert_id',
        ] as $key) {
            $snapshot[$key] = (int)($snapshot[$key] ?? 0);
        }
        $snapshot['timestamp'] = gmdate('c');
        return $snapshot;
    }

    public static function openNotificationListener(): mixed
    {
        if (!function_exists('pg_connect') || !function_exists('pg_get_notify')) {
            return null;
        }
        $cfg = Config::get('database.connections.pgsql', []);
        $quote = static fn(mixed $value): string => "'" . addcslashes((string)$value, "\\'") . "'";
        $connectionString = implode(' ', [
            'host=' . $quote($cfg['host'] ?? '127.0.0.1'),
            'port=' . $quote($cfg['port'] ?? 5432),
            'dbname=' . $quote($cfg['database'] ?? 'shadowwatch'),
            'user=' . $quote($cfg['username'] ?? 'postgres'),
            'password=' . $quote($cfg['password'] ?? ''),
            'sslmode=' . $quote($cfg['sslmode'] ?? 'prefer'),
        ]);
        $connection = @pg_connect($connectionString, PGSQL_CONNECT_FORCE_NEW);
        if ($connection === false) {
            return null;
        }
        if (@pg_query($connection, 'LISTEN shadowwatch_dashboard') === false) {
            @pg_close($connection);
            return null;
        }
        return $connection;
    }

    public static function waitForNotification(mixed $connection, int $timeoutMs): ?array
    {
        if ($connection === null || !function_exists('pg_socket') || !function_exists('pg_consume_input')) {
            return null;
        }
        $pending = self::drainNotifications($connection);
        if ($pending === null || $pending !== []) {
            return $pending;
        }
        $socket = @pg_socket($connection);
        if ($socket === false) {
            return null;
        }
        $read = [$socket];
        $write = [];
        $except = [];
        $timeoutMs = max(1, $timeoutMs);
        $selected = @stream_select(
            $read,
            $write,
            $except,
            intdiv($timeoutMs, 1000),
            ($timeoutMs % 1000) * 1000
        );
        if ($selected === false) {
            return null;
        }
        if ($selected === 0) {
            return [];
        }
        if (!@pg_consume_input($connection)) {
            return null;
        }

        return self::drainNotifications($connection);
    }

    private static function drainNotifications(mixed $connection): ?array
    {
        $notifications = [];
        while (($notification = @pg_get_notify($connection, PGSQL_ASSOC)) !== false) {
            $notifications[] = $notification;
        }
        return $notifications;
    }

    public static function fetchUpdatesSince(int $lastEventId, int $lastAlertId): array
    {
        $events = SecurityEvent::updatesAfter($lastEventId, 100);
        $alerts = ThreatAlert::updatesAfter($lastAlertId, 100);

        $maxEventId = $lastEventId;
        foreach ($events as $ev) {
            if ((int)$ev['id'] > $maxEventId) {
                $maxEventId = (int)$ev['id'];
            }
        }

        $maxAlertId = $lastAlertId;
        foreach ($alerts as $al) {
            if ((int)$al['id'] > $maxAlertId) {
                $maxAlertId = (int)$al['id'];
            }
        }

        return [
            'events' => $events,
            'alerts' => $alerts,
            'last_event_id' => $maxEventId,
            'last_alert_id' => $maxAlertId,
        ];
    }
}
