<?php
declare(strict_types=1);

namespace ShadowWatch\Controllers\Sse;

use ShadowWatch\Core\Config;
use ShadowWatch\Core\Request;
use ShadowWatch\Core\Response;
use ShadowWatch\Models\MonitoredUser;
use ShadowWatch\Models\SecurityEvent;
use ShadowWatch\Models\ThreatAlert;
use ShadowWatch\Services\SsePublisher;

/**
 * Server-Sent Events (SSE) controller delivering real-time security telemetry to the UI.
 */
final class StreamController
{
    public function stream(Request $request): Response
    {
        $lastEventId = max(0, (int)$request->query('last_event_id', 0));
        $lastAlertId = max(0, (int)$request->query('last_alert_id', 0));
        $lastId = trim((string)($request->header('last-event-id') ?? ''));
        if (preg_match('/^e(\d+):a(\d+)$/', $lastId, $matches) === 1) {
            $lastEventId = (int)$matches[1];
            $lastAlertId = (int)$matches[2];
        } elseif ($lastId !== '' && ctype_digit($lastId)) {
            $lastEventId = max($lastEventId, (int)$lastId);
        }

        // Release PHP session file lock immediately so concurrent dashboard requests never block
        if (session_status() === PHP_SESSION_ACTIVE) {
            session_write_close();
        }

        return Response::sse(static function () use ($lastEventId, $lastAlertId): void {
            @set_time_limit(0);
            while (ob_get_level() > 0) {
                @ob_end_flush();
            }

            $pollMs = max(250, (int)Config::get('app.sse.poll_interval_ms', 1000));
            $heartbeatSec = max(5, (int)Config::get('app.sse.heartbeat_seconds', 15));
            $maxExecSec = max(10, (int)Config::get('app.sse.max_execution_seconds', 60));
            $listener = SsePublisher::openNotificationListener();

            $snapshot = SsePublisher::getSnapshot();
            $cursorEventId = $lastEventId > 0 ? $lastEventId : (int)$snapshot['last_event_id'];
            $cursorAlertId = $lastAlertId > 0 ? $lastAlertId : (int)$snapshot['last_alert_id'];

            echo "retry: 3000\n\n";
            @flush();
            self::emit('snapshot', $snapshot, self::cursorId($cursorEventId, $cursorAlertId));

            $startTime = time();
            $lastHeartbeat = time();

            while (!connection_aborted() && (time() - $startTime) < $maxExecSec) {
                $notifications = [];
                if ($listener !== null) {
                    $remainingHeartbeatMs = max(1, ($heartbeatSec - (time() - $lastHeartbeat)) * 1000);
                    $notifications = SsePublisher::waitForNotification($listener, $remainingHeartbeatMs);
                    if ($notifications === null) {
                        @pg_close($listener);
                        $listener = null;
                    }
                }

                if ($listener === null) {
                    usleep($pollMs * 1000);
                } elseif (empty($notifications) && (time() - $lastHeartbeat) < $heartbeatSec) {
                    continue;
                }

                $changedUsers = [];
                $changedEventIds = [];
                $changedAlertIds = [];
                foreach ($notifications ?? [] as $notification) {
                    $payload = json_decode((string)($notification['payload'] ?? ''), true);
                    $source = (string)($payload['source'] ?? '');
                    if ($source === 'user' && !empty($payload['user_id'])) {
                        $changedUsers[(string)$payload['user_id']] = true;
                    } elseif ($source === 'event' && (int)($payload['id'] ?? 0) <= $cursorEventId) {
                        $changedEventIds[(int)$payload['id']] = true;
                    } elseif ($source === 'alert' && (int)($payload['id'] ?? 0) <= $cursorAlertId) {
                        $changedAlertIds[(int)$payload['id']] = true;
                    }
                }
                foreach (array_keys($changedUsers) as $userId) {
                    $profile = MonitoredUser::find($userId);
                    if ($profile !== null) {
                        self::emit('user_profile', $profile, self::cursorId($cursorEventId, $cursorAlertId));
                    }
                }
                foreach (array_keys($changedEventIds) as $eventId) {
                    $event = SecurityEvent::byDatabaseId((int)$eventId);
                    if ($event !== null) {
                        self::emit('security_event', $event, self::cursorId($cursorEventId, $cursorAlertId));
                    }
                }
                foreach (array_keys($changedAlertIds) as $alertId) {
                    $alert = ThreatAlert::byDatabaseId((int)$alertId);
                    if ($alert !== null) {
                        self::emit('threat_alert', $alert, self::cursorId($cursorEventId, $cursorAlertId));
                    }
                }

                $updates = SsePublisher::fetchUpdatesSince($cursorEventId, $cursorAlertId);

                foreach ($updates['events'] as $event) {
                    $cursorEventId = (int)$event['id'];
                    self::emit('security_event', $event, self::cursorId($cursorEventId, $cursorAlertId));
                }

                foreach ($updates['alerts'] as $alert) {
                    $cursorAlertId = (int)$alert['id'];
                    self::emit('threat_alert', $alert, self::cursorId($cursorEventId, $cursorAlertId));
                }

                if (!empty($updates['events']) || !empty($updates['alerts'])) {
                    $cursorEventId = $updates['last_event_id'];
                    $cursorAlertId = $updates['last_alert_id'];
                }

                if ((time() - $lastHeartbeat) >= $heartbeatSec) {
                    $snapshot = SsePublisher::getSnapshot();
                    self::emit('snapshot', $snapshot, self::cursorId($cursorEventId, $cursorAlertId));
                    echo ": heartbeat " . gmdate('c') . "\n\n";
                    @flush();
                    $lastHeartbeat = time();
                }

                usleep($pollMs * 1000);
            }
            if ($listener !== null) {
                @pg_close($listener);
            }
        });
    }

    private static function cursorId(int $eventId, int $alertId): string
    {
        return "e{$eventId}:a{$alertId}";
    }

    private static function emit(string $eventName, array $payload, ?string $id = null): void
    {
        if ($id !== null) {
            echo "id: {$id}\n";
        }
        echo "event: {$eventName}\n";
        echo 'data: ' . json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . "\n\n";
        @flush();
    }
}
