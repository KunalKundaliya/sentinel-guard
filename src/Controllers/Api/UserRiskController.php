<?php
declare(strict_types=1);

namespace ShadowWatch\Controllers\Api;

use ShadowWatch\Core\Request;
use ShadowWatch\Core\Response;
use ShadowWatch\Models\MonitoredApp;
use ShadowWatch\Models\MonitoredUser;
use ShadowWatch\Models\SecurityEvent;
use ShadowWatch\Models\ThreatAlert;

final class UserRiskController
{
    public function index(Request $request): Response
    {
        $limit = max(1, min(100, (int)$request->query('limit', 20)));
        return Response::success(['users' => MonitoredUser::topRisk($limit)]);
    }

    public function timeline(Request $request): Response
    {
        $userId = (string)$request->param('user_id');
        $profile = MonitoredUser::find($userId);
        if ($profile === null) {
            return Response::error("Monitored user '{$userId}' not found.", 404, 'NOT_FOUND');
        }

        $events = SecurityEvent::allByUser($userId);
        $riskHistory = MonitoredUser::allRiskHistory($userId);
        $alerts = ThreatAlert::allForUser($userId);
        $appIds = [];
        $alertSeverityByEvent = [];
        foreach ($alerts as $alert) {
            $appIds[(string)$alert['app_id']] = true;
            if (!empty($alert['event_id'])) {
                $alertSeverityByEvent[$alert['event_id']] = self::highestSeverity(
                    $alertSeverityByEvent[$alert['event_id']] ?? 'low',
                    (string)$alert['severity']
                );
            }
        }
        $ipHistory = [];
        $deviceHistory = [];
        $loginHistory = [];
        $failedAuthAttempts = [];
        $suspiciousActivity = [];
        $timeline = [];

        foreach ($events as $event) {
            $appIds[(string)$event['app_id']] = true;
            $timestamp = (string)$event['event_timestamp'];
            $ip = (string)$event['ip_address'];
            if ($ip !== '') {
                if (!isset($ipHistory[$ip])) {
                    $ipHistory[$ip] = [
                        'ip_address' => $ip,
                        'geo_country' => $event['geo_country'],
                        'geo_city' => $event['geo_city'],
                        'first_seen' => $timestamp,
                        'last_seen' => $timestamp,
                        'event_count' => 0,
                    ];
                }
                $ipHistory[$ip]['first_seen'] = $timestamp;
                $ipHistory[$ip]['event_count']++;
            }

            $device = is_array($event['device_info'] ?? null) ? $event['device_info'] : [];
            $identity = (string)(
                (!empty($device['fingerprint']) ? $device['fingerprint'] : null)
                ?? (!empty($device['device_id']) ? $device['device_id'] : null)
                ?? ($event['user_agent'] ?? '')
            );
            if ($identity !== '') {
                if (!isset($deviceHistory[$identity])) {
                    $deviceHistory[$identity] = [
                        'device_key' => $identity,
                        'device_id' => $device['device_id'] ?? null,
                        'fingerprint' => $device['fingerprint'] ?? null,
                        'device_type' => $device['device_type'] ?? null,
                        'os' => $device['os'] ?? null,
                        'browser' => $device['browser'] ?? null,
                        'user_agent' => $event['user_agent'] ?? $device['user_agent'] ?? null,
                        'first_seen' => $timestamp,
                        'last_seen' => $timestamp,
                        'event_count' => 0,
                    ];
                }
                $deviceHistory[$identity]['first_seen'] = $timestamp;
                $deviceHistory[$identity]['event_count']++;
            }

            if (in_array($event['event_type'], ['login.success', 'login.failed', 'logout', 'session.new'], true)) {
                $loginHistory[] = $event;
            }
            if ($event['event_type'] === 'login.failed') {
                $failedAuthAttempts[] = $event;
            }
            if (
                in_array($event['event_type'], ['suspicious.action', 'security.tamper'], true)
                || (int)($event['risk_delta'] ?? 0) > 0
                || !empty($event['triggered_rules'])
            ) {
                $suspiciousActivity[] = $event;
            }

            $timeline[] = [
                'id' => 'event:' . $event['event_id'],
                'timestamp' => $timestamp,
                'event_type' => (string)$event['event_type'],
                'severity' => self::eventSeverity($event, $alertSeverityByEvent),
                'summary' => (int)($event['risk_delta'] ?? 0) > 0
                    ? "Event processed with risk contribution +{$event['risk_delta']}."
                    : 'Security event recorded.',
                'event_id' => $event['event_id'],
                'data' => $event,
            ];
        }

        $applications = [];
        foreach (array_keys($appIds) as $appId) {
            $application = MonitoredApp::findByAppId($appId);
            $applications[] = [
                'app_id' => $appId,
                'name' => $application['name'] ?? $appId,
            ];
        }

        foreach ($riskHistory as $history) {
            $timeline[] = [
                'id' => 'risk:' . $history['id'],
                'timestamp' => (string)$history['created_at'],
                'event_type' => 'risk.score.changed',
                'severity' => self::scoreSeverity(abs((int)$history['score_delta'])),
                'summary' => (string)$history['reason'],
                'event_id' => $history['event_id'],
                'data' => $history,
            ];
        }

        foreach ($alerts as $alert) {
            $timeline[] = [
                'id' => 'alert:' . $alert['alert_id'],
                'timestamp' => (string)$alert['created_at'],
                'event_type' => 'security.alert',
                'severity' => (string)$alert['severity'],
                'summary' => (string)$alert['description'],
                'event_id' => $alert['event_id'],
                'data' => $alert,
            ];
        }

        usort($timeline, static function (array $left, array $right): int {
            $timeCompare = (strtotime($left['timestamp']) ?: 0) <=> (strtotime($right['timestamp']) ?: 0);
            return $timeCompare !== 0 ? $timeCompare : strcmp($left['id'], $right['id']);
        });

        return Response::success([
            'profile' => $profile,
            'applications' => $applications,
            'ip_history' => array_values($ipHistory),
            'device_history' => array_values($deviceHistory),
            'login_history' => $loginHistory,
            'failed_auth_attempts' => $failedAuthAttempts,
            'suspicious_activity' => $suspiciousActivity,
            'triggered_rules' => $alerts,
            'events' => $events,
            'risk_history' => $riskHistory,
            'timeline' => $timeline,
        ]);
    }

    private static function eventSeverity(array $event, array $alertSeverityByEvent): string
    {
        $eventId = (string)($event['event_id'] ?? '');
        if (isset($alertSeverityByEvent[$eventId])) {
            return $alertSeverityByEvent[$eventId];
        }
        $delta = (int)($event['risk_delta'] ?? 0);
        return match (true) {
            $delta >= 35 => 'critical',
            $delta >= 20 => 'high',
            $delta > 0 => 'medium',
            default => 'low',
        };
    }

    private static function scoreSeverity(int $delta): string
    {
        return match (true) {
            $delta >= 35 => 'critical',
            $delta >= 20 => 'high',
            $delta > 0 => 'medium',
            default => 'low',
        };
    }

    private static function highestSeverity(string $left, string $right): string
    {
        $rank = ['low' => 0, 'medium' => 1, 'high' => 2, 'critical' => 3];
        return ($rank[$right] ?? 0) > ($rank[$left] ?? 0) ? $right : $left;
    }
}
