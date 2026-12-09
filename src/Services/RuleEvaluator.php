<?php
declare(strict_types=1);

namespace ShadowWatch\Services;

use ShadowWatch\Models\MonitoredUser;
use ShadowWatch\Models\SecurityEvent;
use ShadowWatch\Models\SecurityRule;

/**
 * Evaluates configurable security rules against normalized security events.
 */
final class RuleEvaluator
{
    public static function evaluate(array $event): array
    {
        $rules = SecurityRule::activeForEventType((string)$event['event_type']);
        $matches = [];

        foreach ($rules as $rule) {
            $result = self::checkCondition($rule, $event);
            if ($result['matched']) {
                $matches[] = [
                    'rule' => $rule,
                    'evidence' => $result['evidence'],
                    'risk_score' => (int)$rule['risk_score'],
                ];
            }
        }

        return $matches;
    }

    private static function checkCondition(array $rule, array $event): array
    {
        $threshold = (int)$rule['threshold'];
        $window = (int)$rule['time_window_seconds'];
        $userId = (string)$event['user_id'];
        $ip = (string)$event['ip_address'];
        $cfg = is_array($rule['conditions_config']) ? $rule['conditions_config'] : [];
        $eventId = (string)($event['event_id'] ?? '');

        return match ($rule['condition_type']) {
            'failed_login_count' => (static function () use ($userId, $ip, $cfg, $threshold, $window): array {
                $col = ($cfg['target'] ?? 'user') === 'ip' ? 'ip_address' : 'user_id';
                $val = $col === 'ip_address' ? $ip : $userId;
                $count = SecurityEvent::countRecent($col, $val, 'login.failed', $window) + 1;
                return [
                    'matched' => $count >= $threshold,
                    'evidence' => ['failed_logins' => $count, 'threshold' => $threshold, 'window_sec' => $window],
                ];
            })(),
            'failed_then_success' => (static function () use ($userId, $threshold, $window): array {
                $fails = SecurityEvent::countRecent('user_id', $userId, 'login.failed', $window);
                return [
                    'matched' => $fails >= $threshold,
                    'evidence' => ['preceding_failures' => $fails, 'threshold' => $threshold, 'window_sec' => $window],
                ];
            })(),
            'unique_device_count' => (static function () use ($userId, $event): array {
                $profile = MonitoredUser::find($userId);
                $known = $profile['unique_devices'] ?? [];
                $agent = (string)($event['user_agent'] ?? '');
                $isNew = $agent !== '' && !empty($known) && !in_array($agent, $known, true);
                return [
                    'matched' => $isNew,
                    'evidence' => ['new_device' => $agent, 'known_count' => count($known)],
                ];
            })(),
            'location_change' => (static function () use ($userId, $event, $window, $eventId): array {
                $recent = SecurityEvent::recentForUser($userId, $window, $eventId);
                $prior = null;
                foreach ($recent as $candidate) {
                    if ($candidate['event_type'] === 'login.success') {
                        $prior = $candidate;
                        break;
                    }
                }
                $currentLocation = trim((string)($event['geo_country'] ?? 'Unknown')) . '/' . trim((string)($event['geo_city'] ?? 'Unknown'));
                $priorLocation = $prior === null ? '' : trim((string)$prior['geo_country']) . '/' . trim((string)$prior['geo_city']);
                $matched = $prior !== null && $currentLocation !== 'Unknown/Unknown' && $priorLocation !== 'Unknown/Unknown' && $currentLocation !== $priorLocation;
                return [
                    'matched' => $matched,
                    'evidence' => ['current_location' => $currentLocation, 'previous_location' => $priorLocation ?: null, 'comparison' => 'most recent successful login'],
                ];
            })(),
            'device_change' => (static function () use ($userId, $event, $window, $eventId): array {
                $recent = SecurityEvent::recentForUser($userId, $window, $eventId);
                $currentDevice = self::deviceIdentity($event);
                $priorDevice = '';
                foreach ($recent as $candidate) {
                    $priorDevice = self::deviceIdentity($candidate);
                    if ($priorDevice !== '') {
                        break;
                    }
                }
                $matched = $currentDevice !== '' && $priorDevice !== '' && $currentDevice !== $priorDevice;
                return [
                    'matched' => $matched,
                    'evidence' => ['current_device' => $currentDevice ?: null, 'previous_device' => $priorDevice ?: null],
                ];
            })(),
            'session_velocity' => (static function () use ($userId, $event, $threshold, $window, $eventId): array {
                $sessions = [];
                foreach (SecurityEvent::recentForUser($userId, $window, $eventId) as $candidate) {
                    if (!empty($candidate['session_id'])) {
                        $sessions[(string)$candidate['session_id']] = true;
                    }
                }
                if (!empty($event['session_id'])) {
                    $sessions[(string)$event['session_id']] = true;
                }
                $count = count($sessions);
                return [
                    'matched' => $count >= $threshold,
                    'evidence' => ['distinct_sessions' => $count, 'threshold' => $threshold, 'window_sec' => $window],
                ];
            })(),
            'repetitive_behavior' => (static function () use ($userId, $event, $cfg, $threshold, $window, $eventId): array {
                $routeField = (string)($cfg['route_field'] ?? 'route');
                $metadata = is_array($event['metadata'] ?? null) ? $event['metadata'] : [];
                $route = trim((string)($metadata[$routeField] ?? ''));
                $count = 1;
                foreach (SecurityEvent::recentForUser($userId, $window, $eventId) as $candidate) {
                    if ($candidate['event_type'] !== $event['event_type']) {
                        continue;
                    }
                    $candidateMetadata = is_array($candidate['metadata'] ?? null) ? $candidate['metadata'] : [];
                    $candidateRoute = trim((string)($candidateMetadata[$routeField] ?? ''));
                    if ($route === '' || $candidateRoute === $route) {
                        $count++;
                    }
                }
                return [
                    'matched' => $count >= $threshold,
                    'evidence' => ['event_type' => $event['event_type'], 'repeated_route' => $route ?: null, 'repetitions' => $count, 'threshold' => $threshold, 'window_sec' => $window],
                ];
            })(),
            'unique_user_count' => (static function () use ($ip, $threshold, $window): array {
                $distinct = SecurityEvent::countDistinctRecent('ip_address', $ip, 'user_id', $window, 'login.failed') + 1;
                return [
                    'matched' => $distinct >= $threshold,
                    'evidence' => ['unique_users' => $distinct, 'ip_address' => $ip, 'threshold' => $threshold],
                ];
            })(),
            'frequency' => (static function () use ($userId, $threshold, $window): array {
                $count = SecurityEvent::countRecent('user_id', $userId, '*', $window) + 1;
                return [
                    'matched' => $count >= $threshold,
                    'evidence' => ['events_in_window' => $count, 'threshold' => $threshold, 'window_sec' => $window],
                ];
            })(),
            'ip_reputation' => (static function () use ($event): array {
                $ua = strtolower((string)($event['user_agent'] ?? ''));
                $isBot = $ua === '' || str_contains($ua, 'python') || str_contains($ua, 'curl') || str_contains($ua, 'headless') || str_contains($ua, 'bot');
                return [
                    'matched' => $isBot,
                    'evidence' => ['user_agent' => $event['user_agent'] ?? '', 'bot_signature' => $isBot],
                ];
            })(),
            'custom_metadata' => (static function () use ($event, $cfg, $threshold): array {
                $meta = is_array($event['metadata'] ?? null) ? $event['metadata'] : [];
                $field = (string)($cfg['field'] ?? 'link_count');
                $val = $meta[$field] ?? null;
                if ($val === null) {
                    return ['matched' => false, 'evidence' => []];
                }
                $matched = is_numeric($val) ? ((float)$val >= $threshold) : ((string)$val === (string)($cfg['match'] ?? ''));
                return [
                    'matched' => $matched,
                    'evidence' => ['field' => $field, 'value' => $val, 'threshold' => $threshold],
                ];
            })(),
            'duplicate_content' => (static function () use ($userId, $event, $cfg, $threshold, $window, $eventId): array {
                $metadata = is_array($event['metadata'] ?? null) ? $event['metadata'] : [];
                $field = (string)($cfg['field'] ?? 'content_hash');
                $content = $metadata[$field] ?? $metadata['content'] ?? $metadata['body'] ?? $metadata['text'] ?? null;
                if (!is_string($content) || trim($content) === '') {
                    return ['matched' => false, 'evidence' => ['field' => $field, 'reason' => 'no comparable content provided']];
                }
                $fingerprint = hash('sha256', strtolower(trim($content)));
                $matches = 0;
                foreach (SecurityEvent::recentForUser($userId, $window, $eventId) as $candidate) {
                    if (!in_array($candidate['event_type'], ['content.submit', 'comment.submit', 'post.create'], true)) {
                        continue;
                    }
                    $prior = is_array($candidate['metadata'] ?? null) ? $candidate['metadata'] : [];
                    $priorContent = $prior[$field] ?? $prior['content'] ?? $prior['body'] ?? $prior['text'] ?? null;
                    if (is_string($priorContent) && hash('sha256', strtolower(trim($priorContent))) === $fingerprint) {
                        $matches++;
                    }
                }
                $count = $matches + 1;
                return [
                    'matched' => $count >= $threshold,
                    'evidence' => ['duplicate_submissions' => $count, 'threshold' => $threshold, 'window_sec' => $window, 'fingerprint' => substr($fingerprint, 0, 16)],
                ];
            })(),
            'event_sequence' => (static function () use ($userId, $event, $cfg, $window, $eventId): array {
                $expectedType = (string)($cfg['prior_event_type'] ?? '');
                if ($expectedType === '') {
                    return ['matched' => false, 'evidence' => ['reason' => 'prior_event_type is not configured']];
                }
                foreach (SecurityEvent::recentForUser($userId, $window, $eventId) as $candidate) {
                    if ($candidate['event_type'] === $expectedType) {
                        return [
                            'matched' => true,
                            'evidence' => ['prior_event_type' => $expectedType, 'prior_event_id' => $candidate['event_id'], 'window_sec' => $window],
                        ];
                    }
                }
                return ['matched' => false, 'evidence' => ['prior_event_type' => $expectedType, 'window_sec' => $window]];
            })(),
            'event_count' => (static function () use ($userId, $ip, $cfg, $rule, $threshold, $window): array {
                $col = ($cfg['target'] ?? 'user') === 'ip' ? 'ip_address' : 'user_id';
                $val = $col === 'ip_address' ? $ip : $userId;
                $count = SecurityEvent::countRecent($col, $val, (string)$rule['event_type'], $window) + 1;
                return [
                    'matched' => $count >= $threshold,
                    'evidence' => ['count' => $count, 'threshold' => $threshold, 'window_sec' => $window],
                ];
            })(),
            default => ['matched' => false, 'evidence' => []],
        };
    }

    public static function simulate(array $sampleEvent): array
    {
        $matches = self::evaluate($sampleEvent);
        $delta = 0;
        $matchedList = [];

        foreach ($matches as $m) {
            $delta += $m['risk_score'];
            $matchedList[] = [
                'rule_id' => $m['rule']['rule_id'],
                'name' => $m['rule']['name'],
                'severity' => $m['rule']['severity'],
                'risk_score' => $m['risk_score'],
                'recommended_action' => $m['rule']['recommended_action'],
                'evidence' => $m['evidence'],
            ];
        }

        return [
            'simulated' => true,
            'matched_count' => count($matchedList),
            'risk_delta' => $delta,
            'projected_score' => min(100, $delta),
            'matched_rules' => $matchedList,
        ];
    }

    private static function deviceIdentity(array $event): string
    {
        $device = is_array($event['device_info'] ?? null) ? $event['device_info'] : [];
        foreach (['fingerprint', 'device_id'] as $key) {
            if (!empty($device[$key])) {
                return (string)$device[$key];
            }
        }
        return (string)($event['user_agent'] ?? $device['user_agent'] ?? '');
    }
}
