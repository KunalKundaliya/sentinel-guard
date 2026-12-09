<?php
declare(strict_types=1);

namespace ShadowWatch\Controllers\Api;

use ShadowWatch\Core\Request;
use ShadowWatch\Core\Response;
use ShadowWatch\Models\AuditLog;
use ShadowWatch\Models\SecurityRule;
use ShadowWatch\Services\RuleEvaluator;

final class RuleController
{
    private const CONDITION_TYPES = [
        'failed_login_count', 'failed_then_success', 'unique_device_count', 'unique_user_count',
        'frequency', 'ip_reputation', 'custom_metadata', 'event_count', 'location_change',
        'device_change', 'session_velocity', 'repetitive_behavior', 'duplicate_content', 'event_sequence',
    ];

    public function index(Request $request): Response
    {
        return Response::success(['rules' => SecurityRule::all()]);
    }

    public function store(Request $request): Response
    {
        $data = $request->json() ?? [];
        $error = self::validateRule($data);
        if ($error !== null) {
            return Response::error($error, 422, 'VALIDATION_ERROR');
        }

        $ruleId = SecurityRule::create($data);
        $actor = (string)($request->getAttribute('auth_user')['username'] ?? 'admin');
        AuditLog::record('rule.created', $actor, $ruleId, $request->ip(), ['name' => $data['name']]);

        return Response::success(['rule_id' => $ruleId], 201);
    }

    public function update(Request $request): Response
    {
        $ruleId = (string)$request->param('rule_id');
        $data = $request->json() ?? [];
        $error = self::validateRule($data);
        if ($error !== null) {
            return Response::error($error, 422, 'VALIDATION_ERROR');
        }

        $updated = SecurityRule::update($ruleId, $data);
        if ($updated === null) {
            return Response::error("Rule '{$ruleId}' not found.", 404, 'NOT_FOUND');
        }

        $actor = (string)($request->getAttribute('auth_user')['username'] ?? 'admin');
        AuditLog::record('rule.updated', $actor, $ruleId, $request->ip(), [
            'name' => $updated['name'],
            'condition_type' => $updated['condition_type'],
            'risk_score' => (int)$updated['risk_score'],
            'is_enabled' => $updated['is_enabled'],
        ]);
        return Response::success(['rule' => $updated]);
    }

    public function toggle(Request $request): Response
    {
        $ruleId = (string)$request->param('rule_id');
        $updated = SecurityRule::toggle($ruleId);
        if ($updated === null) {
            return Response::error("Rule '{$ruleId}' not found.", 404, 'NOT_FOUND');
        }

        $actor = (string)($request->getAttribute('auth_user')['username'] ?? 'admin');
        AuditLog::record('rule.toggled', $actor, $ruleId, $request->ip(), ['is_enabled' => $updated['is_enabled']]);

        return Response::success(['rule' => $updated]);
    }

    public function destroy(Request $request): Response
    {
        $ruleId = (string)$request->param('rule_id');
        if (!SecurityRule::delete($ruleId)) {
            return Response::error("Rule '{$ruleId}' not found.", 404, 'NOT_FOUND');
        }

        $actor = (string)($request->getAttribute('auth_user')['username'] ?? 'admin');
        AuditLog::record('rule.deleted', $actor, $ruleId, $request->ip());

        return Response::success(['deleted' => $ruleId]);
    }

    public function simulate(Request $request): Response
    {
        $data = $request->json() ?? [];
        if (empty($data['event_type']) || empty($data['user_id'])) {
            return Response::error('Simulation requires event_type and user_id.', 422, 'VALIDATION_ERROR');
        }

        $sample = [
            'event_id' => 'sim_' . bin2hex(random_bytes(4)),
            'app_id' => $data['app_id'] ?? 'simulator',
            'user_id' => (string)$data['user_id'],
            'event_type' => (string)$data['event_type'],
            'ip_address' => $data['ip_address'] ?? '198.51.100.42',
            'user_agent' => $data['user_agent'] ?? 'ShadowWatch-Simulator/1.0',
            'timestamp' => gmdate('c'),
            'metadata' => is_array($data['metadata'] ?? null) ? $data['metadata'] : [],
        ];

        return Response::success(['simulation' => RuleEvaluator::simulate($sample)]);
    }

    private static function validateRule(array $data): ?string
    {
        if (trim((string)($data['name'] ?? '')) === '' || strlen((string)$data['name']) > 128) {
            return 'Rule name is required and must be at most 128 characters.';
        }
        $eventType = trim((string)($data['event_type'] ?? ''));
        if ($eventType === '' || strlen($eventType) > 64 || preg_match('/^[a-zA-Z0-9_*.-]+$/', $eventType) !== 1) {
            return 'A valid event type or wildcard pattern is required.';
        }
        if (!in_array($data['condition_type'] ?? null, self::CONDITION_TYPES, true)) {
            return 'Unsupported condition type.';
        }
        if (isset($data['conditions_config']) && !is_array($data['conditions_config'])) {
            return 'Conditions must be a JSON object.';
        }
        $threshold = (int)($data['threshold'] ?? 5);
        $window = (int)($data['time_window_seconds'] ?? 300);
        $riskScore = (int)($data['risk_score'] ?? 20);
        if ($threshold < 1 || $threshold > 10000 || $window < 1 || $window > 604800) {
            return 'Threshold must be 1-10000 and time window must be 1-604800 seconds.';
        }
        if ($riskScore < 0 || $riskScore > 100) {
            return 'Risk score contribution must be between 0 and 100.';
        }
        if (!in_array(strtolower((string)($data['severity'] ?? 'medium')), ['low', 'medium', 'high', 'critical'], true)) {
            return 'Severity must be low, medium, high, or critical.';
        }
        if (isset($data['description']) && strlen((string)$data['description']) > 2000) {
            return 'Description must be at most 2000 characters.';
        }
        return null;
    }
}
