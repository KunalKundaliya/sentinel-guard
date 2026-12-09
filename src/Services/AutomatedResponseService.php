<?php
declare(strict_types=1);

namespace ShadowWatch\Services;

use RuntimeException;
use ShadowWatch\Models\AuditLog;
use ShadowWatch\Models\MonitoredUser;
use ShadowWatch\Models\ResponsePolicy;
use ShadowWatch\Models\ThreatAlert;

final class AutomatedResponseService
{
    public static function apply(array $event, array $risk): array
    {
        $userId = (string)$event['user_id'];
        $score = (int)($risk['final_score'] ?? 0);
        $eventId = (string)($event['event_id'] ?? '');
        $categories = array_column(ThreatAlert::categoriesForEvent($eventId), 'threat_category');

        foreach (ResponsePolicy::enabledForScore($score) as $policy) {
            $scope = (string)$policy['scope_category'];
            if ($scope !== '*' && !in_array($scope, $categories, true)) {
                continue;
            }

            $targetStatus = (string)$policy['response_action'] === 'suspend' ? 'suspended' : 'flagged';
            if ($targetStatus === 'suspended' && !self::policyAllowsSuspension($policy)) {
                continue;
            }

            $profile = MonitoredUser::find($userId);
            if ($profile === null || in_array($profile['account_status'], ['suspended', 'locked'], true)) {
                continue;
            }
            $transition = MonitoredUser::transitionAccountStatus($userId, $targetStatus);
            if ($transition === null || !$transition['changed']) {
                continue;
            }

            $policyId = (string)$policy['policy_id'];
            $actor = 'automated_policy:' . $policyId;
            $details = [
                'policy_id' => $policyId,
                'policy_name' => $policy['name'],
                'action' => $targetStatus,
                'risk_score' => $score,
                'minimum_risk_score' => (int)$policy['minimum_risk_score'],
                'previous_status' => $transition['previous_status'],
                'account_status' => $transition['account_status'],
                'event_id' => $eventId,
                'allow_auto_suspend' => self::policyAllowsSuspension($policy),
            ];
            if (!AuditLog::record('response_policy.applied', $actor, $userId, $event['ip_address'] ?? null, $details)) {
                throw new RuntimeException('Automated account response was not applied because its audit entry could not be stored.');
            }

            $category = $scope === '*' ? ($categories[0] ?? 'security_anomaly') : $scope;
            ThreatAlert::create([
                'rule_id' => 'POLICY_' . $policyId,
                'rule_name' => (string)$policy['name'],
                'threat_category' => $category,
                'severity' => self::severityForScore($score),
                'app_id' => (string)$event['app_id'],
                'user_id' => $userId,
                'ip_address' => $event['ip_address'] ?? null,
                'event_id' => $eventId,
                'risk_score' => $score,
                'description' => "Response policy changed account status from {$transition['previous_status']} to {$targetStatus}.",
                'evidence' => $details,
            ]);

            return [$details];
        }

        return [];
    }

    private static function policyAllowsSuspension(array $policy): bool
    {
        return in_array($policy['allow_auto_suspend'] ?? false, [true, 1, '1', 't', 'true'], true);
    }

    private static function severityForScore(int $score): string
    {
        return match (true) {
            $score >= 75 => 'critical',
            $score >= 50 => 'high',
            $score >= 25 => 'medium',
            default => 'low',
        };
    }
}
