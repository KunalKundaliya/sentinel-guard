<?php
declare(strict_types=1);

namespace ShadowWatch\Controllers\Api;

use RuntimeException;
use ShadowWatch\Auth\Rbac;
use ShadowWatch\Core\Database;
use ShadowWatch\Core\Request;
use ShadowWatch\Core\Response;
use ShadowWatch\Models\AuditLog;
use ShadowWatch\Models\MonitoredUser;
use ShadowWatch\Models\ResponsePolicy;
use ShadowWatch\Models\ThreatAlert;
use Throwable;

final class ThreatReviewController
{
    private const POLICY_CATEGORIES = [
        '*', 'account_takeover', 'credential_stuffing', 'bot_activity',
        'content_spam', 'fraud_signals', 'security_anomaly',
    ];

    public function queue(Request $request): Response
    {
        $status = trim((string)$request->query('status', 'all'));
        $severity = trim((string)$request->query('severity', 'all'));
        $outcome = trim((string)$request->query('outcome', 'all'));
        $limit = max(1, min(500, (int)$request->query('limit', 250)));

        return Response::success([
            'alerts' => ThreatAlert::reviewQueue($limit, $status, $severity, $outcome),
            'counts' => array_merge(ThreatAlert::reviewCounts(), [
                'flagged_accounts' => (int)Database::fetchColumn("SELECT COUNT(*) FROM monitored_users WHERE account_status = 'flagged'"),
                'suspended_accounts' => (int)Database::fetchColumn("SELECT COUNT(*) FROM monitored_users WHERE account_status = 'suspended'"),
            ]),
            'flagged_accounts' => MonitoredUser::byAccountStatus('flagged', 100),
            'suspended_accounts' => MonitoredUser::byAccountStatus('suspended', 100),
            'reviewed_cases' => ThreatAlert::reviewedCases(100),
            'false_positives' => ThreatAlert::reviewedCases(100, 'false_positive'),
        ]);
    }

    public function reviewAlert(Request $request): Response
    {
        $alertId = (string)$request->param('alert_id');
        $data = $request->json() ?? [];
        $action = strtolower(trim((string)($data['action'] ?? '')));
        $note = trim((string)($data['note'] ?? ''));
        if (strlen($note) > 4000) {
            return Response::error('Investigation notes must be at most 4000 characters.', 422, 'VALIDATION_ERROR');
        }
        if (!in_array($action, ['approve_user', 'mark_suspicious', 'flag_account', 'suspend_account', 'add_note', 'dismiss_alert'], true)) {
            return Response::error('Unsupported review action.', 422, 'VALIDATION_ERROR');
        }

        $alert = ThreatAlert::find($alertId);
        if ($alert === null) {
            return Response::error("Alert '{$alertId}' not found.", 404, 'NOT_FOUND');
        }
        $role = (string)($request->getAttribute('auth_user')['role'] ?? 'viewer');
        $accountActions = ['approve_user', 'flag_account', 'suspend_account'];
        if (in_array($action, $accountActions, true) && !Rbac::allows($role, 'users.moderate')) {
            return Response::error('This action requires users.moderate permission.', 403, 'FORBIDDEN');
        }
        if ($action === 'add_note' && $note === '') {
            return Response::error('A note is required.', 422, 'VALIDATION_ERROR');
        }
        if (in_array($action, $accountActions, true) && empty($alert['user_id'])) {
            return Response::error('This alert is not associated with a user account.', 422, 'NO_USER_ACCOUNT');
        }

        $actor = (string)($request->getAttribute('auth_user')['username'] ?? 'analyst');
        try {
            $result = Database::transaction(static function () use ($action, $alert, $alertId, $actor, $note, $request): array {
                $status = (string)$alert['status'];
                $outcome = (string)($alert['review_outcome'] ?? 'pending');
                $previousAccountStatus = null;
                $accountStatus = null;
                $userId = (string)($alert['user_id'] ?? '');

                switch ($action) {
                    case 'approve_user':
                        $profile = MonitoredUser::find($userId);
                        if ($profile === null || in_array($profile['account_status'], ['suspended', 'locked'], true)) {
                            throw new RuntimeException('Suspended or locked accounts must be restored explicitly.');
                        }
                        $transition = MonitoredUser::transitionAccountStatus($userId, 'active');
                        $previousAccountStatus = $transition['previous_status'] ?? null;
                        $accountStatus = $transition['account_status'] ?? null;
                        $status = 'resolved';
                        $outcome = 'approved';
                        break;

                    case 'flag_account':
                        $profile = MonitoredUser::find($userId);
                        if ($profile === null || in_array($profile['account_status'], ['suspended', 'locked'], true)) {
                            throw new RuntimeException('Suspended or locked accounts require an explicit restore action first.');
                        }
                        $transition = MonitoredUser::transitionAccountStatus($userId, 'flagged');
                        $previousAccountStatus = $transition['previous_status'] ?? null;
                        $accountStatus = $transition['account_status'] ?? null;
                        $status = 'acknowledged';
                        $outcome = 'suspicious';
                        break;

                    case 'suspend_account':
                        $profile = MonitoredUser::find($userId);
                        if ($profile === null || $profile['account_status'] === 'locked') {
                            throw new RuntimeException('Locked accounts cannot be changed by alert review actions.');
                        }
                        $transition = MonitoredUser::transitionAccountStatus($userId, 'suspended');
                        $previousAccountStatus = $transition['previous_status'] ?? null;
                        $accountStatus = $transition['account_status'] ?? null;
                        $status = 'acknowledged';
                        $outcome = 'suspicious';
                        break;

                    case 'mark_suspicious':
                        $status = 'acknowledged';
                        $outcome = 'suspicious';
                        break;

                    case 'dismiss_alert':
                        $status = 'dismissed';
                        $outcome = 'false_positive';
                        break;

                    case 'add_note':
                        if ($status === 'open') {
                            $status = 'acknowledged';
                        }
                        break;
                }

                if (!ThreatAlert::updateReview($alertId, $status, $outcome, $actor, $note)) {
                    throw new RuntimeException('Review case could not be updated.');
                }
                $audit = [
                    'action' => $action,
                    'alert_id' => $alertId,
                    'review_outcome' => $outcome,
                    'status' => $status,
                    'previous_account_status' => $previousAccountStatus,
                    'account_status' => $accountStatus,
                    'note' => $note,
                ];
                if (!AuditLog::record('threat_review.action', $actor, $userId !== '' ? $userId : $alertId, $request->ip(), $audit)) {
                    throw new RuntimeException('Review action was not saved because its audit entry could not be stored.');
                }
                return ['alert_id' => $alertId, 'status' => $status, 'review_outcome' => $outcome, 'account_status' => $accountStatus];
            });
        } catch (Throwable $e) {
            return Response::error($e->getMessage(), 409, 'REVIEW_ACTION_FAILED');
        }

        return Response::success($result);
    }

    public function userAction(Request $request): Response
    {
        $userId = (string)$request->param('user_id');
        $action = strtolower(trim((string)(($request->json() ?? [])['action'] ?? '')));
        $targetStatus = match ($action) {
            'approve_user', 'restore_account' => 'active',
            'flag_account' => 'flagged',
            'suspend_account' => 'suspended',
            default => null,
        };
        if ($targetStatus === null) {
            return Response::error('Unsupported account action.', 422, 'VALIDATION_ERROR');
        }

        $actor = (string)($request->getAttribute('auth_user')['username'] ?? 'analyst');
        try {
            $result = Database::transaction(static function () use ($userId, $targetStatus, $action, $actor, $request): array {
                $profile = MonitoredUser::find($userId);
                if ($profile === null) {
                    throw new RuntimeException("Monitored user '{$userId}' not found.");
                }
                if ($action === 'approve_user' && in_array($profile['account_status'], ['suspended', 'locked'], true)) {
                    throw new RuntimeException('Suspended or locked accounts require an explicit restore action.');
                }
                if ($action === 'flag_account' && in_array($profile['account_status'], ['suspended', 'locked'], true)) {
                    throw new RuntimeException('Suspended or locked accounts require an explicit restore action first.');
                }
                if ($action === 'suspend_account' && $profile['account_status'] === 'locked') {
                    throw new RuntimeException('Locked accounts cannot be changed by this action.');
                }
                $transition = MonitoredUser::transitionAccountStatus($userId, $targetStatus);
                if ($transition === null) {
                    throw new RuntimeException("Monitored user '{$userId}' not found.");
                }
                if (!$transition['changed']) {
                    throw new RuntimeException("Account is already {$targetStatus}.");
                }
                $details = [
                    'action' => $action,
                    'previous_status' => $transition['previous_status'],
                    'account_status' => $transition['account_status'],
                ];
                if (!AuditLog::record('account.review_action', $actor, $userId, $request->ip(), $details)) {
                    throw new RuntimeException('Account action was not applied because its audit entry could not be stored.');
                }
                return ['user_id' => $userId, 'previous_status' => $transition['previous_status'], 'account_status' => $targetStatus];
            });
        } catch (Throwable $e) {
            return Response::error($e->getMessage(), 409, 'ACCOUNT_ACTION_FAILED');
        }
        return Response::success($result);
    }

    public function policies(Request $request): Response
    {
        return Response::success(['policies' => ResponsePolicy::all()]);
    }

    public function createPolicy(Request $request): Response
    {
        $data = $request->json() ?? [];
        $error = self::validatePolicy($data);
        if ($error !== null) {
            return Response::error($error, 422, 'VALIDATION_ERROR');
        }
        $actor = (string)($request->getAttribute('auth_user')['username'] ?? 'admin');
        try {
            $policyId = Database::transaction(static function () use ($data, $actor, $request): string {
                $id = ResponsePolicy::create($data, $actor);
                if (!AuditLog::record('response_policy.created', $actor, $id, $request->ip(), $data)) {
                    throw new RuntimeException('Policy was not created because its audit entry could not be stored.');
                }
                return $id;
            });
        } catch (Throwable $e) {
            return Response::error($e->getMessage(), 409, 'POLICY_CREATE_FAILED');
        }
        return Response::success(['policy_id' => $policyId], 201);
    }

    public function updatePolicy(Request $request): Response
    {
        $policyId = (string)$request->param('policy_id');
        $data = $request->json() ?? [];
        $error = self::validatePolicy($data);
        if ($error !== null) {
            return Response::error($error, 422, 'VALIDATION_ERROR');
        }
        $actor = (string)($request->getAttribute('auth_user')['username'] ?? 'admin');
        try {
            $updated = Database::transaction(static function () use ($policyId, $data, $actor, $request): ?array {
                $before = ResponsePolicy::find($policyId);
                if ($before === null) {
                    return null;
                }
                if (!ResponsePolicy::update($policyId, $data, $actor)) {
                    throw new RuntimeException('Policy update failed.');
                }
                if (!AuditLog::record('response_policy.updated', $actor, $policyId, $request->ip(), ['before' => $before, 'after' => $data])) {
                    throw new RuntimeException('Policy update was rolled back because its audit entry could not be stored.');
                }
                return ResponsePolicy::find($policyId);
            });
        } catch (Throwable $e) {
            return Response::error($e->getMessage(), 409, 'POLICY_UPDATE_FAILED');
        }
        if ($updated === null) {
            return Response::error("Policy '{$policyId}' not found.", 404, 'NOT_FOUND');
        }
        return Response::success(['policy' => $updated]);
    }

    private static function validatePolicy(array $data): ?string
    {
        $name = trim((string)($data['name'] ?? ''));
        $description = (string)($data['description'] ?? '');
        $category = trim((string)($data['scope_category'] ?? '*'));
        $action = strtolower(trim((string)($data['response_action'] ?? '')));
        $minimumRisk = filter_var($data['minimum_risk_score'] ?? null, FILTER_VALIDATE_INT);
        $allowSuspend = ($data['allow_auto_suspend'] ?? false) === true;
        if ($name === '' || strlen($name) > 128 || strlen($description) > 2000) {
            return 'Policy name is required (max 128 characters); description is limited to 2000 characters.';
        }
        if (!in_array($category, self::POLICY_CATEGORIES, true)) {
            return 'Unsupported policy category scope.';
        }
        if (!in_array($action, ['flag', 'suspend'], true)) {
            return 'Response action must be flag or suspend.';
        }
        if ($minimumRisk === false || $minimumRisk < 1 || $minimumRisk > 100) {
            return 'Minimum risk score must be between 1 and 100.';
        }
        if ($action === 'suspend' && !$allowSuspend) {
            return 'Suspension policies require explicit allow_auto_suspend confirmation.';
        }
        if ($action === 'flag' && $allowSuspend) {
            return 'allow_auto_suspend is only valid for a suspend policy.';
        }
        if (isset($data['is_enabled']) && !is_bool($data['is_enabled'])) {
            return 'Policy enabled state must be a boolean.';
        }
        return null;
    }
}
