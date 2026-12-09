<?php
declare(strict_types=1);

namespace ShadowWatch\Controllers\Api;

use ShadowWatch\Core\Database;
use ShadowWatch\Core\Request;
use ShadowWatch\Core\Response;
use ShadowWatch\Models\AuditLog;
use ShadowWatch\Models\ThreatAlert;
use ShadowWatch\Services\DashboardAnalyticsService;

final class AlertController
{
    public function index(Request $request): Response
    {
        $limit = max(1, min(100, (int)$request->query('limit', 40)));
        $status = trim((string)($request->query('status') ?? ''));
        $severity = trim((string)($request->query('severity') ?? ''));
        $category = trim((string)($request->query('category') ?? ''));
        $range = $request->query('range', '24h');
        $from = $request->query('from');
        $to = $request->query('to');

        $window = DashboardAnalyticsService::resolveDateWindow(
            is_string($range) ? $range : '24h',
            is_string($from) ? $from : null,
            is_string($to) ? $to : null
        );

        $sql = "SELECT * FROM threat_alerts WHERE created_at BETWEEN :from_ts AND :to_ts";
        $params = [
            'from_ts' => $window['from'],
            'to_ts' => $window['to'],
            'limit' => $limit,
        ];

        if ($status !== '' && $status !== 'all') {
            $sql .= " AND status = :status";
            $params['status'] = $status;
        }
        if ($severity !== '' && $severity !== 'all') {
            $sql .= " AND severity = :severity";
            $params['severity'] = $severity;
        }
        if ($category !== '' && $category !== 'all') {
            $sql .= " AND threat_category = :category";
            $params['category'] = $category;
        }

        $sql .= " ORDER BY id DESC LIMIT :limit";
        $alerts = Database::fetchAll($sql, $params);
        foreach ($alerts as &$row) {
            if (is_string($row['evidence'])) {
                $row['evidence'] = json_decode($row['evidence'], true) ?: [];
            }
        }

        return Response::success(['alerts' => $alerts], 200, ['count' => count($alerts)]);
    }

    public function updateStatus(Request $request): Response
    {
        $alertId = (string)$request->param('alert_id');
        $data = $request->json() ?? [];
        $status = strtolower(trim((string)($data['status'] ?? '')));

        if (!in_array($status, ['open', 'acknowledged', 'resolved', 'dismissed'], true)) {
            return Response::error('Invalid alert status.', 422, 'VALIDATION_ERROR');
        }

        $alert = ThreatAlert::find($alertId);
        if ($alert === null) {
            return Response::error("Alert '{$alertId}' not found.", 404, 'NOT_FOUND');
        }

        $actor = (string)($request->getAttribute('auth_user')['username'] ?? 'analyst');
        $outcome = match ($status) {
            'acknowledged' => 'suspicious',
            'resolved' => 'approved',
            'dismissed' => 'false_positive',
            default => 'pending',
        };
        try {
            Database::transaction(static function () use ($alertId, $status, $outcome, $actor, $request): void {
                if (!ThreatAlert::updateReview($alertId, $status, $outcome, $actor)) {
                    throw new \RuntimeException('Alert could not be updated.');
                }
                if (!AuditLog::record('alert.status_updated', $actor, $alertId, $request->ip(), [
                    'status' => $status,
                    'review_outcome' => $outcome,
                ])) {
                    throw new \RuntimeException('Alert update was rolled back because its audit entry could not be stored.');
                }
            });
        } catch (\Throwable $e) {
            return Response::error($e->getMessage(), 409, 'UPDATE_FAILED');
        }

        return Response::success(['alert_id' => $alertId, 'status' => $status, 'review_outcome' => $outcome]);
    }
}
