<?php
declare(strict_types=1);

namespace ShadowWatch\Controllers\Api;

use ShadowWatch\Core\Database;
use ShadowWatch\Core\Request;
use ShadowWatch\Core\Response;
use ShadowWatch\Services\DashboardAnalyticsService;
use ShadowWatch\Services\EventValidator;
use ShadowWatch\Services\IngestionService;

final class EventController
{
    public function ingest(Request $request): Response
    {
        $app = $request->getAttribute('monitored_app');
        $appId = (string)$app['app_id'];
        $payload = $request->json();

        if (!is_array($payload) || empty($payload)) {
            return Response::error('Invalid or empty JSON payload.', 400, 'INVALID_JSON');
        }

        $sync = $request->query('async') !== 'true';
        $transport = [
            'ingestion_source_ip' => $request->getAttribute('ingestion_source_ip', $request->ip()),
            'signature_verified' => (bool)$request->getAttribute('signature_verified', false),
        ];

        if (isset($payload[0]) && is_array($payload[0])) {
            $batch = IngestionService::ingestBatch($payload, $appId, $sync, $transport);
            return Response::json($batch, (int)($batch['status'] ?? 200));
        }

        $eventsArray = isset($payload['events']) && is_array($payload['events']) ? $payload['events'] : null;
        if ($eventsArray !== null) {
            $batch = IngestionService::ingestBatch($eventsArray, $appId, $sync, $transport);
            return Response::json($batch, (int)($batch['status'] ?? 200));
        }

        $res = IngestionService::ingestSingle($payload, $appId, $sync, $transport);
        if (!$res['accepted']) {
            return Response::error(
                (string)$res['error'],
                (int)$res['status'],
                (string)($res['code'] ?? 'VALIDATION_ERROR'),
                [
                    'event_id' => $res['event_id'],
                    'fields' => $res['fields'] ?? [],
                ]
            );
        }

        $response = [
            'success' => true,
            'accepted' => 1,
            'rejected' => 0,
            'duplicate' => !empty($res['duplicate']),
            'event_id' => $res['event_id'],
            'processing' => $res['processing'] ?? 'sync',
            'client_risk_claims_ignored' => !empty($res['client_risk_claims_ignored']),
        ];

        if (!empty($res['pipeline'])) {
            $response['server_evaluation'] = [
                'status' => $res['pipeline']['status'],
                'risk_score' => $res['pipeline']['risk']['final_score'] ?? 0,
                'classification' => $res['pipeline']['risk']['classification'] ?? 'low',
                'rules_triggered' => $res['pipeline']['rules_triggered'] ?? [],
                'explanation' => $res['pipeline']['risk']['explanation'] ?? '',
            ];
        }

        return Response::json($response, (int)$res['status']);
    }

    public function types(Request $request): Response
    {
        return Response::success([
            'supported_event_types' => EventValidator::CANONICAL_EVENT_TYPES,
            'required_fields' => ['event_id', 'app_id', 'user_id', 'event_type', 'ip_address', 'timestamp'],
            'optional_fields' => ['session_id', 'user_agent', 'device_info', 'geo_country', 'geo_city', 'metadata', 'risk_context'],
        ]);
    }

    public function index(Request $request): Response
    {
        $limit = max(1, min(100, (int)$request->query('limit', 40)));
        $range = $request->query('range', '24h');
        $from = $request->query('from');
        $to = $request->query('to');
        $eventType = trim((string)($request->query('event_type') ?? ''));
        $search = trim((string)($request->query('search') ?? ''));

        $window = DashboardAnalyticsService::resolveDateWindow(
            is_string($range) ? $range : '24h',
            is_string($from) ? $from : null,
            is_string($to) ? $to : null
        );

        $sql = "SELECT * FROM security_events WHERE event_timestamp BETWEEN :from_ts AND :to_ts";
        $params = [
            'from_ts' => $window['from'],
            'to_ts' => $window['to'],
            'limit' => $limit,
        ];

        if ($eventType !== '' && $eventType !== 'all') {
            $sql .= " AND event_type = :event_type";
            $params['event_type'] = $eventType;
        }

        if ($search !== '') {
            $sql .= " AND (user_id ILIKE :search OR ip_address ILIKE :search OR event_id ILIKE :search)";
            $params['search'] = '%' . $search . '%';
        }

        $sql .= " ORDER BY event_timestamp DESC, id DESC LIMIT :limit";
        $events = Database::fetchAll($sql, $params);

        foreach ($events as &$row) {
            foreach (['metadata', 'device_info', 'risk_context', 'triggered_rules'] as $col) {
                if (isset($row[$col]) && is_string($row[$col])) {
                    $row[$col] = json_decode($row[$col], true) ?: [];
                }
            }
        }

        return Response::success(['events' => $events], 200, ['count' => count($events), 'window' => $window]);
    }
}
