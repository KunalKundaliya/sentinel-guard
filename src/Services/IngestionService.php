<?php
declare(strict_types=1);

namespace ShadowWatch\Services;

use ShadowWatch\Core\Config;
use ShadowWatch\Models\AuditLog;
use ShadowWatch\Models\SecurityEvent;

/**
 * Orchestrates validation, deduplication, audit logging, and pipeline dispatch for ingested events.
 */
final class IngestionService
{
    public static function ingestSingle(
        array $payload,
        string $authenticatedAppId,
        bool $sync = true,
        array $transportContext = []
    ): array {
        $validation = EventValidator::validate($payload, $authenticatedAppId, $transportContext);
        if (!$validation['valid']) {
            return [
                'accepted' => false,
                'status' => $validation['status'] ?? 422,
                'code' => $validation['code'] ?? 'VALIDATION_ERROR',
                'error' => $validation['error'],
                'fields' => $validation['fields'] ?? [],
                'event_id' => $payload['event_id'] ?? null,
            ];
        }

        $event = $validation['event'];
        $claimsIgnored = !empty($validation['claims_ignored']);

        if ($claimsIgnored) {
            AuditLog::record(
                'events.untrusted_claims_stripped',
                $authenticatedAppId,
                $event['event_id'],
                $transportContext['ingestion_source_ip'] ?? null,
                ['user_id' => $event['user_id']]
            );
        }

        if (SecurityEvent::exists($event['event_id'])) {
            return [
                'accepted' => true,
                'duplicate' => true,
                'status' => 200,
                'event_id' => $event['event_id'],
                'client_risk_claims_ignored' => $claimsIgnored,
            ];
        }

        $event['processing_status'] = $sync ? 'processing' : 'pending';
        $event['id'] = SecurityEvent::insert($event);

        $pipelineResult = null;
        if ($sync) {
            $pipelineResult = EventPipeline::process($event);
        }

        return [
            'accepted' => true,
            'duplicate' => false,
            'status' => 201,
            'event_id' => $event['event_id'],
            'processing' => $sync ? 'sync' : 'queued',
            'client_risk_claims_ignored' => $claimsIgnored,
            'pipeline' => $pipelineResult,
        ];
    }

    public static function ingestBatch(
        array $events,
        string $authenticatedAppId,
        bool $sync = true,
        array $transportContext = []
    ): array {
        $maxBatch = (int)Config::get('app.security.max_batch_size', 200);
        if (count($events) === 0) {
            return [
                'success' => false,
                'status' => 422,
                'code' => 'EMPTY_BATCH',
                'error' => 'Batch event array cannot be empty.',
            ];
        }
        if (count($events) > $maxBatch) {
            return [
                'success' => false,
                'status' => 400,
                'code' => 'BATCH_LIMIT_EXCEEDED',
                'error' => "Batch exceeds maximum limit of {$maxBatch} events.",
            ];
        }

        $accepted = 0;
        $duplicates = 0;
        $rejected = 0;
        $errors = [];

        foreach ($events as $idx => $item) {
            if (!is_array($item)) {
                $rejected++;
                $errors[] = ['index' => $idx, 'code' => 'MALFORMED_ITEM', 'error' => 'Malformed event object'];
                continue;
            }
            $res = self::ingestSingle($item, $authenticatedAppId, $sync, $transportContext);
            if ($res['accepted']) {
                !empty($res['duplicate']) ? $duplicates++ : $accepted++;
            } else {
                $rejected++;
                $errors[] = [
                    'index' => $idx,
                    'event_id' => $res['event_id'],
                    'code' => $res['code'] ?? 'VALIDATION_ERROR',
                    'error' => $res['error'],
                    'fields' => $res['fields'] ?? [],
                ];
            }
        }

        AuditLog::record('events.ingest_batch', $authenticatedAppId, null, $transportContext['ingestion_source_ip'] ?? null, [
            'accepted' => $accepted,
            'duplicates' => $duplicates,
            'rejected' => $rejected,
        ]);

        return [
            'success' => $rejected === 0,
            'status' => $rejected > 0 && $accepted === 0 && $duplicates === 0 ? 422 : 200,
            'accepted' => $accepted,
            'duplicates' => $duplicates,
            'rejected' => $rejected,
            'errors' => $errors,
        ];
    }
}
