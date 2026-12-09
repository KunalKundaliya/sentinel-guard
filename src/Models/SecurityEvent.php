<?php
declare(strict_types=1);

namespace ShadowWatch\Models;

use ShadowWatch\Core\Database;

final class SecurityEvent
{
    public static function exists(string $eventId): bool
    {
        return Database::fetchOne(
            "SELECT id FROM security_events WHERE event_id = :event_id LIMIT 1",
            ['event_id' => $eventId]
        ) !== null;
    }

    public static function insert(array $event): int
    {
        $sql = "INSERT INTO security_events (
                    event_id, app_id, user_id, session_id, event_type,
                    ip_address, user_agent, device_info, geo_country, geo_city,
                    event_timestamp, metadata, risk_context,
                    ingestion_source_ip, signature_verified, processing_status
                ) VALUES (
                    :event_id, :app_id, :user_id, :session_id, :event_type,
                    :ip_address, :user_agent, :device_info, :geo_country, :geo_city,
                    :event_timestamp, :metadata, :risk_context,
                    :ingestion_source_ip, :signature_verified, :processing_status
                ) RETURNING id";

        return (int)Database::fetchColumn($sql, [
            'event_id' => $event['event_id'],
            'app_id' => $event['app_id'],
            'user_id' => $event['user_id'],
            'session_id' => $event['session_id'] ?? null,
            'event_type' => $event['event_type'],
            'ip_address' => $event['ip_address'],
            'user_agent' => $event['user_agent'] ?? null,
            'device_info' => json_encode($event['device_info'] ?? []),
            'geo_country' => $event['geo_country'] ?? 'Unknown',
            'geo_city' => $event['geo_city'] ?? 'Unknown',
            'event_timestamp' => $event['timestamp'],
            'metadata' => json_encode($event['metadata'] ?? []),
            'risk_context' => json_encode($event['risk_context'] ?? []),
            'ingestion_source_ip' => $event['ingestion_source_ip'] ?? null,
            'signature_verified' => !empty($event['signature_verified']) ? 'true' : 'false',
            'processing_status' => $event['processing_status'] ?? 'pending',
        ]);
    }

    public static function markProcessed(int $id, int $riskDelta, array $triggeredRuleIds): void
    {
        Database::execute(
            "UPDATE security_events
             SET processing_status = 'processed',
                 processed_at = CURRENT_TIMESTAMP,
                 risk_delta = :delta,
                 triggered_rules = :rules
             WHERE id = :id",
            [
                'id' => $id,
                'delta' => $riskDelta,
                'rules' => json_encode($triggeredRuleIds),
            ]
        );
    }

    public static function fetchPendingForUpdate(int $limit = 50): array
    {
        $rows = Database::fetchAll(
            "SELECT * FROM security_events
             WHERE processing_status = 'pending'
             ORDER BY id ASC
             LIMIT :limit
             FOR UPDATE SKIP LOCKED",
            ['limit' => $limit]
        );
        return self::decodeRows($rows);
    }

    public static function countRecent(string $column, string $value, string $eventType, int $windowSeconds): int
    {
        $allowedCols = ['user_id', 'ip_address', 'session_id', 'app_id'];
        if (!in_array($column, $allowedCols, true)) {
            return 0;
        }

        $params = ['val' => $value, 'seconds' => $windowSeconds];
        $typeSql = '';
        if ($eventType !== '*') {
            $typeSql = 'AND event_type = :event_type';
            $params['event_type'] = $eventType;
        }

        $sql = "SELECT COUNT(*) FROM security_events
                WHERE {$column} = :val {$typeSql}
                  AND event_timestamp >= (CURRENT_TIMESTAMP - (:seconds || ' seconds')::INTERVAL)";

        return (int)Database::fetchColumn($sql, $params);
    }

    public static function countDistinctRecent(
        string $groupCol,
        string $groupVal,
        string $distinctCol,
        int $windowSeconds,
        ?string $eventType = null
    ): int {
        $allowedCols = ['user_id', 'ip_address', 'session_id', 'app_id'];
        if (!in_array($groupCol, $allowedCols, true) || !in_array($distinctCol, $allowedCols, true)) {
            return 0;
        }

        $params = ['val' => $groupVal, 'seconds' => $windowSeconds];
        $typeSql = '';
        if ($eventType !== null && $eventType !== '*') {
            $typeSql = 'AND event_type = :event_type';
            $params['event_type'] = $eventType;
        }

        $sql = "SELECT COUNT(DISTINCT {$distinctCol}) FROM security_events
                WHERE {$groupCol} = :val {$typeSql}
                  AND event_timestamp >= (CURRENT_TIMESTAMP - (:seconds || ' seconds')::INTERVAL)";

        return (int)Database::fetchColumn($sql, $params);
    }

    public static function recentForUser(string $userId, int $windowSeconds, string $excludeEventId = '', int $limit = 200): array
    {
        $rows = Database::fetchAll(
            "SELECT event_id, session_id, event_type, geo_country, geo_city, device_info, user_agent, metadata, event_timestamp
             FROM security_events
             WHERE user_id = :user_id
               AND event_id <> :event_id
               AND event_timestamp >= (CURRENT_TIMESTAMP - (:seconds || ' seconds')::INTERVAL)
             ORDER BY event_timestamp DESC
             LIMIT :limit",
            [
                'user_id' => $userId,
                'event_id' => $excludeEventId,
                'seconds' => max(1, $windowSeconds),
                'limit' => max(1, min(500, $limit)),
            ]
        );

        foreach ($rows as &$row) {
            foreach (['device_info', 'metadata'] as $column) {
                if (is_string($row[$column] ?? null)) {
                    $row[$column] = json_decode($row[$column], true) ?: [];
                }
            }
        }
        return $rows;
    }

    public static function latest(int $limit = 50, int $afterId = 0): array
    {
        $rows = Database::fetchAll(
            "SELECT * FROM security_events WHERE id > :after_id ORDER BY id DESC LIMIT :limit",
            ['after_id' => $afterId, 'limit' => $limit]
        );
        return self::decodeRows($rows);
    }

    public static function updatesAfter(int $afterId, int $limit = 100): array
    {
        $rows = Database::fetchAll(
            "SELECT * FROM security_events WHERE id > :after_id ORDER BY id ASC LIMIT :limit",
            ['after_id' => max(0, $afterId), 'limit' => max(1, min(500, $limit))]
        );
        return self::decodeRows($rows);
    }

    public static function byDatabaseId(int $id): ?array
    {
        $rows = self::decodeRows(Database::fetchAll(
            "SELECT * FROM security_events WHERE id = :id LIMIT 1",
            ['id' => $id]
        ));
        return $rows[0] ?? null;
    }

    public static function byUser(string $userId, int $limit = 50): array
    {
        $rows = Database::fetchAll(
            "SELECT * FROM security_events WHERE user_id = :user_id ORDER BY event_timestamp DESC LIMIT :limit",
            ['user_id' => $userId, 'limit' => $limit]
        );
        return self::decodeRows($rows);
    }

    public static function allByUser(string $userId): array
    {
        $rows = Database::fetchAll(
            "SELECT * FROM security_events WHERE user_id = :user_id ORDER BY event_timestamp DESC, id DESC",
            ['user_id' => $userId]
        );
        return self::decodeRows($rows);
    }

    private static function decodeRows(array $rows): array
    {
        foreach ($rows as &$row) {
            foreach (['metadata', 'device_info', 'risk_context', 'triggered_rules'] as $col) {
                if (isset($row[$col]) && is_string($row[$col])) {
                    $row[$col] = json_decode($row[$col], true) ?: [];
                }
            }
        }
        return $rows;
    }
}
