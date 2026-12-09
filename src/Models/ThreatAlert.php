<?php
declare(strict_types=1);

namespace ShadowWatch\Models;

use ShadowWatch\Core\Database;

final class ThreatAlert
{
    public static function create(array $data): string
    {
        $alertId = 'ALT_' . strtoupper(bin2hex(random_bytes(6)));

        Database::execute(
            "INSERT INTO threat_alerts (
                alert_id, rule_id, rule_name, threat_category, severity,
                app_id, user_id, ip_address, event_id, risk_score, description, evidence
            ) VALUES (
                :alert_id, :rule_id, :rule_name, :category, :severity,
                :app_id, :user_id, :ip_address, :event_id, :risk_score, :description, :evidence
            )",
            [
                'alert_id' => $alertId,
                'rule_id' => $data['rule_id'],
                'rule_name' => $data['rule_name'],
                'category' => $data['threat_category'],
                'severity' => $data['severity'],
                'app_id' => $data['app_id'],
                'user_id' => $data['user_id'] ?? null,
                'ip_address' => $data['ip_address'] ?? null,
                'event_id' => $data['event_id'] ?? null,
                'risk_score' => (int)($data['risk_score'] ?? 0),
                'description' => $data['description'],
                'evidence' => json_encode($data['evidence'] ?? []),
            ]
        );

        return $alertId;
    }

    public static function recent(int $limit = 50, ?string $status = null, int $afterId = 0): array
    {
        $sql = "SELECT * FROM threat_alerts WHERE id > :after_id";
        $params = ['after_id' => $afterId, 'limit' => $limit];

        if ($status !== null && $status !== '') {
            $sql .= " AND status = :status";
            $params['status'] = $status;
        }

        $sql .= " ORDER BY id DESC LIMIT :limit";
        $rows = Database::fetchAll($sql, $params);
        foreach ($rows as &$row) {
            if (is_string($row['evidence'])) {
                $row['evidence'] = json_decode($row['evidence'], true) ?: [];
            }
        }
        return $rows;
    }

    public static function updatesAfter(int $afterId, int $limit = 100): array
    {
        $rows = Database::fetchAll(
            "SELECT * FROM threat_alerts WHERE id > :after_id ORDER BY id ASC LIMIT :limit",
            ['after_id' => max(0, $afterId), 'limit' => max(1, min(500, $limit))]
        );
        return self::decodeEvidence($rows);
    }

    public static function byDatabaseId(int $id): ?array
    {
        $rows = self::decodeEvidence(Database::fetchAll(
            "SELECT * FROM threat_alerts WHERE id = :id LIMIT 1",
            ['id' => $id]
        ));
        return $rows[0] ?? null;
    }

    public static function find(string $alertId): ?array
    {
        $row = Database::fetchOne("SELECT * FROM threat_alerts WHERE alert_id = :id LIMIT 1", ['id' => $alertId]);
        if ($row && is_string($row['evidence'] ?? null)) {
            $row['evidence'] = json_decode($row['evidence'], true) ?: [];
        }
        return $row;
    }

    public static function reviewQueue(int $limit = 250, string $status = 'all', string $severity = 'all', string $outcome = 'all'): array
    {
        $sql = "SELECT * FROM threat_alerts WHERE TRUE";
        $params = ['limit' => max(1, min(500, $limit))];
        foreach (['status' => $status, 'severity' => $severity, 'review_outcome' => $outcome] as $column => $value) {
            if ($value !== '' && $value !== 'all') {
                $sql .= " AND {$column} = :{$column}";
                $params[$column] = $value;
            }
        }
        $sql .= " ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, created_at DESC LIMIT :limit";
        $rows = Database::fetchAll($sql, $params);
        return self::decodeEvidence($rows);
    }

    public static function reviewCounts(): array
    {
        $row = Database::fetchOne(
            "SELECT
                COUNT(*) FILTER (WHERE status = 'open') AS pending,
                COUNT(*) FILTER (WHERE severity = 'critical' AND status IN ('open', 'acknowledged')) AS critical,
                COUNT(*) FILTER (WHERE reviewed_at IS NOT NULL AND review_outcome <> 'false_positive') AS reviewed,
                COUNT(*) FILTER (WHERE review_outcome = 'false_positive') AS false_positives
             FROM threat_alerts"
        );
        return array_map('intval', $row ?? []);
    }

    public static function reviewedCases(int $limit = 100, string $outcome = 'reviewed'): array
    {
        $where = $outcome === 'false_positive'
            ? "review_outcome = 'false_positive'"
            : "reviewed_at IS NOT NULL AND review_outcome <> 'false_positive'";
        return self::decodeEvidence(Database::fetchAll(
            "SELECT * FROM threat_alerts WHERE {$where} ORDER BY reviewed_at DESC, id DESC LIMIT :limit",
            ['limit' => max(1, min(500, $limit))]
        ));
    }

    public static function updateReview(
        string $alertId,
        string $status,
        string $outcome,
        string $actor,
        string $note = ''
    ): bool {
        return Database::execute(
            "UPDATE threat_alerts
             SET status = :status,
                 review_outcome = :outcome,
                 review_notes = CASE WHEN CAST(:note_check AS TEXT) = '' THEN review_notes ELSE CONCAT_WS(E'\\n', NULLIF(review_notes, ''), CAST(:note AS TEXT)) END,
                 reviewed_by = :actor,
                 reviewed_at = CURRENT_TIMESTAMP
             WHERE alert_id = :id",
            [
                'status' => $status,
                'outcome' => $outcome,
                'note_check' => $note,
                'note' => $note,
                'actor' => $actor,
                'id' => $alertId,
            ]
        ) > 0;
    }

    public static function categoriesForEvent(string $eventId): array
    {
        return Database::fetchAll(
            "SELECT DISTINCT threat_category FROM threat_alerts WHERE event_id = :event_id",
            ['event_id' => $eventId]
        );
    }

    public static function allForUser(string $userId): array
    {
        $rows = Database::fetchAll(
            "SELECT * FROM threat_alerts WHERE user_id = :user_id ORDER BY created_at DESC, id DESC",
            ['user_id' => $userId]
        );
        return self::decodeEvidence($rows);
    }

    public static function updateStatus(string $alertId, string $status): bool
    {
        return Database::execute(
            "UPDATE threat_alerts SET status = :status WHERE alert_id = :id",
            ['status' => $status, 'id' => $alertId]
        ) > 0;
    }

    private static function decodeEvidence(array $rows): array
    {
        foreach ($rows as &$row) {
            if (is_string($row['evidence'] ?? null)) {
                $row['evidence'] = json_decode($row['evidence'], true) ?: [];
            }
        }
        return $rows;
    }
}

