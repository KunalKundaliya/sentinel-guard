<?php
declare(strict_types=1);

namespace ShadowWatch\Models;

use ShadowWatch\Core\Database;

final class SecurityRule
{
    public static function all(): array
    {
        $rows = Database::fetchAll(
            "SELECT r.*,
                    (SELECT COUNT(*) FROM threat_alerts a WHERE a.rule_id = r.rule_id) AS trigger_count,
                    (SELECT MAX(a.created_at) FROM threat_alerts a WHERE a.rule_id = r.rule_id) AS latest_trigger_at,
                    COALESCE((
                        SELECT jsonb_agg(to_jsonb(recent) ORDER BY recent.created_at DESC)
                        FROM (
                            SELECT alert_id, event_id, user_id, severity, risk_score, evidence, status, created_at
                            FROM threat_alerts a
                            WHERE a.rule_id = r.rule_id
                            ORDER BY a.id DESC
                            LIMIT 10
                        ) recent
                    ), '[]'::jsonb) AS trigger_history
             FROM security_rules r
             ORDER BY r.risk_score DESC, r.id ASC"
        );
        foreach ($rows as &$row) {
            if (is_string($row['conditions_config'])) {
                $row['conditions_config'] = json_decode($row['conditions_config'], true) ?: [];
            }
            if (is_string($row['trigger_history'] ?? null)) {
                $row['trigger_history'] = json_decode($row['trigger_history'], true) ?: [];
            }
        }
        return $rows;
    }

    public static function find(string $ruleId): ?array
    {
        $row = Database::fetchOne("SELECT * FROM security_rules WHERE rule_id = :id LIMIT 1", ['id' => $ruleId]);
        if ($row && is_string($row['conditions_config'])) {
            $row['conditions_config'] = json_decode($row['conditions_config'], true) ?: [];
        }
        return $row;
    }

    public static function activeForEventType(string $eventType): array
    {
        $rows = Database::fetchAll(
            "SELECT * FROM security_rules
             WHERE is_enabled = TRUE
               AND (event_type = :etype OR event_type = '*' OR :etype LIKE REPLACE(event_type, '*', '%'))
             ORDER BY risk_score DESC",
            ['etype' => $eventType]
        );
        foreach ($rows as &$row) {
            if (is_string($row['conditions_config'])) {
                $row['conditions_config'] = json_decode($row['conditions_config'], true) ?: [];
            }
        }
        return $rows;
    }

    public static function create(array $data): string
    {
        $ruleId = $data['rule_id'] ?? ('RULE_' . strtoupper(bin2hex(random_bytes(4))));
        Database::execute(
            "INSERT INTO security_rules (
                rule_id, name, description, event_type, condition_type,
                conditions_config, threshold, time_window_seconds, severity,
                risk_score, recommended_action, is_enabled
            ) VALUES (
                :rule_id, :name, :description, :event_type, :condition_type,
                :conditions_config, :threshold, :window, :severity,
                :risk_score, :action, :enabled
            )",
            [
                'rule_id' => $ruleId,
                'name' => $data['name'],
                'description' => $data['description'] ?? '',
                'event_type' => $data['event_type'],
                'condition_type' => $data['condition_type'],
                'conditions_config' => json_encode($data['conditions_config'] ?? []),
                'threshold' => (int)($data['threshold'] ?? 5),
                'window' => (int)($data['time_window_seconds'] ?? 300),
                'severity' => strtolower((string)($data['severity'] ?? 'medium')),
                'risk_score' => (int)($data['risk_score'] ?? 20),
                'action' => $data['recommended_action'] ?? 'flag_review',
                'enabled' => !empty($data['is_enabled']) ? 'true' : 'false',
            ]
        );
        return $ruleId;
    }

    public static function update(string $ruleId, array $data): ?array
    {
        if (self::find($ruleId) === null) {
            return null;
        }

        Database::execute(
            "UPDATE security_rules
             SET name = :name,
                 description = :description,
                 event_type = :event_type,
                 condition_type = :condition_type,
                 conditions_config = :conditions_config,
                 threshold = :threshold,
                 time_window_seconds = :window,
                 severity = :severity,
                 risk_score = :risk_score,
                 recommended_action = :action,
                 is_enabled = :enabled,
                 updated_at = CURRENT_TIMESTAMP
             WHERE rule_id = :rule_id",
            [
                'rule_id' => $ruleId,
                'name' => trim((string)$data['name']),
                'description' => trim((string)($data['description'] ?? '')),
                'event_type' => trim((string)$data['event_type']),
                'condition_type' => (string)$data['condition_type'],
                'conditions_config' => json_encode($data['conditions_config'] ?? []),
                'threshold' => (int)$data['threshold'],
                'window' => (int)$data['time_window_seconds'],
                'severity' => strtolower((string)$data['severity']),
                'risk_score' => (int)$data['risk_score'],
                'action' => trim((string)($data['recommended_action'] ?? 'flag_review')),
                'enabled' => !empty($data['is_enabled']) ? 'true' : 'false',
            ]
        );
        return self::find($ruleId);
    }

    public static function toggle(string $ruleId): ?array
    {
        $rule = self::find($ruleId);
        if (!$rule) {
            return null;
        }
        $next = empty($rule['is_enabled']) ? 'true' : 'false';
        Database::execute(
            "UPDATE security_rules SET is_enabled = :enabled, updated_at = CURRENT_TIMESTAMP WHERE rule_id = :id",
            ['enabled' => $next, 'id' => $ruleId]
        );
        return self::find($ruleId);
    }

    public static function delete(string $ruleId): bool
    {
        return Database::execute("DELETE FROM security_rules WHERE rule_id = :id", ['id' => $ruleId]) > 0;
    }
}

