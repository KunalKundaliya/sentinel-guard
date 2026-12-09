<?php
declare(strict_types=1);

namespace ShadowWatch\Models;

use ShadowWatch\Core\Database;

final class MonitoredUser
{
    public static function find(string $userId): ?array
    {
        $row = Database::fetchOne("SELECT * FROM monitored_users WHERE user_id = :id LIMIT 1", ['id' => $userId]);
        if (!$row) {
            return null;
        }

        foreach (['unique_ips', 'unique_devices', 'active_sessions', 'contributing_signals'] as $jsonCol) {
            if (is_string($row[$jsonCol])) {
                $row[$jsonCol] = json_decode($row[$jsonCol], true) ?: [];
            }
        }
        return $row;
    }

    public static function findOrCreate(string $userId): array
    {
        $existing = self::find($userId);
        if ($existing !== null) {
            return $existing;
        }

        Database::execute(
            "INSERT INTO monitored_users (user_id) VALUES (:id) ON CONFLICT (user_id) DO NOTHING",
            ['id' => $userId]
        );
        return self::find($userId) ?? ['user_id' => $userId, 'current_risk_score' => 0];
    }

    public static function recordActivity(string $userId, array $event): array
    {
        $user = self::findOrCreate($userId);
        $ips = $user['unique_ips'] ?? [];
        $devices = $user['unique_devices'] ?? [];
        $sessions = $user['active_sessions'] ?? [];

        if (!empty($event['ip_address']) && !in_array($event['ip_address'], $ips, true)) {
            $ips[] = $event['ip_address'];
        }
        if (!empty($event['user_agent']) && !in_array($event['user_agent'], $devices, true)) {
            $devices[] = $event['user_agent'];
        }
        if (!empty($event['session_id']) && !in_array($event['session_id'], $sessions, true)) {
            $sessions[] = $event['session_id'];
        }

        $failedDelta = ($event['event_type'] === 'login.failed') ? 1 : 0;

        Database::execute(
            "UPDATE monitored_users
             SET total_events = total_events + 1,
                 failed_login_count = failed_login_count + :failed,
                 last_seen = CURRENT_TIMESTAMP,
                 unique_ips = :ips,
                 unique_devices = :devices,
                 active_sessions = :sessions
             WHERE user_id = :id",
            [
                'id' => $userId,
                'failed' => $failedDelta,
                'ips' => json_encode($ips),
                'devices' => json_encode($devices),
                'sessions' => json_encode($sessions),
            ]
        );

        return self::find($userId) ?? $user;
    }

    public static function updateRisk(string $userId, int $newScore, string $classification, string $explanation, array $signals, ?string $eventId = null): void
    {
        $current = self::findOrCreate($userId);
        $oldScore = (int)$current['current_risk_score'];
        $clamped = max(0, min(100, $newScore));
        $delta = $clamped - $oldScore;

        Database::execute(
            "UPDATE monitored_users
             SET current_risk_score = :score,
                 risk_classification = :class,
                 risk_explanation = :explanation,
                 contributing_signals = :signals,
                 last_score_update = CURRENT_TIMESTAMP
             WHERE user_id = :id",
            [
                'id' => $userId,
                'score' => $clamped,
                'class' => $classification,
                'explanation' => $explanation,
                'signals' => json_encode($signals),
            ]
        );

        Database::execute(
            "INSERT INTO user_risk_history (user_id, old_score, new_score, score_delta, reason, event_id, signals)
             VALUES (:id, :old, :new, :delta, :reason, :event_id, :signals)",
            [
                'id' => $userId,
                'old' => $oldScore,
                'new' => $clamped,
                'delta' => $delta,
                'reason' => $explanation,
                'event_id' => $eventId,
                'signals' => json_encode($signals),
            ]
        );
    }

    public static function topRisk(int $limit = 20): array
    {
        return Database::fetchAll(
            "SELECT * FROM monitored_users ORDER BY current_risk_score DESC, last_seen DESC LIMIT :limit",
            ['limit' => $limit]
        );
    }

    public static function byAccountStatus(string $status, int $limit = 100): array
    {
        if (!in_array($status, ['active', 'flagged', 'suspended', 'locked'], true)) {
            return [];
        }
        return Database::fetchAll(
            "SELECT user_id, account_status, current_risk_score, risk_classification, failed_login_count, risk_explanation, last_seen
             FROM monitored_users
             WHERE account_status = :status
             ORDER BY current_risk_score DESC, last_seen DESC
             LIMIT :limit",
            ['status' => $status, 'limit' => max(1, min(500, $limit))]
        );
    }

    public static function transitionAccountStatus(string $userId, string $status): ?array
    {
        if (!in_array($status, ['active', 'flagged', 'suspended', 'locked'], true)) {
            return null;
        }
        return Database::transaction(static function () use ($userId, $status): ?array {
            $current = Database::fetchOne(
                "SELECT account_status FROM monitored_users WHERE user_id = :id FOR UPDATE",
                ['id' => $userId]
            );
            if ($current === null) {
                return null;
            }
            $previous = (string)$current['account_status'];
            if ($previous !== $status) {
                Database::execute(
                    "UPDATE monitored_users SET account_status = :status WHERE user_id = :id",
                    ['status' => $status, 'id' => $userId]
                );
            }
            return ['previous_status' => $previous, 'account_status' => $status, 'changed' => $previous !== $status];
        });
    }

    public static function riskHistory(string $userId, int $limit = 30): array
    {
        return Database::fetchAll(
            "SELECT * FROM user_risk_history WHERE user_id = :id ORDER BY id DESC LIMIT :limit",
            ['id' => $userId, 'limit' => $limit]
        );
    }

    public static function allRiskHistory(string $userId): array
    {
        $rows = Database::fetchAll(
            "SELECT * FROM user_risk_history WHERE user_id = :id ORDER BY created_at DESC, id DESC",
            ['id' => $userId]
        );
        foreach ($rows as &$row) {
            if (is_string($row['signals'] ?? null)) {
                $row['signals'] = json_decode($row['signals'], true) ?: [];
            }
        }
        return $rows;
    }
}
