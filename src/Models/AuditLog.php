<?php
declare(strict_types=1);

namespace ShadowWatch\Models;

use ShadowWatch\Core\Database;

final class AuditLog
{
    public static function record(string $action, string $actor, ?string $target = null, ?string $ip = null, array $details = []): bool
    {
        try {
            Database::execute(
                "INSERT INTO audit_logs (action, actor, target, ip_address, details)
                 VALUES (:action, :actor, :target, :ip, :details)",
                [
                    'action' => $action,
                    'actor' => $actor,
                    'target' => $target,
                    'ip' => $ip,
                    'details' => json_encode($details),
                ]
            );
            return true;
        } catch (\Throwable $e) {
            error_log('ShadowWatch audit log failure: ' . $e->getMessage());
            return false;
        }
    }

    public static function recent(int $limit = 50): array
    {
        $rows = Database::fetchAll("SELECT * FROM audit_logs ORDER BY id DESC LIMIT :limit", ['limit' => $limit]);
        foreach ($rows as &$row) {
            if (is_string($row['details'])) {
                $row['details'] = json_decode($row['details'], true) ?: [];
            }
        }
        return $rows;
    }
}

