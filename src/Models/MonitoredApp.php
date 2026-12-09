<?php
declare(strict_types=1);

namespace ShadowWatch\Models;

use ShadowWatch\Core\Database;

final class MonitoredApp
{
    public static function findActiveByApiKey(string $apiKey): ?array
    {
        return Database::fetchOne(
            "SELECT * FROM monitored_apps WHERE api_key = :key AND status = 'active' LIMIT 1",
            ['key' => $apiKey]
        );
    }

    public static function findByAppId(string $appId): ?array
    {
        return Database::fetchOne(
            "SELECT * FROM monitored_apps WHERE app_id = :app_id LIMIT 1",
            ['app_id' => $appId]
        );
    }

    public static function all(): array
    {
        return Database::fetchAll(
            "SELECT id, app_id, name, rate_limit_rpm, status, webhook_url, created_at FROM monitored_apps ORDER BY created_at DESC"
        );
    }

    public static function create(string $appId, string $name, int $rateLimitRpm = 1200, ?string $webhookUrl = null): array
    {
        $apiKey = 'sw_live_' . bin2hex(random_bytes(16));
        $secret = 'sw_sec_' . bin2hex(random_bytes(24));

        Database::execute(
            "INSERT INTO monitored_apps (app_id, name, api_key, hmac_secret, rate_limit_rpm, webhook_url)
             VALUES (:app_id, :name, :api_key, :hmac_secret, :rpm, :webhook)",
            [
                'app_id' => $appId,
                'name' => $name,
                'api_key' => $apiKey,
                'hmac_secret' => $secret,
                'rpm' => $rateLimitRpm,
                'webhook' => $webhookUrl,
            ]
        );

        return [
            'app_id' => $appId,
            'name' => $name,
            'api_key' => $apiKey,
            'hmac_secret' => $secret,
            'rate_limit_rpm' => $rateLimitRpm,
        ];
    }

    public static function rotateKeys(string $appId): ?array
    {
        $apiKey = 'sw_live_' . bin2hex(random_bytes(16));
        $secret = 'sw_sec_' . bin2hex(random_bytes(24));
        $updated = Database::execute(
            "UPDATE monitored_apps
             SET api_key = :api_key, hmac_secret = :secret, updated_at = CURRENT_TIMESTAMP
             WHERE app_id = :app_id AND status <> 'revoked'",
            ['api_key' => $apiKey, 'secret' => $secret, 'app_id' => $appId]
        );
        if ($updated === 0) {
            return null;
        }
        return ['app_id' => $appId, 'api_key' => $apiKey, 'hmac_secret' => $secret];
    }

    public static function updateStatus(string $appId, string $status): bool
    {
        return Database::execute(
            "UPDATE monitored_apps SET status = :status, updated_at = CURRENT_TIMESTAMP WHERE app_id = :app_id",
            ['status' => $status, 'app_id' => $appId]
        ) > 0;
    }
}
