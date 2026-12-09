<?php
declare(strict_types=1);

namespace ShadowWatch\Middleware;

use ShadowWatch\Core\Config;
use ShadowWatch\Core\Database;
use ShadowWatch\Core\Request;
use ShadowWatch\Core\Response;
use ShadowWatch\Models\AuditLog;
use ShadowWatch\Models\MonitoredApp;

/**
 * Authenticates external client ingestion requests via API key, HMAC-SHA256,
 * timestamp drift window, and nonce replay protection.
 */
final class ApiKeyAuthMiddleware implements MiddlewareInterface
{
    public function handle(Request $request, callable $next): Response
    {
        $maxBytes = (int)Config::get('app.security.max_request_bytes', 1048576);
        if (strlen($request->rawBody()) > $maxBytes) {
            return Response::error(
                "Payload exceeds maximum allowed size ({$maxBytes} bytes).",
                413,
                'PAYLOAD_TOO_LARGE',
                ['max_bytes' => $maxBytes]
            );
        }

        $clientIp = $request->ip();
        $blocked = Database::fetchOne(
            "SELECT id FROM blocked_entities
             WHERE entity_type = 'ip' AND entity_value = :ip
               AND (expires_at IS NULL OR expires_at > CURRENT_TIMESTAMP)
             LIMIT 1",
            ['ip' => $clientIp]
        );
        if ($blocked !== null) {
            return Response::error('Source IP address is blocked.', 403, 'IP_BLOCKED');
        }

        $apiKey = $request->header('x-shadowwatch-key');
        if ($apiKey === null || $apiKey === '') {
            $auth = $request->header('authorization', '');
            if (str_starts_with($auth, 'Bearer ')) {
                $apiKey = trim(substr($auth, 7));
            }
        }

        if ($apiKey === null || $apiKey === '') {
            return Response::error(
                'Missing X-ShadowWatch-Key or Bearer API key.',
                401,
                'UNAUTHORIZED'
            );
        }

        $app = MonitoredApp::findActiveByApiKey($apiKey);
        if ($app === null) {
            AuditLog::record('api.auth_failed', 'external_client', substr($apiKey, 0, 14) . '...', $clientIp);
            return Response::error('Invalid or inactive API key.', 401, 'INVALID_API_KEY');
        }

        $signature = $request->header('x-shadowwatch-signature');
        $timestamp = $request->header('x-shadowwatch-timestamp');
        $nonce = $request->header('x-shadowwatch-nonce');
        $tolerance = (int)Config::get('app.security.timestamp_tolerance', 300);
        $signatureVerified = false;

        if ($signature !== null || $timestamp !== null) {
            if ($timestamp === null || $timestamp === '') {
                return Response::error(
                    'X-ShadowWatch-Timestamp header is required when signing requests.',
                    400,
                    'MISSING_TIMESTAMP'
                );
            }

            $parsedTime = is_numeric($timestamp) ? (int)$timestamp : strtotime($timestamp);
            if ($parsedTime === false || $parsedTime <= 0) {
                return Response::error('Invalid X-ShadowWatch-Timestamp format.', 400, 'INVALID_TIMESTAMP');
            }

            if (abs(time() - $parsedTime) > $tolerance) {
                AuditLog::record('api.replay_timestamp_expired', (string)$app['app_id'], null, $clientIp);
                return Response::error(
                    'Request timestamp outside replay tolerance window.',
                    401,
                    'TIMESTAMP_EXPIRED',
                    ['tolerance_seconds' => $tolerance]
                );
            }

            if ($signature !== null && $signature !== '') {
                $expected = hash_hmac('sha256', "{$timestamp}.{$request->rawBody()}", (string)$app['hmac_secret']);
                if (!hash_equals($expected, $signature)) {
                    AuditLog::record('api.invalid_signature', (string)$app['app_id'], null, $clientIp);
                    return Response::error('HMAC-SHA256 signature verification failed.', 401, 'INVALID_SIGNATURE');
                }
                $signatureVerified = true;
            }
        }

        // Nonce replay guard (protects against duplicate request replays inside timestamp window)
        if ($nonce !== null && $nonce !== '') {
            if (!$this->registerNonce((string)$app['app_id'], $nonce, $tolerance)) {
                AuditLog::record('api.replay_nonce_rejected', (string)$app['app_id'], null, $clientIp);
                return Response::error(
                    'Replay detected: request nonce has already been used.',
                    409,
                    'REPLAY_DETECTED'
                );
            }
        }

        $request->setAttribute('monitored_app', $app);
        $request->setAttribute('signature_verified', $signatureVerified);
        $request->setAttribute('ingestion_source_ip', $clientIp);

        return $next($request);
    }

    private function registerNonce(string $appId, string $nonce, int $ttlSeconds): bool
    {
        $nonceHash = hash('sha256', "{$appId}:{$nonce}");
        Database::execute(
            "DELETE FROM api_replay_nonces WHERE nonce_hash = :hash AND expires_at <= CURRENT_TIMESTAMP",
            ['hash' => $nonceHash]
        );

        $inserted = Database::execute(
            "INSERT INTO api_replay_nonces (nonce_hash, app_id, expires_at)
             VALUES (:hash, :app_id, CURRENT_TIMESTAMP + (:ttl || ' seconds')::INTERVAL)
             ON CONFLICT (nonce_hash) DO NOTHING",
            ['hash' => $nonceHash, 'app_id' => $appId, 'ttl' => max(60, $ttlSeconds)]
        );

        return $inserted === 1;
    }
}
