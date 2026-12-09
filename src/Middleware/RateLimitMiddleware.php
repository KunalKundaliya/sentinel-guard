<?php
declare(strict_types=1);

namespace ShadowWatch\Middleware;

use ShadowWatch\Core\Config;
use ShadowWatch\Core\Database;
use ShadowWatch\Core\Request;
use ShadowWatch\Core\Response;

/**
 * PostgreSQL-backed atomic 60-second bucket rate limiter with standard X-RateLimit-* headers.
 */
final class RateLimitMiddleware implements MiddlewareInterface
{
    public function handle(Request $request, callable $next): Response
    {
        $app = $request->getAttribute('monitored_app');
        $limit = is_array($app)
            ? max(1, (int)($app['rate_limit_rpm'] ?? 1200))
            : max(1, (int)Config::get('app.security.rate_limit_rpm', 1200));

        $bucketKey = is_array($app)
            ? 'app:' . $app['app_id']
            : 'ip:' . $request->ip();

        $state = $this->consume($bucketKey, $limit);
        $remaining = max(0, $limit - $state['hits']);

        if ($state['hits'] > $limit) {
            return Response::error(
                'Rate limit exceeded. Slow down event ingestion.',
                429,
                'RATE_LIMIT_EXCEEDED',
                ['limit_rpm' => $limit, 'reset_at' => $state['reset_at']]
            )
                ->withHeader('Retry-After', (string)max(1, $state['retry_after']))
                ->withHeader('X-RateLimit-Limit', (string)$limit)
                ->withHeader('X-RateLimit-Remaining', '0')
                ->withHeader('X-RateLimit-Reset', (string)$state['reset_ts']);
        }

        /** @var Response $response */
        $response = $next($request);

        return $response
            ->withHeader('X-RateLimit-Limit', (string)$limit)
            ->withHeader('X-RateLimit-Remaining', (string)$remaining)
            ->withHeader('X-RateLimit-Reset', (string)$state['reset_ts']);
    }

    private function consume(string $bucketKey, int $limit): array
    {
        try {
            $sql = "INSERT INTO rate_limits (bucket_key, hits, reset_at)
                    VALUES (:key, 1, CURRENT_TIMESTAMP + INTERVAL '60 seconds')
                    ON CONFLICT (bucket_key) DO UPDATE
                    SET hits = CASE
                            WHEN rate_limits.reset_at < CURRENT_TIMESTAMP THEN 1
                            ELSE rate_limits.hits + 1
                        END,
                        reset_at = CASE
                            WHEN rate_limits.reset_at < CURRENT_TIMESTAMP THEN CURRENT_TIMESTAMP + INTERVAL '60 seconds'
                            ELSE rate_limits.reset_at
                        END
                    RETURNING hits, reset_at";

            $row = Database::fetchOne($sql, ['key' => $bucketKey]);
            $hits = (int)($row['hits'] ?? 1);
            $resetAt = (string)($row['reset_at'] ?? gmdate('c', time() + 60));
            $resetTs = strtotime($resetAt) ?: (time() + 60);

            return [
                'hits' => $hits,
                'reset_at' => $resetAt,
                'reset_ts' => $resetTs,
                'retry_after' => max(1, $resetTs - time()),
            ];
        } catch (\Throwable) {
            return ['hits' => 1, 'reset_at' => gmdate('c', time() + 60), 'reset_ts' => time() + 60, 'retry_after' => 60];
        }
    }
}
