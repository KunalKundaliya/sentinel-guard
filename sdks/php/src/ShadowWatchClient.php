<?php
declare(strict_types=1);

namespace ShadowWatch\Sdk;

/**
 * SHADOWWATCH PHP 8.3+ Client SDK.
 * Supports API-key + HMAC-SHA256 authentication, replay nonces, timeouts,
 * exponential backoff retries, batch submission, and fail-silent mode.
 */
final class ShadowWatchClient
{
    public function __construct(
        private readonly string $baseUrl,
        private readonly string $appId,
        private readonly string $apiKey,
        private readonly string $hmacSecret = '',
        private readonly float $timeoutSeconds = 3.0,
        private readonly int $maxRetries = 3,
        private readonly int $baseBackoffMs = 150,
        private readonly bool $failSilent = false,
        private readonly string $defaultIp = '127.0.0.1'
    ) {}

    /**
     * Track a single user security event.
     *
     * Example:
     *   $shadowwatch->track('user.login', $userId, ['method' => 'password'], ['ip_address' => $_SERVER['REMOTE_ADDR']]);
     */
    public function track(
        string|array $eventTypeOrPayload,
        ?string $userId = null,
        array $metadata = [],
        array $options = []
    ): array {
        $payload = is_array($eventTypeOrPayload)
            ? $this->normalizeEvent($eventTypeOrPayload)
            : $this->normalizeEvent(array_merge($options, [
                'event_type' => $eventTypeOrPayload,
                'user_id' => $userId ?? '',
                'metadata' => $metadata,
            ]));

        return $this->sendWithRetry('/api/v1/events', $payload);
    }

    /**
     * Submit up to 200 events in a single authenticated batch request.
     *
     * @param array<int, array<string, mixed>> $events
     */
    public function trackBatch(array $events): array
    {
        $normalized = array_map(fn(array $ev): array => $this->normalizeEvent($ev), $events);
        return $this->sendWithRetry('/api/v1/events/batch', ['events' => $normalized]);
    }

    private function normalizeEvent(array $event): array
    {
        return array_merge([
            'event_id' => 'evt_' . bin2hex(random_bytes(8)),
            'app_id' => $this->appId,
            'ip_address' => $event['ip_address'] ?? $this->defaultIp,
            'timestamp' => gmdate('c'),
            'metadata' => [],
        ], $event);
    }

    private function sendWithRetry(string $endpoint, array $body): array
    {
        $json = json_encode($body, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        if ($json === false) {
            return $this->handleFailure(new ShadowWatchException('Failed to encode JSON payload.', 0, 'JSON_ENCODE_ERROR'));
        }

        $url = rtrim($this->baseUrl, '/') . $endpoint;
        $attempt = 0;

        while (true) {
            $attempt++;
            try {
                $res = $this->executeHttp($url, $json);
                $status = $res['status'];
                $decoded = json_decode($res['body'], true);
                if (!is_array($decoded)) {
                    $decoded = ['success' => false, 'raw' => $res['body']];
                }

                if ($status >= 200 && $status < 300) {
                    return $decoded;
                }

                // Retry only on 429 or 5xx transient server errors
                $retryable = ($status === 429 || $status >= 500);
                if ($retryable && $attempt <= $this->maxRetries) {
                    $this->backoffSleep($attempt, $res['retry_after']);
                    continue;
                }

                $errMsg = (string)($decoded['error']['message'] ?? "SHADOWWATCH API returned HTTP {$status}");
                $errCode = (string)($decoded['error']['code'] ?? 'API_ERROR');
                $errDetails = is_array($decoded['error']['details'] ?? null) ? $decoded['error']['details'] : [];

                return $this->handleFailure(new ShadowWatchException($errMsg, $status, $errCode, $errDetails));
            } catch (ShadowWatchException $e) {
                if ($attempt <= $this->maxRetries && $e->errorCode === 'TRANSPORT_ERROR') {
                    $this->backoffSleep($attempt, null);
                    continue;
                }
                return $this->handleFailure($e);
            }
        }
    }

    private function executeHttp(string $url, string $json): array
    {
        $timestamp = (string)time();
        $nonce = bin2hex(random_bytes(16));
        $headers = [
            'Content-Type: application/json',
            'Accept: application/json',
            "X-ShadowWatch-Key: {$this->apiKey}",
            "X-ShadowWatch-Timestamp: {$timestamp}",
            "X-ShadowWatch-Nonce: {$nonce}",
        ];

        if ($this->hmacSecret !== '') {
            $signature = hash_hmac('sha256', "{$timestamp}.{$json}", $this->hmacSecret);
            $headers[] = "X-ShadowWatch-Signature: {$signature}";
        }

        if (function_exists('curl_init')) {
            $ch = curl_init($url);
            $retryAfter = null;
            $timeoutMs = max(100, (int)round($this->timeoutSeconds * 1000));

            curl_setopt_array($ch, [
                CURLOPT_POST => true,
                CURLOPT_POSTFIELDS => $json,
                CURLOPT_HTTPHEADER => $headers,
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_TIMEOUT_MS => $timeoutMs,
                CURLOPT_CONNECTTIMEOUT_MS => min(2000, $timeoutMs),
                CURLOPT_HEADERFUNCTION => static function ($curl, string $headerLine) use (&$retryAfter): int {
                    if (stripos($headerLine, 'Retry-After:') === 0) {
                        $val = trim(substr($headerLine, 12));
                        if (is_numeric($val)) {
                            $retryAfter = (int)$val;
                        }
                    }
                    return strlen($headerLine);
                },
            ]);

            $body = curl_exec($ch);
            if ($body === false) {
                $err = curl_error($ch);
                curl_close($ch);
                throw new ShadowWatchException("Transport/timeout error: {$err}", 0, 'TRANSPORT_ERROR');
            }
            $status = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
            curl_close($ch);

            return ['status' => $status, 'body' => (string)$body, 'retry_after' => $retryAfter];
        }

        // Stream context fallback when ext-curl is disabled
        $ctx = stream_context_create([
            'http' => [
                'method' => 'POST',
                'header' => implode("\r\n", $headers) . "\r\n",
                'content' => $json,
                'timeout' => $this->timeoutSeconds,
                'ignore_errors' => true,
            ],
        ]);

        $body = @file_get_contents($url, false, $ctx);
        if ($body === false) {
            throw new ShadowWatchException("Transport/timeout error connecting to {$url}", 0, 'TRANSPORT_ERROR');
        }

        $status = 0;
        if (!empty($http_response_header[0]) && preg_match('/\s(\d{3})\s/', $http_response_header[0], $m)) {
            $status = (int)$m[1];
        }

        return ['status' => $status, 'body' => $body, 'retry_after' => null];
    }

    private function backoffSleep(int $attempt, ?int $retryAfterSec): void
    {
        if ($retryAfterSec !== null && $retryAfterSec > 0) {
            usleep(min(10, $retryAfterSec) * 1_000_000);
            return;
        }
        $expMs = (int)($this->baseBackoffMs * (2 ** ($attempt - 1)));
        $jitterMs = random_int(0, max(10, (int)($expMs * 0.25)));
        usleep(($expMs + $jitterMs) * 1000);
    }

    private function handleFailure(ShadowWatchException $e): array
    {
        if ($this->failSilent) {
            return [
                'success' => false,
                'error' => [
                    'code' => $e->errorCode,
                    'message' => $e->getMessage(),
                    'status' => $e->statusCode,
                ],
            ];
        }
        throw $e;
    }
}
