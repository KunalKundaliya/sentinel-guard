<?php
declare(strict_types=1);

namespace ShadowWatch\Services;

/**
 * Validates, normalizes, and sanitizes incoming telemetry payloads.
 * Enforces strict separation between untrusted client claims and server-derived identity/risk.
 */
final class EventValidator
{
    public const CANONICAL_EVENT_TYPES = [
        'login.success',
        'logout',
        'login.failed',
        'password.change',
        'password.reset',
        'profile.update',
        'payment.attempt',
        'payment.success',
        'payment.failed',
        'content.submit',
        'comment.submit',
        'post.create',
        'message.send',
        'suspicious.action',
        'page.scrape',
        'security.tamper',
        'promo.failed',
        'ip.change',
        'device.change',
        'session.new',
    ];

    private const ALIASES = [
        'user.login' => 'login.success',
        'auth.login' => 'login.success',
        'user.logout' => 'logout',
        'auth.logout' => 'logout',
        'auth.failed' => 'login.failed',
        'login.failure' => 'login.failed',
        'account.password_change' => 'password.change',
        'password.reset_request' => 'password.reset',
        'account.update' => 'profile.update',
        'checkout.submit' => 'payment.attempt',
    ];

    private const SENSITIVE_KEYS = [
        'password', 'passwd', 'passphrase', 'secret', 'token', 'auth_token',
        'access_token', 'refresh_token', 'private_key', 'api_key', 'hmac_secret',
        'credit_card', 'card_number', 'cvv', 'cvc', 'pin', 'ssn',
    ];

    private const UNTRUSTED_RISK_CLAIM_KEYS = [
        'risk_score', 'score', 'trust_score', 'risk_level', 'risk_classification',
        'is_safe', 'bypass_rules', 'verified_claim', 'admin_override', 'threat_score',
    ];

    public static function validate(array $payload, string $authenticatedAppId, array $transportContext = []): array
    {
        $fieldErrors = [];

        foreach (['event_id', 'app_id', 'user_id', 'event_type', 'ip_address', 'timestamp'] as $req) {
            if (!isset($payload[$req]) || trim((string)$payload[$req]) === '') {
                $fieldErrors[$req] = "Required field '{$req}' is missing or empty.";
            }
        }

        if (!empty($fieldErrors)) {
            return ['valid' => false, 'status' => 422, 'code' => 'VALIDATION_ERROR', 'error' => 'Missing required event fields.', 'fields' => $fieldErrors];
        }

        $eventId = trim((string)$payload['event_id']);
        if (preg_match('/^[a-zA-Z0-9_\-\.:]{4,128}$/', $eventId) !== 1) {
            $fieldErrors['event_id'] = 'event_id must be 4-128 characters [a-zA-Z0-9_.-:].';
        }

        // Never trust client app_id claims that differ from authenticated API credentials
        $payloadAppId = trim((string)$payload['app_id']);
        if ($payloadAppId !== $authenticatedAppId) {
            return [
                'valid' => false,
                'status' => 403,
                'code' => 'IDENTITY_CLAIM_REJECTED',
                'error' => "Payload app_id '{$payloadAppId}' does not match authenticated API key credentials.",
                'fields' => ['app_id' => 'app_id mismatch with authenticated application'],
            ];
        }

        $userId = trim((string)$payload['user_id']);
        if (strlen($userId) > 128 || preg_match('/[\x00-\x1F\x7F]/', $userId) === 1) {
            $fieldErrors['user_id'] = 'Invalid user_id format or length (>128 chars).';
        }

        $rawType = strtolower(trim((string)$payload['event_type']));
        $eventType = self::ALIASES[$rawType] ?? $rawType;
        if (
            !in_array($eventType, self::CANONICAL_EVENT_TYPES, true) &&
            preg_match('/^[a-z0-9_]{2,30}\.[a-z0-9_]{2,30}$/', $eventType) !== 1
        ) {
            $fieldErrors['event_type'] = "Invalid event_type '{$rawType}'. Use canonical types or domain.action format.";
        }

        $ip = trim((string)$payload['ip_address']);
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
            $fieldErrors['ip_address'] = "Invalid IPv4/IPv6 address '{$ip}'.";
        }

        $rawTs = $payload['timestamp'];
        $parsedTs = is_numeric($rawTs) ? (int)$rawTs : strtotime((string)$rawTs);
        if ($parsedTs === false || $parsedTs <= 0) {
            $fieldErrors['timestamp'] = 'Invalid timestamp. Provide ISO 8601 or Unix epoch seconds.';
        } elseif ($parsedTs > (time() + 300)) {
            $fieldErrors['timestamp'] = 'Event timestamp cannot be more than 5 minutes in the future.';
        }

        if (!empty($fieldErrors)) {
            return ['valid' => false, 'status' => 422, 'code' => 'VALIDATION_ERROR', 'error' => 'Event payload validation failed.', 'fields' => $fieldErrors];
        }

        // Normalize device_info + user_agent
        $deviceInput = $payload['device_info'] ?? $payload['device'] ?? [];
        if (!is_array($deviceInput)) {
            $deviceInput = [];
        }
        $userAgent = trim((string)($payload['user_agent'] ?? $deviceInput['user_agent'] ?? ''));
        $deviceInfo = array_filter([
            'device_id' => isset($deviceInput['device_id']) ? substr(trim((string)$deviceInput['device_id']), 0, 128) : null,
            'device_type' => isset($deviceInput['device_type']) ? substr(trim((string)$deviceInput['device_type']), 0, 64) : null,
            'os' => isset($deviceInput['os']) ? substr(trim((string)$deviceInput['os']), 0, 64) : null,
            'browser' => isset($deviceInput['browser']) ? substr(trim((string)$deviceInput['browser']), 0, 64) : null,
            'fingerprint' => isset($deviceInput['fingerprint']) ? substr(trim((string)$deviceInput['fingerprint']), 0, 128) : null,
            'user_agent' => $userAgent !== '' ? substr($userAgent, 0, 500) : null,
        ], static fn($v): bool => $v !== null && $v !== '');

        // Recursively sanitize metadata and strip untrusted risk claims anywhere in payload
        $claimsIgnored = false;
        foreach (self::UNTRUSTED_RISK_CLAIM_KEYS as $claimKey) {
            if (array_key_exists($claimKey, $payload)) {
                $claimsIgnored = true;
            }
        }

        $rawMetadata = is_array($payload['metadata'] ?? null) ? $payload['metadata'] : [];
        $metadata = self::sanitizeRecursive($rawMetadata, $claimsIgnored);

        $rawContext = is_array($payload['risk_context'] ?? null) ? $payload['risk_context'] : [];
        $riskContext = self::sanitizeRecursive($rawContext, $claimsIgnored);

        return [
            'valid' => true,
            'claims_ignored' => $claimsIgnored,
            'event' => [
                'event_id' => $eventId,
                'app_id' => $authenticatedAppId,
                'user_id' => $userId,
                'session_id' => isset($payload['session_id']) ? substr(trim((string)$payload['session_id']), 0, 128) : null,
                'event_type' => $eventType,
                'ip_address' => $ip,
                'user_agent' => $userAgent !== '' ? substr($userAgent, 0, 500) : null,
                'device_info' => $deviceInfo,
                'geo_country' => isset($payload['geo_country']) ? substr(trim((string)$payload['geo_country']), 0, 64) : 'Unknown',
                'geo_city' => isset($payload['geo_city']) ? substr(trim((string)$payload['geo_city']), 0, 64) : 'Unknown',
                'timestamp' => gmdate('Y-m-d H:i:sP', $parsedTs),
                'metadata' => $metadata,
                'risk_context' => $riskContext,
                'ingestion_source_ip' => $transportContext['ingestion_source_ip'] ?? null,
                'signature_verified' => !empty($transportContext['signature_verified']),
            ],
        ];
    }

    private static function sanitizeRecursive(array $data, bool &$claimsIgnored, int $depth = 0): array
    {
        if ($depth > 5) {
            return [];
        }

        $clean = [];
        foreach ($data as $k => $v) {
            $lowerKey = strtolower((string)$k);
            if (in_array($lowerKey, self::SENSITIVE_KEYS, true)) {
                continue;
            }
            if (in_array($lowerKey, self::UNTRUSTED_RISK_CLAIM_KEYS, true)) {
                $claimsIgnored = true;
                continue;
            }

            if (is_array($v)) {
                $clean[$k] = self::sanitizeRecursive($v, $claimsIgnored, $depth + 1);
            } elseif (is_string($v)) {
                $clean[$k] = substr($v, 0, 1024);
            } elseif (is_int($v) || is_float($v) || is_bool($v) || $v === null) {
                $clean[$k] = $v;
            }
        }
        return $clean;
    }
}
