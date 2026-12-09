<?php
declare(strict_types=1);

use ShadowWatch\Core\Config;

return [
    'name' => Config::env('APP_NAME', 'SHADOWWATCH'),
    'env' => Config::env('APP_ENV', 'production'),
    'debug' => Config::envBool('APP_DEBUG', false),
    'url' => Config::env('APP_URL', 'http://127.0.0.1:8080'),
    'timezone' => Config::env('APP_TIMEZONE', 'UTC'),
    'key' => Config::env('APP_KEY', ''),

    'session' => [
        'name' => Config::env('SESSION_NAME', 'shadowwatch_session'),
        'lifetime' => Config::envInt('SESSION_LIFETIME', 3600),
        'secure' => Config::envBool('SESSION_SECURE', false),
        'httponly' => true,
        'samesite' => 'Lax',
    ],

    'security' => [
        'cors_allowed_origins' => Config::env('CORS_ALLOWED_ORIGINS', '*'),
        'timestamp_tolerance' => Config::envInt('API_TIMESTAMP_TOLERANCE', 300),
        'rate_limit_rpm' => Config::envInt('API_RATE_LIMIT_RPM', 1200),
        'max_request_bytes' => Config::envInt('MAX_REQUEST_SIZE_BYTES', 1048576),
        'max_batch_size' => Config::envInt('MAX_BATCH_SIZE', 200),
    ],

    'sse' => [
        'poll_interval_ms' => Config::envInt('SSE_POLL_INTERVAL_MS', 1000),
        'heartbeat_seconds' => Config::envInt('SSE_HEARTBEAT_SECONDS', 15),
        'max_execution_seconds' => Config::envInt('SSE_MAX_EXECUTION_SECONDS', 60),
    ],

    'retention' => [
        'event_days' => Config::envInt('EVENT_RETENTION_DAYS', 365),
        'batch_size' => Config::envInt('EVENT_RETENTION_BATCH_SIZE', 5000),
    ],

    'risk' => [
        'max_score' => Config::envInt('RISK_SCORE_MAX', 100),
        'decay_half_life_hours' => Config::envInt('RISK_DECAY_HALF_LIFE_HOURS', 24),
        'thresholds' => [
            'low' => 24,
            'moderate' => 49,
            'high' => 74,
            'critical' => 100,
        ],
    ],
];

