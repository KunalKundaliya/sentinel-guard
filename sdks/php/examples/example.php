<?php
declare(strict_types=1);

require_once dirname(__DIR__) . '/ShadowWatchClient.php';

use ShadowWatch\Sdk\ShadowWatchClient;
use ShadowWatch\Sdk\ShadowWatchException;

$shadowwatch = new ShadowWatchClient(
    baseUrl: getenv('SHADOWWATCH_URL') ?: 'http://127.0.0.1:8080',
    appId: 'storefront_prod',
    apiKey: 'sw_live_demo_storefront_key_001',
    hmacSecret: 'sw_secret_demo_hmac_signing_key_9f8e7d6c5b4a',
    timeoutSeconds: 3.0,
    maxRetries: 3
);

$userId = 'user_alice';
$metadata = [
    'auth_method' => 'password',
    'mfa_verified' => true,
];

try {
    // Single event tracking
    $result = $shadowwatch->track('user.login', $userId, $metadata, [
        'ip_address' => '192.0.2.10',
        'session_id' => 'sess_example_1',
        'device_info' => ['device_id' => 'dev_macbook_01', 'os' => 'macOS'],
    ]);
    echo "Single event response:\n" . json_encode($result, JSON_PRETTY_PRINT) . "\n\n";

    // Batch event submission
    $batch = $shadowwatch->trackBatch([
        ['event_type' => 'profile.update', 'user_id' => $userId, 'ip_address' => '192.0.2.10', 'metadata' => ['field' => 'display_name']],
        ['event_type' => 'user.logout', 'user_id' => $userId, 'ip_address' => '192.0.2.10'],
    ]);
    echo "Batch response:\n" . json_encode($batch, JSON_PRETTY_PRINT) . "\n";
} catch (ShadowWatchException $e) {
    fwrite(STDERR, "SHADOWWATCH SDK Error [{$e->errorCode}]: {$e->getMessage()}\n");
}
