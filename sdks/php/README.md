# SHADOWWATCH PHP SDK

Zero-dependency PHP 8.3+ SDK for sending security telemetry to **SHADOWWATCH**.

## Installation

Include via Composer PSR-4 or require `ShadowWatchClient.php` directly:

```bash
composer require shadowwatch/php-sdk
```

Or standalone:

```php
require_once '/path/to/sdks/php/ShadowWatchClient.php';
```

## Quick Start

```php
use ShadowWatch\Sdk\ShadowWatchClient;

$shadowwatch = new ShadowWatchClient(
    baseUrl: 'https://shadowwatch.example.com',
    appId: 'storefront_prod',
    apiKey: 'sw_live_your_api_key',
    hmacSecret: 'sw_sec_your_hmac_secret',
    timeoutSeconds: 3.0,
    maxRetries: 3,
    baseBackoffMs: 150,
    failSilent: false
);

$response = $shadowwatch->track('user.login', $userId, [
    'method' => 'password',
    'mfa_verified' => true,
], [
    'ip_address' => $_SERVER['REMOTE_ADDR'] ?? '127.0.0.1',
    'session_id' => session_id(),
    'device_info' => ['os' => 'Linux', 'browser' => 'Firefox'],
]);
```

## Batch Submission

```php
$shadowwatch->trackBatch([
    ['event_type' => 'login.failed', 'user_id' => 'u_101', 'ip_address' => '198.51.100.4', 'metadata' => ['reason' => 'bad_password']],
    ['event_type' => 'password.reset', 'user_id' => 'u_101', 'ip_address' => '198.51.100.4'],
]);
```

## Integration Tests

```bash
php sdks/php/tests/integration_test.php
```
