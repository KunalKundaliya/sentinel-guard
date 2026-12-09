<?php
declare(strict_types=1);

require_once dirname(__DIR__) . '/ShadowWatchClient.php';

use ShadowWatch\Sdk\ShadowWatchClient;
use ShadowWatch\Sdk\ShadowWatchException;

$root = dirname(__DIR__, 3);
$baseUrl = 'http://127.0.0.1:8093';
$mockUrl = 'http://127.0.0.1:8094';

function assertOk(bool $cond, string $label): void
{
    if (!$cond) {
        fwrite(STDERR, "FAIL: {$label}\n");
        exit(1);
    }
    echo "PASS: {$label}\n";
}

// Start live SHADOWWATCH server
$swProc = proc_open(
    ['php', '-S', '127.0.0.1:8093', '-t', $root . '/public', $root . '/public/index.php'],
    [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
    $swPipes
);

// Start flaky mock server for retry/timeout tests
$mockStateFile = sys_get_temp_dir() . '/sw_php_mock_count.txt';
file_put_contents($mockStateFile, '0');
$mockScript = sys_get_temp_dir() . '/sw_php_mock_server.php';
file_put_contents($mockScript, <<<'PHP'
<?php
$path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
if ($path === '/slow') {
    usleep(900000);
    echo json_encode(['success' => true]);
    return;
}
$file = sys_get_temp_dir() . '/sw_php_mock_count.txt';
$n = (int)file_get_contents($file) + 1;
file_put_contents($file, (string)$n);
if ($n < 3) {
    http_response_code(503);
    echo json_encode(['success' => false, 'error' => ['code' => 'UNAVAILABLE', 'message' => 'Temporary overload']]);
    return;
}
http_response_code(201);
echo json_encode(['success' => true, 'accepted' => 1, 'attempts' => $n]);
PHP);

$mockProc = proc_open(
    ['php', '-S', '127.0.0.1:8094', $mockScript],
    [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
    $mockPipes
);

usleep(600000);

try {
    $client = new ShadowWatchClient(
        baseUrl: $baseUrl,
        appId: 'storefront_prod',
        apiKey: 'sw_live_demo_storefront_key_001',
        hmacSecret: 'sw_secret_demo_hmac_signing_key_9f8e7d6c5b4a',
        timeoutSeconds: 3.0,
        maxRetries: 2,
        baseBackoffMs: 50
    );

    // 1. Track single event using requested signature: track('user.login', $userId, $metadata)
    $res = $client->track('user.login', 'php_sdk_user', ['method' => 'password'], ['ip_address' => '192.0.2.41']);
    assertOk(($res['success'] ?? false) === true && ($res['accepted'] ?? 0) === 1, 'PHP SDK track() ingests user.login event');

    // 2. Batch submission
    $batch = $client->trackBatch([
        ['event_type' => 'profile.update', 'user_id' => 'php_sdk_user', 'ip_address' => '192.0.2.41'],
        ['event_type' => 'user.logout', 'user_id' => 'php_sdk_user', 'ip_address' => '192.0.2.41'],
    ]);
    assertOk(($batch['success'] ?? false) === true && ($batch['accepted'] ?? 0) === 2, 'PHP SDK trackBatch() ingests 2 events');

    // 3. Error handling on invalid API key (non-retryable 401)
    $badClient = new ShadowWatchClient($baseUrl, 'storefront_prod', 'invalid_key', 'bad_secret', 2.0, 1);
    $threw = false;
    try {
        $badClient->track('user.login', 'u1', []);
    } catch (ShadowWatchException $e) {
        $threw = ($e->statusCode === 401 && $e->errorCode === 'INVALID_API_KEY');
    }
    assertOk($threw, 'PHP SDK raises ShadowWatchException(401) on invalid API key');

    // 4. Fail-silent mode
    $silentClient = new ShadowWatchClient($baseUrl, 'storefront_prod', 'invalid_key', 'bad_secret', 2.0, 0, 50, true);
    $silentRes = $silentClient->track('user.login', 'u1', []);
    assertOk(($silentRes['success'] ?? true) === false, 'PHP SDK failSilent mode returns structured failure without throwing');

    // 5. Exponential backoff retry succeeds on 3rd attempt against flaky 503 mock
    $retryClient = new ShadowWatchClient($mockUrl, 'storefront_prod', 'k', 's', 2.0, 3, 40);
    $retryRes = $retryClient->track('user.login', 'u_retry', []);
    assertOk(($retryRes['success'] ?? false) === true && ($retryRes['attempts'] ?? 0) === 3, 'PHP SDK retries 503 with exponential backoff and succeeds');

    // 6. Request timeout handling
    $timeoutClient = new ShadowWatchClient($mockUrl . '/slow', 'storefront_prod', 'k', 's', 0.25, 0);
    $timedOut = false;
    try {
        $timeoutClient->track('user.login', 'u_timeout', []);
    } catch (ShadowWatchException $e) {
        $timedOut = ($e->errorCode === 'TRANSPORT_ERROR');
    }
    assertOk($timedOut, 'PHP SDK enforces request timeout');

    echo "All PHP SDK integration tests passed!\n";
} finally {
    if (is_resource($swProc)) proc_terminate($swProc);
    if (is_resource($mockProc)) proc_terminate($mockProc);
    @unlink($mockStateFile);
    @unlink($mockScript);
}
