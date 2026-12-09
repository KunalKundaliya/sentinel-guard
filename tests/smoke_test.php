<?php
declare(strict_types=1);

require_once __DIR__ . '/../src/Core/Autoloader.php';

use ShadowWatch\Auth\PasswordHasher;
use ShadowWatch\Auth\Rbac;
use ShadowWatch\Auth\SessionManager;
use ShadowWatch\Core\Application;
use ShadowWatch\Core\Autoloader;
use ShadowWatch\Core\Database;
use ShadowWatch\Core\Request;
use ShadowWatch\Services\SsePublisher;
use ShadowWatch\Services\IngestionService;

$root = dirname(__DIR__);
Autoloader::register($root . '/src');

$app = (new Application($root))->boot();

function assertTrue(bool $cond, string $label): void
{
    if (!$cond) {
        fwrite(STDERR, "FAIL: {$label}\n");
        exit(1);
    }
    echo "PASS: {$label}\n";
}

// 1. Database ping
assertTrue(Database::ping(), 'PostgreSQL connection ping');
$sseSnapshot = SsePublisher::getSnapshot();
assertTrue(isset($sseSnapshot['total_events'], $sseSnapshot['open_alerts'], $sseSnapshot['last_event_id'], $sseSnapshot['last_alert_id']), 'SSE snapshot provides consolidated dashboard counters and independent cursors');
if (function_exists('pg_connect')) {
    $notificationListener = SsePublisher::openNotificationListener();
    assertTrue($notificationListener !== null, 'SSE can open a PostgreSQL LISTEN connection');
    Database::fetchColumn("SELECT pg_notify('shadowwatch_dashboard', 'smoke-test')");
    $notifications = SsePublisher::waitForNotification($notificationListener, 1000);
    $notificationDelivered = false;
    foreach ($notifications ?? [] as $notification) {
        if (($notification['payload'] ?? '') === 'smoke-test') {
            $notificationDelivered = true;
        }
    }
    pg_close($notificationListener);
    assertTrue($notificationDelivered, 'SSE listener receives PostgreSQL NOTIFY payloads');
}

// 2. Health endpoint
$healthRes = $app->handle(new Request('GET', '/api/v1/health'));
$healthJson = json_decode($healthRes->body(), true);
assertTrue($healthRes->status() === 200 && ($healthJson['success'] ?? false) === true, 'GET /api/v1/health returns 200');
assertTrue(isset($healthRes->headers()['X-Content-Type-Options']), 'SecurityHeadersMiddleware sets X-Content-Type-Options');

// 3. Unauthenticated protected route check
$unauthRes = $app->handle(new Request('GET', '/api/v1/rules', [], ['accept' => 'application/json']));
assertTrue($unauthRes->status() === 401, 'Unauthenticated GET /api/v1/rules returns 401');

// 4. RBAC matrix & RoleMiddleware enforcement
assertTrue(Rbac::allows('admin', 'rules.write'), 'RBAC allows admin rules.write');
assertTrue(!Rbac::allows('viewer', 'rules.write'), 'RBAC denies viewer rules.write');
assertTrue(Rbac::allows('analyst', 'alerts.triage'), 'RBAC allows analyst alerts.triage');

SessionManager::login(['id' => 3, 'username' => 'viewer', 'email' => 'viewer@shadowwatch.local', 'role' => 'viewer']);
$csrf = SessionManager::csrfToken();
$forbiddenRes = $app->handle(new Request(
    'POST',
    '/api/v1/rules',
    [],
    ['accept' => 'application/json', 'x-csrf-token' => $csrf],
    json_encode(['name' => 'Test', 'event_type' => 'login.failed', 'condition_type' => 'event_count'])
));
assertTrue($forbiddenRes->status() === 403, 'Viewer POST /api/v1/rules blocked with 403 RBAC');
$forbiddenPolicyRes = $app->handle(new Request('GET', '/api/v1/response-policies', [], ['accept' => 'application/json']));
assertTrue($forbiddenPolicyRes->status() === 403, 'Viewer cannot read administrator response policies');
$forbiddenAppsRes = $app->handle(new Request('GET', '/api/v1/applications', [], ['accept' => 'application/json']));
assertTrue($forbiddenAppsRes->status() === 403, 'Viewer cannot manage application credentials');
SessionManager::logout();

SessionManager::login(['id' => 1, 'username' => 'admin', 'email' => 'admin@shadowwatch.local', 'role' => 'admin']);
$ruleCsrf = SessionManager::csrfToken();
$smokeAppId = 'smokeapp_' . strtolower(bin2hex(random_bytes(4)));
$appPayload = ['app_id' => $smokeAppId, 'name' => 'Smoke application', 'rate_limit_rpm' => 180];
$appCreateRes = $app->handle(new Request(
    'POST',
    '/api/v1/applications',
    [],
    ['accept' => 'application/json', 'content-type' => 'application/json', 'x-csrf-token' => $ruleCsrf],
    json_encode($appPayload)
));
$appCreateJson = json_decode($appCreateRes->body(), true);
$appCredentials = $appCreateJson['data']['application'] ?? [];
assertTrue($appCreateRes->status() === 201 && !empty($appCredentials['api_key']) && !empty($appCredentials['hmac_secret']), 'Admin receives application credentials once at creation');

$appsListRes = $app->handle(new Request('GET', '/api/v1/applications', [], ['accept' => 'application/json']));
$appsListJson = json_decode($appsListRes->body(), true);
$listedApp = null;
foreach ($appsListJson['data']['applications'] ?? [] as $application) {
    if (($application['app_id'] ?? '') === $smokeAppId) $listedApp = $application;
}
assertTrue(is_array($listedApp) && !isset($listedApp['api_key']) && !isset($listedApp['hmac_secret']), 'Application list never exposes API keys or HMAC secrets');

$rotateAppRes = $app->handle(new Request(
    'POST',
    '/api/v1/applications/' . rawurlencode($smokeAppId) . '/rotate-keys',
    [],
    ['accept' => 'application/json', 'x-csrf-token' => $ruleCsrf]
));
$rotatedAppJson = json_decode($rotateAppRes->body(), true);
$rotatedCredentials = $rotatedAppJson['data']['application'] ?? [];
assertTrue($rotateAppRes->status() === 200 && ($rotatedCredentials['api_key'] ?? '') !== ($appCredentials['api_key'] ?? ''), 'Admin can rotate application credentials');

$revokeAppRes = $app->handle(new Request(
    'PATCH',
    '/api/v1/applications/' . rawurlencode($smokeAppId) . '/status',
    [],
    ['accept' => 'application/json', 'content-type' => 'application/json', 'x-csrf-token' => $ruleCsrf],
    json_encode(['status' => 'revoked'])
));
assertTrue($revokeAppRes->status() === 200, 'Admin can revoke an application key');
assertTrue((int)Database::fetchColumn("SELECT COUNT(*) FROM audit_logs WHERE target = :target AND action LIKE 'application.%'", ['target' => $smokeAppId]) >= 3, 'Application credential actions are audited');
Database::execute("DELETE FROM monitored_apps WHERE app_id = :id", ['id' => $smokeAppId]);

$rulePayload = [
    'name' => 'Smoke editable rule',
    'description' => 'Temporary rule used to verify the management API.',
    'event_type' => 'login.success',
    'condition_type' => 'location_change',
    'conditions_config' => [],
    'threshold' => 1,
    'time_window_seconds' => 3600,
    'severity' => 'medium',
    'risk_score' => 15,
    'recommended_action' => 'flag_review',
    'is_enabled' => true,
];
$createRuleRes = $app->handle(new Request(
    'POST',
    '/api/v1/rules',
    [],
    ['accept' => 'application/json', 'content-type' => 'application/json', 'x-csrf-token' => $ruleCsrf],
    json_encode($rulePayload)
));
$createRuleJson = json_decode($createRuleRes->body(), true);
$createdRuleId = $createRuleJson['data']['rule_id'] ?? '';
assertTrue($createRuleRes->status() === 201 && $createdRuleId !== '', 'Admin can create a detection rule');

$rulePayload['name'] = 'Smoke edited rule';
$rulePayload['risk_score'] = 22;
$editRuleRes = $app->handle(new Request(
    'PATCH',
    '/api/v1/rules/' . rawurlencode($createdRuleId),
    [],
    ['accept' => 'application/json', 'content-type' => 'application/json', 'x-csrf-token' => $ruleCsrf],
    json_encode($rulePayload)
));
$editRuleJson = json_decode($editRuleRes->body(), true);
assertTrue($editRuleRes->status() === 200 && ($editRuleJson['data']['rule']['risk_score'] ?? 0) === 22, 'Admin can edit rule conditions and risk contribution');

$ruleListRes = $app->handle(new Request('GET', '/api/v1/rules', [], ['accept' => 'application/json']));
$ruleListJson = json_decode($ruleListRes->body(), true);
$listedRule = null;
foreach ($ruleListJson['data']['rules'] ?? [] as $candidate) {
    if (($candidate['rule_id'] ?? '') === $createdRuleId) {
        $listedRule = $candidate;
        break;
    }
}
assertTrue(is_array($listedRule) && isset($listedRule['trigger_history']) && $listedRule['name'] === 'Smoke edited rule', 'Rule list includes editable fields and trigger history');

$deleteRuleRes = $app->handle(new Request(
    'DELETE',
    '/api/v1/rules/' . rawurlencode($createdRuleId),
    [],
    ['accept' => 'application/json', 'x-csrf-token' => $ruleCsrf]
));
assertTrue($deleteRuleRes->status() === 200, 'Admin can delete a detection rule');
SessionManager::logout();

// 5. Password hashing verification
$hash = PasswordHasher::hash('ShadowTest!2026');
assertTrue(PasswordHasher::verify('ShadowTest!2026', $hash), 'PasswordHasher verifies valid password');
assertTrue(!PasswordHasher::verify('WrongPass', $hash), 'PasswordHasher rejects invalid password');

// 6. Ingestion API: Signed event with device_info, risk_context, untrusted client risk_score, and nonce
$apiKey = 'sw_live_demo_storefront_key_001';
$secret = 'sw_secret_demo_hmac_signing_key_9f8e7d6c5b4a';
$evtId = 'evt_smoke_' . bin2hex(random_bytes(6));
$payload = json_encode([
    'event_id' => $evtId,
    'app_id' => 'storefront_prod',
    'user_id' => 'smoke_user_01',
    'session_id' => 'sess_smoke_1',
    'event_type' => 'password.change',
    'ip_address' => '192.0.2.55',
    'user_agent' => 'SmokeTest/2.0',
    'device_info' => ['device_id' => 'dev_991', 'os' => 'Windows 11', 'browser' => 'Edge'],
    'risk_context' => ['mfa_used' => true, 'risk_score' => 0],
    'risk_score' => 0,
    'timestamp' => gmdate('c'),
    'metadata' => ['nested' => ['password' => 'should_be_stripped', 'trust_score' => 999]],
]);
$ts = (string)time();
$nonce1 = bin2hex(random_bytes(12));
$sig = hash_hmac('sha256', "{$ts}.{$payload}", $secret);

$ingestRes = $app->handle(new Request(
    'POST',
    '/api/v1/events',
    [],
    [
        'content-type' => 'application/json',
        'accept' => 'application/json',
        'x-shadowwatch-key' => $apiKey,
        'x-shadowwatch-timestamp' => $ts,
        'x-shadowwatch-nonce' => $nonce1,
        'x-shadowwatch-signature' => $sig,
    ],
    $payload
));
$ingestJson = json_decode($ingestRes->body(), true);
assertTrue($ingestRes->status() === 201 && ($ingestJson['accepted'] ?? 0) === 1, 'HMAC-signed POST /api/v1/events returns 201');
assertTrue(($ingestJson['client_risk_claims_ignored'] ?? false) === true, 'Server flags and ignores untrusted client risk claims');
assertTrue(isset($ingestRes->headers()['X-RateLimit-Limit']), 'RateLimitMiddleware sets X-RateLimit-Limit header');

// Verify sensitive metadata stripping & device_info storage
$storedRow = Database::fetchOne(
    "SELECT metadata::text AS meta, device_info::text AS dev, signature_verified FROM security_events WHERE event_id = :id",
    ['id' => $evtId]
);
assertTrue(is_array($storedRow) && !str_contains($storedRow['meta'], 'should_be_stripped'), 'Recursive stripping removes nested password');
assertTrue(is_array($storedRow) && !str_contains($storedRow['meta'], 'trust_score'), 'Recursive stripping removes nested trust_score');
assertTrue(is_array($storedRow) && str_contains($storedRow['dev'], 'dev_991'), 'Structured device_info persisted to JSONB');
assertTrue((bool)($storedRow['signature_verified'] ?? false) === true, 'signature_verified recorded in PostgreSQL');

// 7. Replay Protection (reusing exact same nonce must fail with 409)
$replayRes = $app->handle(new Request(
    'POST',
    '/api/v1/events',
    [],
    [
        'content-type' => 'application/json',
        'accept' => 'application/json',
        'x-shadowwatch-key' => $apiKey,
        'x-shadowwatch-timestamp' => $ts,
        'x-shadowwatch-nonce' => $nonce1,
        'x-shadowwatch-signature' => $sig,
    ],
    $payload
));
$replayJson = json_decode($replayRes->body(), true);
assertTrue($replayRes->status() === 409 && ($replayJson['error']['code'] ?? '') === 'REPLAY_DETECTED', 'Reused nonce rejected with 409 REPLAY_DETECTED');

// 8. Event Deduplication (fresh nonce + same event_id returns idempotent 200)
$nonce2 = bin2hex(random_bytes(12));
$dupRes = $app->handle(new Request(
    'POST',
    '/api/v1/events',
    [],
    [
        'content-type' => 'application/json',
        'accept' => 'application/json',
        'x-shadowwatch-key' => $apiKey,
        'x-shadowwatch-timestamp' => $ts,
        'x-shadowwatch-nonce' => $nonce2,
        'x-shadowwatch-signature' => $sig,
    ],
    $payload
));
$dupJson = json_decode($dupRes->body(), true);
assertTrue($dupRes->status() === 200 && ($dupJson['duplicate'] ?? false) === true, 'Duplicate event_id with fresh nonce returns idempotent 200');

// 9. App ID identity claim spoofing check
$spoofPayload = json_encode([
    'event_id' => 'evt_spoof_' . bin2hex(random_bytes(4)),
    'app_id' => 'other_app_hijack',
    'user_id' => 'u1',
    'event_type' => 'login.success',
    'ip_address' => '192.0.2.10',
    'timestamp' => gmdate('c'),
]);
$spoofSig = hash_hmac('sha256', "{$ts}.{$spoofPayload}", $secret);
$spoofRes = $app->handle(new Request(
    'POST',
    '/api/v1/events',
    [],
    [
        'content-type' => 'application/json',
        'accept' => 'application/json',
        'x-shadowwatch-key' => $apiKey,
        'x-shadowwatch-timestamp' => $ts,
        'x-shadowwatch-nonce' => bin2hex(random_bytes(12)),
        'x-shadowwatch-signature' => $spoofSig,
    ],
    $spoofPayload
));
assertTrue($spoofRes->status() === 403, 'Spoofed app_id identity claim rejected with 403');

// 10. Structured validation error response check
$badPayload = json_encode(['event_id' => 'x', 'app_id' => 'storefront_prod', 'user_id' => 'u1', 'event_type' => 'bad type!', 'ip_address' => 'not-an-ip', 'timestamp' => 'not-a-date']);
$badSig = hash_hmac('sha256', "{$ts}.{$badPayload}", $secret);
$badRes = $app->handle(new Request(
    'POST',
    '/api/v1/events',
    [],
    [
        'content-type' => 'application/json',
        'accept' => 'application/json',
        'x-shadowwatch-key' => $apiKey,
        'x-shadowwatch-timestamp' => $ts,
        'x-shadowwatch-nonce' => bin2hex(random_bytes(12)),
        'x-shadowwatch-signature' => $badSig,
    ],
    $badPayload
));
$badJson = json_decode($badRes->body(), true);
assertTrue($badRes->status() === 422 && !empty($badJson['error']['details']['fields']), 'Structured 422 validation error contains field details');

// 11. Invalid HMAC signature rejection
$badSigRes = $app->handle(new Request(
    'POST',
    '/api/v1/events',
    [],
    [
        'content-type' => 'application/json',
        'accept' => 'application/json',
        'x-shadowwatch-key' => $apiKey,
        'x-shadowwatch-timestamp' => $ts,
        'x-shadowwatch-signature' => 'invalid_hmac_signature',
    ],
    $payload
));
assertTrue($badSigRes->status() === 401, 'Invalid HMAC signature rejected with 401');

// 12. Batch ingestion across diverse event types (logout, profile.update, ip.change, device.change, payment.attempt, content.submit)
$batchPayload = json_encode([
    'events' => [
        ['event_id' => 'evt_b_' . bin2hex(random_bytes(4)), 'app_id' => 'storefront_prod', 'user_id' => 'u_batch', 'event_type' => 'logout', 'ip_address' => '192.0.2.10', 'timestamp' => gmdate('c')],
        ['event_id' => 'evt_b_' . bin2hex(random_bytes(4)), 'app_id' => 'storefront_prod', 'user_id' => 'u_batch', 'event_type' => 'profile.update', 'ip_address' => '192.0.2.10', 'timestamp' => gmdate('c')],
        ['event_id' => 'evt_b_' . bin2hex(random_bytes(4)), 'app_id' => 'storefront_prod', 'user_id' => 'u_batch', 'event_type' => 'ip.change', 'ip_address' => '198.51.100.9', 'timestamp' => gmdate('c')],
        ['event_id' => 'evt_b_' . bin2hex(random_bytes(4)), 'app_id' => 'storefront_prod', 'user_id' => 'u_batch', 'event_type' => 'device.change', 'ip_address' => '198.51.100.9', 'timestamp' => gmdate('c')],
        ['event_id' => 'evt_b_' . bin2hex(random_bytes(4)), 'app_id' => 'storefront_prod', 'user_id' => 'u_batch', 'event_type' => 'payment.attempt', 'ip_address' => '198.51.100.9', 'timestamp' => gmdate('c')],
        ['event_id' => 'evt_b_' . bin2hex(random_bytes(4)), 'app_id' => 'storefront_prod', 'user_id' => 'u_batch', 'event_type' => 'content.submit', 'ip_address' => '198.51.100.9', 'timestamp' => gmdate('c')],
    ],
]);
$batchSig = hash_hmac('sha256', "{$ts}.{$batchPayload}", $secret);
$batchRes = $app->handle(new Request(
    'POST',
    '/api/v1/events/batch',
    [],
    [
        'content-type' => 'application/json',
        'accept' => 'application/json',
        'x-shadowwatch-key' => $apiKey,
        'x-shadowwatch-timestamp' => $ts,
        'x-shadowwatch-nonce' => bin2hex(random_bytes(12)),
        'x-shadowwatch-signature' => $batchSig,
    ],
    $batchPayload
));
$batchJson = json_decode($batchRes->body(), true);
assertTrue($batchRes->status() === 200 && ($batchJson['accepted'] ?? 0) === 6, 'Batch ingestion accepts all 6 diverse event types');

// 13. GET /api/v1/events/types schema discovery
$typesRes = $app->handle(new Request(
    'GET',
    '/api/v1/events/types',
    [],
    ['accept' => 'application/json', 'x-shadowwatch-key' => $apiKey]
));
$typesJson = json_decode($typesRes->body(), true);
assertTrue($typesRes->status() === 200 && in_array('password.reset', $typesJson['data']['supported_event_types'] ?? [], true), 'GET /api/v1/events/types returns canonical event schemas');

SessionManager::login(['id' => 1, 'username' => 'admin', 'email' => 'admin@shadowwatch.local', 'role' => 'admin']);
$ruleCsrf = SessionManager::csrfToken();
$investigationRes = $app->handle(new Request(
    'GET',
    '/api/v1/users/smoke_user_01/timeline',
    [],
    ['accept' => 'application/json']
));
$investigationJson = json_decode($investigationRes->body(), true);
$investigation = $investigationJson['data'] ?? [];
$applicationIds = array_column($investigation['applications'] ?? [], 'app_id');
$investigationKeysPresent = isset(
    $investigation['profile'],
    $investigation['ip_history'],
    $investigation['device_history'],
    $investigation['login_history'],
    $investigation['failed_auth_attempts'],
    $investigation['suspicious_activity'],
    $investigation['triggered_rules'],
    $investigation['events'],
    $investigation['risk_history'],
    $investigation['timeline']
);
assertTrue($investigationRes->status() === 200 && $investigationKeysPresent, 'User investigation returns all profile history sections');
assertTrue(in_array('storefront_prod', $applicationIds, true), 'User investigation includes application association');
$timelineIsOrdered = true;
$previousTimelineTime = null;
foreach ($investigation['timeline'] ?? [] as $activity) {
    $currentTimelineTime = strtotime((string)$activity['timestamp']);
    if ($previousTimelineTime !== null && $currentTimelineTime < $previousTimelineTime) {
        $timelineIsOrdered = false;
        break;
    }
    $previousTimelineTime = $currentTimelineTime;
}
assertTrue($timelineIsOrdered, 'User activity timeline is chronologically ordered');

$policySuffix = strtoupper(bin2hex(random_bytes(4)));
Database::execute("DELETE FROM response_policies WHERE name LIKE 'Smoke auto-suspend %'");
Database::execute("DELETE FROM threat_alerts WHERE user_id LIKE 'policy_smoke_%'");
Database::execute("DELETE FROM user_risk_history WHERE user_id LIKE 'policy_smoke_%'");
Database::execute("DELETE FROM security_events WHERE user_id LIKE 'policy_smoke_%'");
Database::execute("DELETE FROM monitored_users WHERE user_id LIKE 'policy_smoke_%'");
$policyPayload = [
    'name' => 'Smoke auto-suspend ' . $policySuffix,
    'description' => 'Temporary integration policy.',
    'minimum_risk_score' => 25,
    'scope_category' => '*',
    'response_action' => 'suspend',
    'allow_auto_suspend' => true,
    'is_enabled' => true,
];
$invalidPolicyPayload = $policyPayload;
$invalidPolicyPayload['allow_auto_suspend'] = false;
$invalidPolicyRes = $app->handle(new Request(
    'POST',
    '/api/v1/response-policies',
    [],
    ['accept' => 'application/json', 'content-type' => 'application/json', 'x-csrf-token' => $ruleCsrf],
    json_encode($invalidPolicyPayload)
));
assertTrue($invalidPolicyRes->status() === 422, 'Suspension policy requires explicit auto-suspend authorization');

$createPolicyRes = $app->handle(new Request(
    'POST',
    '/api/v1/response-policies',
    [],
    ['accept' => 'application/json', 'content-type' => 'application/json', 'x-csrf-token' => $ruleCsrf],
    json_encode($policyPayload)
));
$createPolicyJson = json_decode($createPolicyRes->body(), true);
$policyId = $createPolicyJson['data']['policy_id'] ?? '';
assertTrue($createPolicyRes->status() === 201 && $policyId !== '', 'Admin can create an explicit enabled response policy');

$policyUserId = 'policy_smoke_' . strtolower($policySuffix);
$policyEventId = 'evt_policy_' . strtolower($policySuffix);
$eventCursorBeforePolicy = (int)Database::fetchColumn("SELECT COALESCE(MAX(id), 0) FROM security_events");
$alertCursorBeforePolicy = (int)Database::fetchColumn("SELECT COALESCE(MAX(id), 0) FROM threat_alerts");
$pipelineListener = SsePublisher::openNotificationListener();
$policyIngest = IngestionService::ingestSingle([
    'event_id' => $policyEventId,
    'app_id' => 'storefront_prod',
    'user_id' => $policyUserId,
    'event_type' => 'page.scrape',
    'ip_address' => '203.0.113.77',
    'user_agent' => 'curl/8.0',
    'timestamp' => gmdate('c'),
], 'storefront_prod', true, ['ingestion_source_ip' => '127.0.0.1', 'signature_verified' => true]);
$policyUser = Database::fetchOne("SELECT account_status FROM monitored_users WHERE user_id = :id", ['id' => $policyUserId]);
assertTrue(!empty($policyIngest['pipeline']['automated_responses']) && ($policyUser['account_status'] ?? '') === 'suspended', 'Enabled threshold policy automatically suspends and audits a matching account');
$cursorUpdates = SsePublisher::fetchUpdatesSince($eventCursorBeforePolicy, $alertCursorBeforePolicy);
$cursorEventIds = array_column($cursorUpdates['events'], 'event_id');
$cursorAlertEventIds = array_column($cursorUpdates['alerts'], 'event_id');
assertTrue(in_array($policyEventId, $cursorEventIds, true) && in_array($policyEventId, $cursorAlertEventIds, true), 'Ascending SSE cursors include the processed event and its alerts');
if ($pipelineListener !== null) {
    $pipelineNotifications = SsePublisher::waitForNotification($pipelineListener, 1000) ?? [];
    $notificationSources = [];
    foreach ($pipelineNotifications as $notification) {
        $payload = json_decode((string)($notification['payload'] ?? ''), true);
        if (!empty($payload['source'])) $notificationSources[] = $payload['source'];
    }
    pg_close($pipelineListener);
    assertTrue(in_array('event', $notificationSources, true) && in_array('alert', $notificationSources, true) && in_array('user', $notificationSources, true), 'Event pipeline triggers PostgreSQL notifications for events, alerts, and risk profiles');
}

$botAlert = Database::fetchOne(
    "SELECT alert_id FROM threat_alerts WHERE event_id = :event_id AND user_id = :user_id AND rule_id = 'BOT_SYNTHETIC_CLIENT' ORDER BY id DESC LIMIT 1",
    ['event_id' => $policyEventId, 'user_id' => $policyUserId]
);
$policyAlert = Database::fetchOne(
    "SELECT alert_id FROM threat_alerts WHERE event_id = :event_id AND user_id = :user_id AND rule_id = :rule_id ORDER BY id DESC LIMIT 1",
    ['event_id' => $policyEventId, 'user_id' => $policyUserId, 'rule_id' => 'POLICY_' . $policyId]
);
assertTrue(is_array($botAlert) && is_array($policyAlert), 'Automated response and source detection are represented in the review queue');

$noteRes = $app->handle(new Request(
    'POST',
    '/api/v1/alerts/' . rawurlencode((string)$botAlert['alert_id']) . '/review',
    [],
    ['accept' => 'application/json', 'content-type' => 'application/json', 'x-csrf-token' => $ruleCsrf],
    json_encode(['action' => 'mark_suspicious', 'note' => 'Smoke investigation note.'])
));
$falsePositiveRes = $app->handle(new Request(
    'POST',
    '/api/v1/alerts/' . rawurlencode((string)$policyAlert['alert_id']) . '/review',
    [],
    ['accept' => 'application/json', 'content-type' => 'application/json', 'x-csrf-token' => $ruleCsrf],
    json_encode(['action' => 'dismiss_alert', 'note' => 'Test policy alert dismissal.'])
));
$reviewedBotAlert = Database::fetchOne("SELECT status, review_outcome, review_notes FROM threat_alerts WHERE alert_id = :id", ['id' => $botAlert['alert_id']]);
$dismissedPolicyAlert = Database::fetchOne("SELECT status, review_outcome FROM threat_alerts WHERE alert_id = :id", ['id' => $policyAlert['alert_id']]);
assertTrue($noteRes->status() === 200, 'Mark suspicious review action succeeds: ' . $noteRes->body());
assertTrue(($reviewedBotAlert['review_outcome'] ?? '') === 'suspicious' && str_contains((string)$reviewedBotAlert['review_notes'], 'Smoke investigation note.'), 'Review action records suspicious outcome and investigation notes');
assertTrue($falsePositiveRes->status() === 200 && ($dismissedPolicyAlert['review_outcome'] ?? '') === 'false_positive', 'Dismiss action records a false-positive outcome');

$restoreRes = $app->handle(new Request(
    'POST',
    '/api/v1/users/' . rawurlencode($policyUserId) . '/response-action',
    [],
    ['accept' => 'application/json', 'content-type' => 'application/json', 'x-csrf-token' => $ruleCsrf],
    json_encode(['action' => 'restore_account'])
));
$restoredUser = Database::fetchOne("SELECT account_status FROM monitored_users WHERE user_id = :id", ['id' => $policyUserId]);
assertTrue($restoreRes->status() === 200 && ($restoredUser['account_status'] ?? '') === 'active', 'Moderator can reverse automated suspension');

$policyPayload['is_enabled'] = false;
$disablePolicyRes = $app->handle(new Request(
    'PATCH',
    '/api/v1/response-policies/' . rawurlencode($policyId),
    [],
    ['accept' => 'application/json', 'content-type' => 'application/json', 'x-csrf-token' => $ruleCsrf],
    json_encode($policyPayload)
));
$disablePolicyJson = json_decode($disablePolicyRes->body(), true);
$disabledPolicyValue = $disablePolicyJson['data']['policy']['is_enabled'] ?? null;
assertTrue($disablePolicyRes->status() === 200 && in_array($disabledPolicyValue, [false, 0, '0', 'f'], true), 'Admin can disable and audit an automated response policy');
Database::execute("DELETE FROM response_policies WHERE policy_id = :id", ['id' => $policyId]);

$reviewQueueRes = $app->handle(new Request('GET', '/api/v1/review-queue', [], ['accept' => 'application/json']));
$reviewQueueJson = json_decode($reviewQueueRes->body(), true);
assertTrue($reviewQueueRes->status() === 200 && isset($reviewQueueJson['data']['counts']['false_positives'], $reviewQueueJson['data']['suspended_accounts']), 'Review queue includes categorized cases and account queues');
Database::execute("DELETE FROM threat_alerts WHERE user_id = :id", ['id' => $policyUserId]);
Database::execute("DELETE FROM user_risk_history WHERE user_id = :id", ['id' => $policyUserId]);
Database::execute("DELETE FROM security_events WHERE user_id = :id", ['id' => $policyUserId]);
Database::execute("DELETE FROM monitored_users WHERE user_id = :id", ['id' => $policyUserId]);
SessionManager::logout();

echo "\nAll SHADOWWATCH REST Ingestion API & Security tests passed!\n";
