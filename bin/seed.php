<?php
declare(strict_types=1);

require_once __DIR__ . '/../src/Core/Autoloader.php';

use ShadowWatch\Auth\PasswordHasher;
use ShadowWatch\Core\Autoloader;
use ShadowWatch\Core\Config;
use ShadowWatch\Core\Database;
use ShadowWatch\Services\IngestionService;

$root = dirname(__DIR__);
Autoloader::register($root . '/src');
require_once $root . '/config/env.php';
Config::loadFiles([
    'app' => $root . '/config/app.php',
    'database' => $root . '/config/database.php',
]);

echo "=== SHADOWWATCH Seeder ===\n";

try {
    Database::connect();

    // 1. Seed default RBAC operators (admin, analyst, viewer)
    $operators = [
        ['username' => 'admin',   'email' => 'admin@shadowwatch.local',   'password' => 'ShadowAdmin!2026',   'role' => 'admin'],
        ['username' => 'analyst', 'email' => 'analyst@shadowwatch.local', 'password' => 'ShadowAnalyst!2026', 'role' => 'analyst'],
        ['username' => 'viewer',  'email' => 'viewer@shadowwatch.local',  'password' => 'ShadowViewer!2026',  'role' => 'viewer'],
    ];

    foreach ($operators as $op) {
        $exists = Database::fetchOne("SELECT id FROM admin_users WHERE username = :u", ['u' => $op['username']]);
        if (!$exists) {
            Database::execute(
                "INSERT INTO admin_users (username, email, password_hash, role) VALUES (:u, :e, :p, :r)",
                [
                    'u' => $op['username'],
                    'e' => $op['email'],
                    'p' => PasswordHasher::hash($op['password']),
                    'r' => $op['role'],
                ]
            );
            echo "  [user] Created {$op['role']}: {$op['username']} (password: {$op['password']})\n";
        }
    }

    // 2. Seed sample monitored application
    $sampleAppId = 'storefront_prod';
    $existingApp = Database::fetchOne("SELECT id FROM monitored_apps WHERE app_id = :id", ['id' => $sampleAppId]);
    if (!$existingApp) {
        Database::execute(
            "INSERT INTO monitored_apps (app_id, name, api_key, hmac_secret, rate_limit_rpm, status)
             VALUES (:app_id, :name, :api_key, :hmac_secret, 1200, 'active')",
            [
                'app_id' => $sampleAppId,
                'name' => 'Demo Storefront Web App',
                'api_key' => 'sw_live_demo_storefront_key_001',
                'hmac_secret' => 'sw_secret_demo_hmac_signing_key_9f8e7d6c5b4a',
            ]
        );
        echo "  [app] Created '{$sampleAppId}'\n";
    }

    // 3. Seed baseline detection rules covering ATO, Stuffing, Bot, Spam, Fraud
    $rules = [
        [
            'rule_id' => 'ATO_FAILED_LOGIN_BURST',
            'name' => 'Repeated Failed Login Attempts',
            'description' => 'Flags user accounts with >= 4 failed logins in 5 minutes.',
            'event_type' => 'login.failed',
            'condition_type' => 'failed_login_count',
            'conditions_config' => ['target' => 'user'],
            'threshold' => 4,
            'time_window_seconds' => 300,
            'severity' => 'high',
            'risk_score' => 35,
            'recommended_action' => 'flag_review',
        ],
        [
            'rule_id' => 'ATO_FAILED_THEN_SUCCESS',
            'name' => 'Account Takeover: Failures Followed By Success',
            'description' => 'Login succeeded after repeated recent failures on the same identity.',
            'event_type' => 'login.success',
            'condition_type' => 'failed_then_success',
            'conditions_config' => ['target' => 'user'],
            'threshold' => 3,
            'time_window_seconds' => 900,
            'severity' => 'critical',
            'risk_score' => 40,
            'recommended_action' => 'require_mfa',
        ],
        [
            'rule_id' => 'ATO_UNUSUAL_LOGIN_LOCATION',
            'name' => 'Account Takeover: New Login Location',
            'description' => 'Compares a successful login country/city with the most recent successful login in the configured lookback window.',
            'event_type' => 'login.success',
            'condition_type' => 'location_change',
            'conditions_config' => [],
            'threshold' => 1,
            'time_window_seconds' => 2592000,
            'severity' => 'high',
            'risk_score' => 30,
            'recommended_action' => 'require_mfa',
        ],
        [
            'rule_id' => 'ATO_NEW_DEVICE',
            'name' => 'Account Takeover: Device Change',
            'description' => 'Flags a login when its device identifier or fingerprint differs from the latest known device in the lookback window.',
            'event_type' => 'login.success',
            'condition_type' => 'device_change',
            'conditions_config' => [],
            'threshold' => 1,
            'time_window_seconds' => 2592000,
            'severity' => 'high',
            'risk_score' => 25,
            'recommended_action' => 'require_mfa',
        ],
        [
            'rule_id' => 'ATO_SESSION_FANOUT',
            'name' => 'Account Takeover: Multiple Recent Sessions',
            'description' => 'Flags a user with several distinct sessions within a short lookback window.',
            'event_type' => 'session.new',
            'condition_type' => 'session_velocity',
            'conditions_config' => [],
            'threshold' => 4,
            'time_window_seconds' => 900,
            'severity' => 'high',
            'risk_score' => 25,
            'recommended_action' => 'flag_review',
        ],
        [
            'rule_id' => 'STUFFING_MULTI_ACCOUNT_IP',
            'name' => 'Credential Stuffing From Single IP',
            'description' => 'Detects a single IP targeting >= 4 distinct user accounts with failed logins.',
            'event_type' => 'login.failed',
            'condition_type' => 'unique_user_count',
            'conditions_config' => ['group_by' => 'ip_address'],
            'threshold' => 4,
            'time_window_seconds' => 600,
            'severity' => 'critical',
            'risk_score' => 45,
            'recommended_action' => 'block_ip',
        ],
        [
            'rule_id' => 'BOT_SYNTHETIC_CLIENT',
            'name' => 'Bot Activity: Automated / Headless Agent',
            'description' => 'Flags headless, python, or curl automation clients hitting interactive endpoints.',
            'event_type' => '*',
            'condition_type' => 'ip_reputation',
            'conditions_config' => ['check_agent' => true],
            'threshold' => 1,
            'time_window_seconds' => 60,
            'severity' => 'medium',
            'risk_score' => 25,
            'recommended_action' => 'require_challenge',
        ],
        [
            'rule_id' => 'BOT_RAPID_VELOCITY',
            'name' => 'Bot Activity: High Request Velocity Burst',
            'description' => 'Detects >= 6 events from an identity in 10 seconds.',
            'event_type' => '*',
            'condition_type' => 'frequency',
            'conditions_config' => ['target' => 'user'],
            'threshold' => 6,
            'time_window_seconds' => 10,
            'severity' => 'high',
            'risk_score' => 30,
            'recommended_action' => 'require_challenge',
        ],
        [
            'rule_id' => 'BOT_REPETITIVE_REQUEST_PATTERN',
            'name' => 'Bot Activity: Repetitive Request Pattern',
            'description' => 'Counts repeated events of the same type and optional route from one user in a short window.',
            'event_type' => '*',
            'condition_type' => 'repetitive_behavior',
            'conditions_config' => ['route_field' => 'route'],
            'threshold' => 8,
            'time_window_seconds' => 60,
            'severity' => 'medium',
            'risk_score' => 20,
            'recommended_action' => 'require_challenge',
        ],
        [
            'rule_id' => 'SPAM_EXCESSIVE_LINKS',
            'name' => 'Content Spam: Excessive Hyperlinks',
            'description' => 'Comment or post submission contains >= 3 external links.',
            'event_type' => 'comment.submit',
            'condition_type' => 'custom_metadata',
            'conditions_config' => ['field' => 'link_count'],
            'threshold' => 3,
            'time_window_seconds' => 300,
            'severity' => 'medium',
            'risk_score' => 25,
            'recommended_action' => 'quarantine_content',
        ],
        [
            'rule_id' => 'SPAM_CONTENT_VELOCITY',
            'name' => 'Content Spam: High Posting Velocity',
            'description' => 'Identity submitted >= 4 comments within 2 minutes.',
            'event_type' => 'comment.submit',
            'condition_type' => 'event_count',
            'conditions_config' => ['target' => 'user'],
            'threshold' => 4,
            'time_window_seconds' => 120,
            'severity' => 'high',
            'risk_score' => 30,
            'recommended_action' => 'flag_review',
        ],
        [
            'rule_id' => 'SPAM_DUPLICATE_CONTENT',
            'name' => 'Content Spam: Repeated Submission',
            'description' => 'Detects repeated content or content_hash values from the same user within the lookback window.',
            'event_type' => '*.submit',
            'condition_type' => 'duplicate_content',
            'conditions_config' => ['field' => 'content_hash'],
            'threshold' => 2,
            'time_window_seconds' => 3600,
            'severity' => 'high',
            'risk_score' => 30,
            'recommended_action' => 'quarantine_content',
        ],
        [
            'rule_id' => 'ABUSE_SENSITIVE_ACTION_AFTER_PASSWORD_CHANGE',
            'name' => 'Account Abuse: Sensitive Action After Credential Change',
            'description' => 'Flags a payment attempt shortly after a password change; this sequence is a review signal, not proof of abuse.',
            'event_type' => 'payment.attempt',
            'condition_type' => 'event_sequence',
            'conditions_config' => ['prior_event_type' => 'password.change'],
            'threshold' => 1,
            'time_window_seconds' => 1800,
            'severity' => 'high',
            'risk_score' => 30,
            'recommended_action' => 'flag_review',
        ],
        [
            'rule_id' => 'FRAUD_PAYMENT_DECLINE_SPIKE',
            'name' => 'Card Testing / Payment Failure Spike',
            'description' => 'Detects >= 3 payment failures in 15 minutes.',
            'event_type' => 'payment.failed',
            'condition_type' => 'event_count',
            'conditions_config' => ['target' => 'user'],
            'threshold' => 3,
            'time_window_seconds' => 900,
            'severity' => 'critical',
            'risk_score' => 40,
            'recommended_action' => 'suspend_user',
        ],
    ];

    foreach ($rules as $rule) {
        $exists = Database::fetchOne("SELECT id FROM security_rules WHERE rule_id = :id", ['id' => $rule['rule_id']]);
        if (!$exists) {
            Database::execute(
                "INSERT INTO security_rules (
                    rule_id, name, description, event_type, condition_type,
                    conditions_config, threshold, time_window_seconds, severity,
                    risk_score, recommended_action, is_enabled
                ) VALUES (
                    :rule_id, :name, :description, :event_type, :condition_type,
                    :conditions_config, :threshold, :time_window_seconds, :severity,
                    :risk_score, :recommended_action, TRUE
                )",
                [
                    'rule_id' => $rule['rule_id'],
                    'name' => $rule['name'],
                    'description' => $rule['description'],
                    'event_type' => $rule['event_type'],
                    'condition_type' => $rule['condition_type'],
                    'conditions_config' => json_encode($rule['conditions_config']),
                    'threshold' => $rule['threshold'],
                    'time_window_seconds' => $rule['time_window_seconds'],
                    'severity' => $rule['severity'],
                    'risk_score' => $rule['risk_score'],
                    'recommended_action' => $rule['recommended_action'],
                ]
            );
            echo "  [rule] Seeded {$rule['rule_id']}\n";
        }
    }

    // 4. Seed realistic baseline telemetry through IngestionService if database has < 5 events
    $existingCount = (int)Database::fetchColumn("SELECT COUNT(*) FROM security_events");
    if ($existingCount < 5) {
        $now = time();
        $demoEvents = [
            // Normal activity
            ['evt_seed_01', 'user_alice', 'login.success', '192.0.2.10', 'Mozilla/5.0 Chrome/128', 'United States', 'Ashburn', $now - 7200, []],
            ['evt_seed_02', 'user_bob', 'login.success', '192.0.2.22', 'Mozilla/5.0 Safari/17', 'Canada', 'Toronto', $now - 5400, []],

            // Account Takeover sequence (failed logins followed by success)
            ['evt_seed_03', 'user_elena', 'login.failed', '198.51.100.44', 'Mozilla/5.0 Firefox/129', 'Germany', 'Berlin', $now - 240, ['reason' => 'invalid_password']],
            ['evt_seed_04', 'user_elena', 'login.failed', '198.51.100.44', 'Mozilla/5.0 Firefox/129', 'Germany', 'Berlin', $now - 210, ['reason' => 'invalid_password']],
            ['evt_seed_05', 'user_elena', 'login.failed', '198.51.100.44', 'Mozilla/5.0 Firefox/129', 'Germany', 'Berlin', $now - 180, ['reason' => 'invalid_password']],
            ['evt_seed_06', 'user_elena', 'login.failed', '198.51.100.44', 'Mozilla/5.0 Firefox/129', 'Germany', 'Berlin', $now - 150, ['reason' => 'invalid_password']],
            ['evt_seed_07', 'user_elena', 'login.success', '198.51.100.44', 'Mozilla/5.0 Firefox/129', 'Germany', 'Berlin', $now - 120, ['mfa' => 'bypassed']],

            // Credential Stuffing from single IP
            ['evt_seed_08', 'user_acct_1', 'login.failed', '203.0.113.88', 'Mozilla/5.0', 'Unknown', 'Unknown', $now - 100, ['reason' => 'bad_creds']],
            ['evt_seed_09', 'user_acct_2', 'login.failed', '203.0.113.88', 'Mozilla/5.0', 'Unknown', 'Unknown', $now - 95, ['reason' => 'bad_creds']],
            ['evt_seed_10', 'user_acct_3', 'login.failed', '203.0.113.88', 'Mozilla/5.0', 'Unknown', 'Unknown', $now - 90, ['reason' => 'bad_creds']],
            ['evt_seed_11', 'user_acct_4', 'login.failed', '203.0.113.88', 'Mozilla/5.0', 'Unknown', 'Unknown', $now - 85, ['reason' => 'bad_creds']],

            // Bot Activity (headless/python scraper burst)
            ['evt_seed_12', 'bot_scraper_09', 'page.scrape', '185.220.101.5', 'python-requests/2.31', 'Germany', 'Frankfurt', $now - 60, ['path' => '/pricing']],
            ['evt_seed_13', 'bot_scraper_09', 'page.scrape', '185.220.101.5', 'python-requests/2.31', 'Germany', 'Frankfurt', $now - 58, ['path' => '/catalog']],

            // Content Spam (excessive links + burst)
            ['evt_seed_14', 'spammer_k9', 'comment.submit', '45.33.19.12', 'Mozilla/5.0 Chrome/127', 'United States', 'Fremont', $now - 45, ['link_count' => 6]],
            ['evt_seed_15', 'spammer_k9', 'comment.submit', '45.33.19.12', 'Mozilla/5.0 Chrome/127', 'United States', 'Fremont', $now - 40, ['link_count' => 4]],
        ];

        foreach ($demoEvents as [$eid, $uid, $etype, $ip, $ua, $country, $city, $ts, $meta]) {
            IngestionService::ingestSingle([
                'event_id' => $eid,
                'app_id' => $sampleAppId,
                'user_id' => $uid,
                'session_id' => 'sess_' . $uid,
                'event_type' => $etype,
                'ip_address' => $ip,
                'user_agent' => $ua,
                'geo_country' => $country,
                'geo_city' => $city,
                'timestamp' => gmdate('c', $ts),
                'metadata' => $meta,
            ], $sampleAppId, true);
        }
        echo "  [telemetry] Ingested " . count($demoEvents) . " baseline security events through EventPipeline\n";
    }

    echo "Seeding complete.\n";
} catch (Throwable $e) {
    fwrite(STDERR, "Seeding error: " . $e->getMessage() . "\n");
    exit(1);
}
