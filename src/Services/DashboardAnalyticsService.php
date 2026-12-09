<?php
declare(strict_types=1);

namespace ShadowWatch\Services;

use ShadowWatch\Core\Database;

/**
 * Computes real-time PostgreSQL analytics across all 10 SHADOWWATCH command-center sections
 * with full date-range filtering.
 */
final class DashboardAnalyticsService
{
    public static function resolveDateWindow(?string $range, ?string $from = null, ?string $to = null): array
    {
        $nowTs = time();
        $endTs = $nowTs;

        if ($from !== null && $from !== '' && strtotime($from) !== false) {
            $startTs = strtotime($from);
            if ($to !== null && $to !== '' && strtotime($to) !== false) {
                $endTs = strtotime($to . (strlen($to) === 10 ? ' 23:59:59' : ''));
            }
            $spanHours = max(1, (int)ceil(($endTs - $startTs) / 3600));
            return [
                'range' => 'custom',
                'from' => gmdate('Y-m-d H:i:sP', $startTs),
                'to' => gmdate('Y-m-d H:i:sP', $endTs),
                'granularity' => $spanHours <= 48 ? 'hour' : 'day',
            ];
        }

        $range = $range ?? '24h';
        $seconds = match ($range) {
            '1h' => 3600,
            '7d' => 7 * 86400,
            '30d' => 30 * 86400,
            'all' => 3650 * 86400,
            default => 86400,
        };

        $startTs = $nowTs - $seconds;
        return [
            'range' => $range,
            'from' => gmdate('Y-m-d H:i:sP', $startTs),
            'to' => gmdate('Y-m-d H:i:sP', $endTs),
            'granularity' => in_array($range, ['1h', '24h'], true) ? 'hour' : 'day',
        ];
    }

    public static function getMetrics(?string $range = '24h', ?string $from = null, ?string $to = null): array
    {
        $window = self::resolveDateWindow($range, $from, $to);
        $params = ['from_ts' => $window['from'], 'to_ts' => $window['to']];

        // 1-8. Core Counters (Live from PostgreSQL)
        $totalEvents = (int)Database::fetchColumn(
            "SELECT COUNT(*) FROM security_events WHERE event_timestamp BETWEEN :from_ts AND :to_ts",
            $params
        );

        $activeThreats = (int)Database::fetchColumn(
            "SELECT COUNT(*) FROM threat_alerts WHERE status IN ('open', 'acknowledged') AND created_at BETWEEN :from_ts AND :to_ts",
            $params
        );

        $highRiskUsersCount = (int)Database::fetchColumn(
            "SELECT COUNT(*) FROM monitored_users WHERE current_risk_score >= 50"
        );

        $suspiciousLoginsCount = (int)Database::fetchColumn(
            "SELECT COUNT(*) FROM security_events WHERE event_type = 'login.failed' AND event_timestamp BETWEEN :from_ts AND :to_ts",
            $params
        );

        $atoAlertsCount = (int)Database::fetchColumn(
            "SELECT COUNT(*) FROM threat_alerts WHERE threat_category = 'account_takeover' AND created_at BETWEEN :from_ts AND :to_ts",
            $params
        );

        $botActivityCount = (int)Database::fetchColumn(
            "SELECT COUNT(*) FROM threat_alerts WHERE threat_category = 'bot_activity' AND created_at BETWEEN :from_ts AND :to_ts",
            $params
        );

        $contentSpamCount = (int)Database::fetchColumn(
            "SELECT COUNT(*) FROM threat_alerts WHERE threat_category = 'content_spam' AND created_at BETWEEN :from_ts AND :to_ts",
            $params
        );

        $activeRulesCount = (int)Database::fetchColumn(
            "SELECT COUNT(*) FROM security_rules WHERE is_enabled = TRUE"
        );

        // 10a. Risk Distribution across Monitored Users
        $riskDistRows = Database::fetchAll(
            "SELECT risk_classification, COUNT(*) AS cnt FROM monitored_users GROUP BY risk_classification"
        );
        $riskDistribution = ['low' => 0, 'moderate' => 0, 'high' => 0, 'critical' => 0];
        foreach ($riskDistRows as $row) {
            $riskDistribution[$row['risk_classification']] = (int)$row['cnt'];
        }

        // 10b. Severity Breakdown across Threat Alerts
        $sevRows = Database::fetchAll(
            "SELECT severity, COUNT(*) AS cnt FROM threat_alerts WHERE created_at BETWEEN :from_ts AND :to_ts GROUP BY severity",
            $params
        );
        $severityBreakdown = ['critical' => 0, 'high' => 0, 'medium' => 0, 'low' => 0];
        foreach ($sevRows as $row) {
            $severityBreakdown[$row['severity']] = (int)$row['cnt'];
        }

        // 10c. Category Breakdown
        $catRows = Database::fetchAll(
            "SELECT threat_category, COUNT(*) AS cnt FROM threat_alerts WHERE created_at BETWEEN :from_ts AND :to_ts GROUP BY threat_category",
            $params
        );
        $categoryBreakdown = [
            'account_takeover' => 0,
            'credential_stuffing' => 0,
            'bot_activity' => 0,
            'content_spam' => 0,
            'fraud_signals' => 0,
        ];
        foreach ($catRows as $row) {
            $categoryBreakdown[$row['threat_category']] = (int)$row['cnt'];
        }

        // 10d. Time-series timeline buckets
        $unit = $window['granularity'] === 'hour' ? 'hour' : 'day';
        $timelineRows = Database::fetchAll(
            "SELECT date_trunc('{$unit}', event_timestamp) AS bucket,
                    COUNT(*) AS total_events,
                    COUNT(*) FILTER (WHERE event_type = 'login.failed') AS failed_logins,
                    COUNT(*) FILTER (WHERE risk_delta > 0) AS risky_events
             FROM security_events
             WHERE event_timestamp BETWEEN :from_ts AND :to_ts
             GROUP BY bucket
             ORDER BY bucket ASC",
            $params
        );

        // Specialized Section Lists
        $highRiskUsers = Database::fetchAll(
            "SELECT user_id, account_status, current_risk_score, risk_classification, total_events, failed_login_count, risk_explanation, unique_ips, last_seen
             FROM monitored_users
             WHERE current_risk_score >= 25
             ORDER BY current_risk_score DESC, last_seen DESC
             LIMIT 12"
        );
        foreach ($highRiskUsers as &$u) {
            if (is_string($u['unique_ips'])) {
                $u['unique_ips'] = json_decode($u['unique_ips'], true) ?: [];
            }
        }

        $suspiciousLogins = Database::fetchAll(
            "SELECT event_id, user_id, ip_address, geo_country, user_agent, risk_delta, event_timestamp
             FROM security_events
             WHERE event_type = 'login.failed' AND event_timestamp BETWEEN :from_ts AND :to_ts
             ORDER BY event_timestamp DESC
             LIMIT 10",
            $params
        );

        $atoAlerts = self::alertsByCategory('account_takeover', $params, 8);
        $botAlerts = self::alertsByCategory('bot_activity', $params, 8);
        $spamAlerts = self::alertsByCategory('content_spam', $params, 8);

        return [
            'window' => $window,
            'counters' => [
                'total_events' => $totalEvents,
                'active_threats' => $activeThreats,
                'high_risk_users' => $highRiskUsersCount,
                'suspicious_logins' => $suspiciousLoginsCount,
                'ato_alerts' => $atoAlertsCount,
                'bot_activity' => $botActivityCount,
                'content_spam' => $contentSpamCount,
                'active_rules' => $activeRulesCount,
            ],
            'risk_distribution' => $riskDistribution,
            'severity_breakdown' => $severityBreakdown,
            'category_breakdown' => $categoryBreakdown,
            'timeline' => $timelineRows,
            'high_risk_users' => $highRiskUsers,
            'suspicious_logins' => $suspiciousLogins,
            'ato_alerts' => $atoAlerts,
            'bot_alerts' => $botAlerts,
            'spam_alerts' => $spamAlerts,
        ];
    }

    private static function alertsByCategory(string $category, array $params, int $limit): array
    {
        $rows = Database::fetchAll(
            "SELECT alert_id, rule_id, rule_name, severity, user_id, ip_address, risk_score, description, status, created_at
             FROM threat_alerts
             WHERE threat_category = :cat AND created_at BETWEEN :from_ts AND :to_ts
             ORDER BY id DESC
             LIMIT :lim",
            array_merge($params, ['cat' => $category, 'lim' => $limit])
        );
        return $rows;
    }
}
