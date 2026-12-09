<?php
declare(strict_types=1);

namespace ShadowWatch\Services;

use ShadowWatch\Core\Database;
use ShadowWatch\Models\MonitoredUser;
use ShadowWatch\Models\SecurityEvent;
use ShadowWatch\Models\ThreatAlert;
use Throwable;

/**
 * Orchestrates transactional event processing:
 * Activity update -> Rule evaluation -> Risk scoring -> Alerts -> Explicit response policies.
 */
final class EventPipeline
{
    public static function process(array $event): array
    {
        return Database::transaction(static function () use ($event): array {
            $userId = (string)$event['user_id'];

            MonitoredUser::recordActivity($userId, $event);
            $ruleMatches = RuleEvaluator::evaluate($event);
            $risk = RiskScoringService::score($userId, $ruleMatches, (string)$event['event_id']);

            $triggeredIds = [];
            foreach ($ruleMatches as $match) {
                $rule = $match['rule'];
                $triggeredIds[] = $rule['rule_id'];

                ThreatAlert::create([
                    'rule_id' => $rule['rule_id'],
                    'rule_name' => $rule['name'],
                    'threat_category' => self::inferCategory((string)$rule['rule_id'], (string)$rule['condition_type']),
                    'severity' => $rule['severity'],
                    'app_id' => $event['app_id'],
                    'user_id' => $userId,
                    'ip_address' => $event['ip_address'],
                    'event_id' => $event['event_id'],
                    'risk_score' => $risk['final_score'],
                    'description' => $rule['description'] !== '' ? $rule['description'] : "Rule {$rule['name']} triggered.",
                    'evidence' => $match['evidence'],
                ]);
            }

            $responses = AutomatedResponseService::apply($event, $risk);

            SecurityEvent::markProcessed((int)$event['id'], $risk['added_points'], $triggeredIds);

            return [
                'event_id' => $event['event_id'],
                'status' => 'processed',
                'rules_triggered' => $triggeredIds,
                'automated_responses' => $responses,
                'risk' => $risk,
            ];
        });
    }

    public static function processPendingBatch(int $batchSize = 50): int
    {
        return Database::transaction(static function () use ($batchSize): int {
            $pending = SecurityEvent::fetchPendingForUpdate($batchSize);
            $count = 0;

            foreach ($pending as $event) {
                try {
                    self::process($event);
                    $count++;
                } catch (Throwable $e) {
                    Database::execute(
                        "UPDATE security_events SET processing_status = 'failed' WHERE id = :id",
                        ['id' => $event['id']]
                    );
                    error_log("EventPipeline error for {$event['event_id']}: " . $e->getMessage());
                }
            }

            return $count;
        });
    }

    private static function inferCategory(string $ruleId, string $conditionType): string
    {
        $upper = strtoupper($ruleId);
        return match (true) {
            str_starts_with($upper, 'ATO_') => 'account_takeover',
            str_starts_with($upper, 'STUFFING_') || $conditionType === 'unique_user_count' => 'credential_stuffing',
            str_starts_with($upper, 'BOT_') || $conditionType === 'frequency' => 'bot_activity',
            str_starts_with($upper, 'SPAM_') => 'content_spam',
            str_starts_with($upper, 'FRAUD_') => 'fraud_signals',
            default => 'security_anomaly',
        };
    }
}
