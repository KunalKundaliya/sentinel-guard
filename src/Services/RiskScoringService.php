<?php
declare(strict_types=1);

namespace ShadowWatch\Services;

use ShadowWatch\Core\Config;
use ShadowWatch\Models\MonitoredUser;

/**
 * Bounded 0-100 risk scoring service with half-life time decay and human-readable explanations.
 */
final class RiskScoringService
{
    public static function score(string $userId, array $ruleMatches, ?string $eventId = null): array
    {
        $profile = MonitoredUser::findOrCreate($userId);
        $prevScore = (int)($profile['current_risk_score'] ?? 0);
        $decayed = self::applyDecay($prevScore, $profile['last_score_update'] ?? null);

        $added = 0;
        $signals = [];
        $reasons = [];

        foreach ($ruleMatches as $match) {
            $pts = (int)$match['risk_score'];
            $added += $pts;
            $reasons[] = $match['rule']['name'];
            $signals[] = [
                'rule_id' => $match['rule']['rule_id'],
                'name' => $match['rule']['name'],
                'points' => $pts,
                'evidence' => $match['evidence'],
            ];
        }

        if ($decayed > 50 && $added > 0) {
            $added = (int)round($added * 0.85);
        }

        $maxScore = (int)Config::get('app.risk.max_score', 100);
        $finalScore = max(0, min($maxScore, $decayed + $added));
        $classification = self::classify($finalScore);

        $explanation = empty($reasons)
            ? ($finalScore === 0 ? 'Normal baseline activity.' : "Decayed score {$finalScore}: monitoring active.")
            : "Risk score {$finalScore}: " . implode(', ', array_unique($reasons)) . '.';

        if ($finalScore !== $prevScore || !empty($signals)) {
            MonitoredUser::updateRisk($userId, $finalScore, $classification, $explanation, $signals, $eventId);
        }

        return [
            'previous_score' => $prevScore,
            'decayed_score' => $decayed,
            'added_points' => $added,
            'final_score' => $finalScore,
            'classification' => $classification,
            'explanation' => $explanation,
            'signals' => $signals,
        ];
    }

    public static function applyDecay(int $score, ?string $lastUpdate): int
    {
        if ($score <= 0 || $lastUpdate === null || $lastUpdate === '') {
            return 0;
        }

        $ts = strtotime($lastUpdate);
        if ($ts === false) {
            return $score;
        }

        $hours = (time() - $ts) / 3600;
        if ($hours < 1.0) {
            return $score;
        }

        $halfLife = max(1, (int)Config::get('app.risk.decay_half_life_hours', 24));
        return (int)round($score * pow(0.5, $hours / $halfLife));
    }

    public static function classify(int $score): string
    {
        return match (true) {
            $score >= 75 => 'critical',
            $score >= 50 => 'high',
            $score >= 25 => 'moderate',
            default => 'low',
        };
    }
}
