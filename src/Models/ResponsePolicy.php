<?php
declare(strict_types=1);

namespace ShadowWatch\Models;

use ShadowWatch\Core\Database;

final class ResponsePolicy
{
    public static function all(): array
    {
        return Database::fetchAll(
            "SELECT * FROM response_policies ORDER BY is_enabled DESC, minimum_risk_score DESC, id ASC"
        );
    }

    public static function enabledForScore(int $score): array
    {
        return Database::fetchAll(
            "SELECT * FROM response_policies
             WHERE is_enabled = TRUE AND minimum_risk_score <= :score
             ORDER BY (scope_category = '*') ASC, (response_action = 'suspend') DESC, minimum_risk_score DESC, updated_at DESC, id DESC",
            ['score' => $score]
        );
    }

    public static function create(array $data, string $actor): string
    {
        $policyId = 'POL_' . strtoupper(bin2hex(random_bytes(5)));
        Database::execute(
            "INSERT INTO response_policies (
                policy_id, name, description, minimum_risk_score, scope_category,
                response_action, allow_auto_suspend, is_enabled, created_by, updated_by
             ) VALUES (
                     :policy_id, :name, :description, :minimum_risk_score, :scope_category,
                     :response_action, :allow_auto_suspend, :is_enabled, :created_by, :updated_by
             )",
                self::parameters($policyId, $data, $actor, true)
        );
        return $policyId;
    }

    public static function update(string $policyId, array $data, string $actor): bool
    {
        return Database::execute(
            "UPDATE response_policies
             SET name = :name,
                 description = :description,
                 minimum_risk_score = :minimum_risk_score,
                 scope_category = :scope_category,
                 response_action = :response_action,
                 allow_auto_suspend = :allow_auto_suspend,
                 is_enabled = :is_enabled,
                 updated_by = :updated_by,
                 updated_at = CURRENT_TIMESTAMP
             WHERE policy_id = :policy_id",
            self::parameters($policyId, $data, $actor, false)
        ) > 0;
    }

    public static function find(string $policyId): ?array
    {
        return Database::fetchOne(
            "SELECT * FROM response_policies WHERE policy_id = :policy_id LIMIT 1",
            ['policy_id' => $policyId]
        );
    }

    private static function parameters(string $policyId, array $data, string $actor, bool $isCreate): array
    {
        $parameters = [
            'policy_id' => $policyId,
            'name' => trim((string)$data['name']),
            'description' => trim((string)($data['description'] ?? '')),
            'minimum_risk_score' => (int)$data['minimum_risk_score'],
            'scope_category' => (string)($data['scope_category'] ?? '*'),
            'response_action' => (string)$data['response_action'],
            'allow_auto_suspend' => !empty($data['allow_auto_suspend']) ? 'true' : 'false',
            'is_enabled' => !empty($data['is_enabled']) ? 'true' : 'false',
            'updated_by' => $actor,
        ];
        if ($isCreate) {
            $parameters['created_by'] = $actor;
        }
        return $parameters;
    }
}
