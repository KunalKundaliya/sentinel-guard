<?php
declare(strict_types=1);

namespace ShadowWatch\Auth;

/**
 * Role-Based Access Control (RBAC) permission matrix.
 */
final class Rbac
{
    public const ROLE_VIEWER = 'viewer';
    public const ROLE_ANALYST = 'analyst';
    public const ROLE_ADMIN = 'admin';

    /** @var array<string, list<string>> */
    private const PERMISSIONS = [
        self::ROLE_VIEWER => [
            'dashboard.view',
            'events.read',
            'alerts.read',
            'rules.read',
            'users.read',
            'stream.connect',
        ],
        self::ROLE_ANALYST => [
            'dashboard.view',
            'events.read',
            'alerts.read',
            'alerts.triage',
            'rules.read',
            'rules.simulate',
            'users.read',
            'users.moderate',
            'audit.read',
            'stream.connect',
        ],
        self::ROLE_ADMIN => [
            'dashboard.view',
            'events.read',
            'alerts.read',
            'alerts.triage',
            'rules.read',
            'rules.simulate',
            'rules.write',
            'users.read',
            'users.moderate',
            'apps.manage',
            'operators.manage',
            'audit.read',
            'system.configure',
            'stream.connect',
        ],
    ];

    public static function permissionsFor(string $role): array
    {
        return self::PERMISSIONS[strtolower($role)] ?? [];
    }

    public static function allows(string $role, string $permission): bool
    {
        return in_array($permission, self::permissionsFor($role), true);
    }

    public static function isValidRole(string $role): bool
    {
        return array_key_exists(strtolower($role), self::PERMISSIONS);
    }
}
