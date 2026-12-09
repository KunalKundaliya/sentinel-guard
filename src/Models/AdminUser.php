<?php
declare(strict_types=1);

namespace ShadowWatch\Models;

use ShadowWatch\Core\Database;

final class AdminUser
{
    public static function findByUsernameOrEmail(string $identifier): ?array
    {
        return Database::fetchOne(
            "SELECT * FROM admin_users WHERE (username = :id OR email = :id) AND is_active = TRUE LIMIT 1",
            ['id' => $identifier]
        );
    }

    public static function findById(int $id): ?array
    {
        return Database::fetchOne(
            "SELECT id, username, email, role, is_active, last_login_at, created_at FROM admin_users WHERE id = :id LIMIT 1",
            ['id' => $id]
        );
    }

    public static function touchLastLogin(int $id): void
    {
        Database::execute(
            "UPDATE admin_users SET last_login_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP WHERE id = :id",
            ['id' => $id]
        );
    }

    public static function all(): array
    {
        return Database::fetchAll(
            "SELECT id, username, email, role, is_active, last_login_at, created_at FROM admin_users ORDER BY id ASC"
        );
    }
}
