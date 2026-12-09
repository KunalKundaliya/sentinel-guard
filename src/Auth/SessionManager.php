<?php
declare(strict_types=1);

namespace ShadowWatch\Auth;

use ShadowWatch\Core\Config;

/**
 * Hardened PHP session & CSRF token manager for dashboard operators.
 */
final class SessionManager
{
    public static function start(): void
    {
        if (PHP_SAPI === 'cli' || session_status() === PHP_SESSION_ACTIVE) {
            return;
        }

        $name = (string)Config::get('app.session.name', 'shadowwatch_session');
        $lifetime = (int)Config::get('app.session.lifetime', 3600);
        $secure = (bool)Config::get('app.session.secure', false);

        session_name($name);
        session_set_cookie_params([
            'lifetime' => $lifetime,
            'path' => '/',
            'domain' => '',
            'secure' => $secure,
            'httponly' => true,
            'samesite' => 'Lax',
        ]);

        ini_set('session.use_strict_mode', '1');
        ini_set('session.use_only_cookies', '1');
        session_start();
    }

    public static function login(array $user): void
    {
        self::start();
        if (PHP_SAPI !== 'cli') {
            session_regenerate_id(true);
        }

        $_SESSION['sw_auth'] = [
            'id' => (int)$user['id'],
            'username' => $user['username'],
            'email' => $user['email'],
            'role' => $user['role'],
            'logged_in_at' => time(),
        ];

        self::rotateCsrfToken();
    }

    public static function logout(): void
    {
        self::start();
        $_SESSION = [];

        if (PHP_SAPI !== 'cli' && ini_get('session.use_cookies')) {
            $params = session_get_cookie_params();
            setcookie(
                session_name(),
                '',
                time() - 42000,
                $params['path'],
                $params['domain'],
                (bool)$params['secure'],
                (bool)$params['httponly']
            );
        }

        if (PHP_SAPI !== 'cli' && session_status() === PHP_SESSION_ACTIVE) {
            session_destroy();
        }
    }

    public static function user(): ?array
    {
        self::start();
        $auth = $_SESSION['sw_auth'] ?? null;
        if (!is_array($auth) || empty($auth['id'])) {
            return null;
        }

        $lifetime = (int)Config::get('app.session.lifetime', 3600);
        if ((time() - (int)($auth['logged_in_at'] ?? 0)) > $lifetime) {
            self::logout();
            return null;
        }

        return $auth;
    }

    public static function csrfToken(): string
    {
        self::start();
        if (empty($_SESSION['sw_csrf'])) {
            $_SESSION['sw_csrf'] = bin2hex(random_bytes(32));
        }
        return (string)$_SESSION['sw_csrf'];
    }

    public static function rotateCsrfToken(): string
    {
        self::start();
        $_SESSION['sw_csrf'] = bin2hex(random_bytes(32));
        return (string)$_SESSION['sw_csrf'];
    }

    public static function verifyCsrf(?string $token): bool
    {
        self::start();
        $expected = $_SESSION['sw_csrf'] ?? '';
        if ($expected === '' || $token === null || $token === '') {
            return false;
        }
        return hash_equals((string)$expected, $token);
    }
}
