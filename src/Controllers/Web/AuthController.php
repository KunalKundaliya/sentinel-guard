<?php
declare(strict_types=1);

namespace ShadowWatch\Controllers\Web;

use ShadowWatch\Auth\PasswordHasher;
use ShadowWatch\Auth\Rbac;
use ShadowWatch\Auth\SessionManager;
use ShadowWatch\Core\Request;
use ShadowWatch\Core\Response;
use ShadowWatch\Core\View;
use ShadowWatch\Models\AdminUser;
use ShadowWatch\Models\AuditLog;

final class AuthController
{
    public function showLogin(Request $request): Response
    {
        if (SessionManager::user() !== null) {
            return Response::redirect('/dashboard');
        }

        return Response::html(View::render('auth/login', [
            'title' => 'Sign In — SHADOWWATCH',
            'csrfToken' => SessionManager::csrfToken(),
            'error' => null,
        ], null));
    }

    public function login(Request $request): Response
    {
        $csrf = $request->header('x-csrf-token') ?? $request->input('_csrf');
        if (!SessionManager::verifyCsrf(is_string($csrf) ? $csrf : null)) {
            if ($request->expectsJson()) {
                return Response::error('Invalid CSRF token.', 403, 'CSRF_INVALID');
            }
            return Response::html(View::render('auth/login', [
                'title' => 'Sign In — SHADOWWATCH',
                'csrfToken' => SessionManager::csrfToken(),
                'error' => 'Security token expired. Please try again.',
            ], null), 403);
        }

        $identifier = trim((string)($request->input('username') ?? ''));
        $password = (string)($request->input('password') ?? '');

        $user = $identifier !== '' ? AdminUser::findByUsernameOrEmail($identifier) : null;
        if ($user === null || !PasswordHasher::verify($password, (string)$user['password_hash'])) {
            AuditLog::record('auth.login_failed', $identifier !== '' ? $identifier : 'unknown', null, $request->ip());

            if ($request->expectsJson()) {
                return Response::error('Invalid username or password.', 401, 'INVALID_CREDENTIALS');
            }

            return Response::html(View::render('auth/login', [
                'title' => 'Sign In — SHADOWWATCH',
                'csrfToken' => SessionManager::csrfToken(),
                'error' => 'Invalid credentials or inactive operator account.',
            ], null), 401);
        }

        AdminUser::touchLastLogin((int)$user['id']);
        SessionManager::login($user);
        AuditLog::record('auth.login_success', (string)$user['username'], null, $request->ip(), ['role' => $user['role']]);

        if ($request->expectsJson()) {
            return Response::success([
                'username' => $user['username'],
                'role' => $user['role'],
                'permissions' => Rbac::permissionsFor((string)$user['role']),
                'csrf_token' => SessionManager::csrfToken(),
            ]);
        }

        return Response::redirect('/dashboard');
    }

    public function logout(Request $request): Response
    {
        $user = SessionManager::user();
        if ($user !== null) {
            AuditLog::record('auth.logout', (string)$user['username'], null, $request->ip());
        }
        SessionManager::logout();

        if ($request->expectsJson()) {
            return Response::success(['logged_out' => true]);
        }
        return Response::redirect('/login');
    }

    public function me(Request $request): Response
    {
        $user = $request->getAttribute('auth_user');
        return Response::success([
            'user' => $user,
            'permissions' => Rbac::permissionsFor((string)($user['role'] ?? 'viewer')),
            'csrf_token' => SessionManager::csrfToken(),
        ]);
    }
}
