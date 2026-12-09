<?php
declare(strict_types=1);

namespace ShadowWatch\Middleware;

use Closure;
use ShadowWatch\Auth\Rbac;
use ShadowWatch\Core\Request;
use ShadowWatch\Core\Response;

/**
 * Role-Based Access Control middleware enforcing fine-grained RBAC permissions.
 */
final class RoleMiddleware implements MiddlewareInterface
{
    private string $permission;

    public function __construct(string $permission = 'dashboard.view')
    {
        $this->permission = $permission;
    }

    public static function require(string $permission): Closure
    {
        return static function (Request $request, callable $next) use ($permission): Response {
            return (new self($permission))->handle($request, $next);
        };
    }

    public function handle(Request $request, callable $next): Response
    {
        $user = $request->getAttribute('auth_user');
        if (!is_array($user) || empty($user['role'])) {
            return $request->expectsJson()
                ? Response::error('Authentication required.', 401, 'UNAUTHENTICATED')
                : Response::redirect('/login');
        }

        $role = (string)$user['role'];
        if (!Rbac::allows($role, $this->permission)) {
            if ($request->expectsJson()) {
                return Response::error(
                    "Forbidden: role '{$role}' lacks permission '{$this->permission}'.",
                    403,
                    'FORBIDDEN'
                );
            }
            return Response::html('<h1>403 Forbidden</h1><p>Insufficient role permissions.</p>', 403);
        }

        return $next($request);
    }
}
