<?php
declare(strict_types=1);

namespace ShadowWatch\Middleware;

use ShadowWatch\Auth\SessionManager;
use ShadowWatch\Core\Request;
use ShadowWatch\Core\Response;

/**
 * Ensures an operator is authenticated via session for dashboard and internal management routes.
 */
final class SessionAuthMiddleware implements MiddlewareInterface
{
    public function handle(Request $request, callable $next): Response
    {
        $user = SessionManager::user();
        if ($user === null) {
            if ($request->expectsJson()) {
                return Response::error('Authentication required.', 401, 'UNAUTHENTICATED');
            }
            return Response::redirect('/login');
        }

        // Enforce CSRF check on state-changing authenticated web/internal API calls
        if (in_array($request->method(), ['POST', 'PUT', 'PATCH', 'DELETE'], true)) {
            $csrfToken = $request->header('x-csrf-token') ?? $request->input('_csrf');
            if (!SessionManager::verifyCsrf(is_string($csrfToken) ? $csrfToken : null)) {
                if ($request->expectsJson()) {
                    return Response::error('Invalid or missing CSRF token.', 403, 'CSRF_INVALID');
                }
                return Response::html('<h1>403 Forbidden</h1><p>Invalid CSRF token.</p>', 403);
            }
        }

        $request->setAttribute('auth_user', $user);
        return $next($request);
    }
}
