<?php
declare(strict_types=1);

namespace ShadowWatch\Controllers\Web;

use ShadowWatch\Auth\Rbac;
use ShadowWatch\Auth\SessionManager;
use ShadowWatch\Core\Request;
use ShadowWatch\Core\Response;
use ShadowWatch\Core\View;
use ShadowWatch\Services\DashboardAnalyticsService;
use ShadowWatch\Services\SsePublisher;

final class DashboardController
{
    public function index(Request $request): Response
    {
        $user = $request->getAttribute('auth_user');
        $role = (string)($user['role'] ?? 'viewer');

        return Response::html(View::render('dashboard/index', [
            'title' => 'Command Center — SHADOWWATCH',
            'user' => $user,
            'permissions' => Rbac::permissionsFor($role),
            'csrfToken' => SessionManager::csrfToken(),
            'snapshot' => SsePublisher::getSnapshot(),
            'metrics' => DashboardAnalyticsService::getMetrics('24h'),
        ]));
    }
}
