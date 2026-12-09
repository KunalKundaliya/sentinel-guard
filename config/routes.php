<?php
declare(strict_types=1);

use ShadowWatch\Auth\SessionManager;
use ShadowWatch\Controllers\Api\AlertController;
use ShadowWatch\Controllers\Api\ApplicationController;
use ShadowWatch\Controllers\Api\DashboardApiController;
use ShadowWatch\Controllers\Api\EventController;
use ShadowWatch\Controllers\Api\HealthController;
use ShadowWatch\Controllers\Api\RuleController;
use ShadowWatch\Controllers\Api\ThreatReviewController;
use ShadowWatch\Controllers\Api\UserRiskController;
use ShadowWatch\Controllers\Sse\StreamController;
use ShadowWatch\Controllers\Web\AuthController;
use ShadowWatch\Controllers\Web\DashboardController;
use ShadowWatch\Core\Container;
use ShadowWatch\Core\Request;
use ShadowWatch\Core\Response;
use ShadowWatch\Core\Router;
use ShadowWatch\Middleware\ApiKeyAuthMiddleware;
use ShadowWatch\Middleware\RateLimitMiddleware;
use ShadowWatch\Middleware\RoleMiddleware;
use ShadowWatch\Middleware\SecurityHeadersMiddleware;
use ShadowWatch\Middleware\SessionAuthMiddleware;

return static function (Router $router, Container $container): void {
    // Global security headers on every HTTP response
    $router->use(SecurityHeadersMiddleware::class);

    // Root entry redirect
    $router->get('/', static function (Request $req): Response {
        return SessionManager::user() !== null
            ? Response::redirect('/dashboard')
            : Response::redirect('/login');
    });

    // Operator Authentication Routes
    $router->get('/login', [AuthController::class, 'showLogin']);
    $router->post('/login', [AuthController::class, 'login']);
    $router->post('/logout', [AuthController::class, 'logout'], [SessionAuthMiddleware::class]);

    // Public Health Check
    $router->get('/api/v1/health', [HealthController::class, 'index']);

    // External Client Ingestion API (API Key + HMAC-SHA256 + Rate Limit)
    $router->group('/api/v1', [ApiKeyAuthMiddleware::class, RateLimitMiddleware::class], static function (Router $r): void {
        $r->post('/events', [EventController::class, 'ingest']);
        $r->post('/events/batch', [EventController::class, 'ingest']);
        $r->get('/events/types', [EventController::class, 'types']);
    });

    // Authenticated Dashboard Web Routes
    $router->group('/dashboard', [SessionAuthMiddleware::class, RoleMiddleware::require('dashboard.view')], static function (Router $r): void {
        $r->get('', [DashboardController::class, 'index']);
    });

    // Authenticated Operator REST & SSE APIs (RBAC enforced per endpoint)
    $router->group('/api/v1', [SessionAuthMiddleware::class], static function (Router $r): void {
        $r->get('/auth/me', [AuthController::class, 'me']);

        // Application credentials are visible only once at creation or rotation.
        $r->get('/applications', [ApplicationController::class, 'index'], [RoleMiddleware::require('apps.manage')]);
        $r->post('/applications', [ApplicationController::class, 'store'], [RoleMiddleware::require('apps.manage')]);
        $r->post('/applications/{app_id}/rotate-keys', [ApplicationController::class, 'rotateKeys'], [RoleMiddleware::require('apps.manage')]);
        $r->patch('/applications/{app_id}/status', [ApplicationController::class, 'updateStatus'], [RoleMiddleware::require('apps.manage')]);

        // Real-time Server-Sent Events stream
        $r->get('/stream', [StreamController::class, 'stream'], [RoleMiddleware::require('stream.connect')]);

        // Command-Center Live Analytics
        $r->get('/dashboard/metrics', [DashboardApiController::class, 'metrics'], [RoleMiddleware::require('dashboard.view')]);

        // Security Events
        $r->get('/events', [EventController::class, 'index'], [RoleMiddleware::require('events.read')]);

        // Threat Alerts & Triage
        $r->get('/alerts', [AlertController::class, 'index'], [RoleMiddleware::require('alerts.read')]);
        $r->patch('/alerts/{alert_id}', [AlertController::class, 'updateStatus'], [RoleMiddleware::require('alerts.triage')]);
        $r->get('/review-queue', [ThreatReviewController::class, 'queue'], [RoleMiddleware::require('alerts.read')]);
        $r->post('/alerts/{alert_id}/review', [ThreatReviewController::class, 'reviewAlert'], [RoleMiddleware::require('alerts.triage')]);
        $r->post('/users/{user_id}/response-action', [ThreatReviewController::class, 'userAction'], [RoleMiddleware::require('users.moderate')]);

        // Automated response policies are administrator-only.
        $r->get('/response-policies', [ThreatReviewController::class, 'policies'], [RoleMiddleware::require('system.configure')]);
        $r->post('/response-policies', [ThreatReviewController::class, 'createPolicy'], [RoleMiddleware::require('system.configure')]);
        $r->patch('/response-policies/{policy_id}', [ThreatReviewController::class, 'updatePolicy'], [RoleMiddleware::require('system.configure')]);

        // Security Rules & Simulation
        $r->get('/rules', [RuleController::class, 'index'], [RoleMiddleware::require('rules.read')]);
        $r->post('/rules', [RuleController::class, 'store'], [RoleMiddleware::require('rules.write')]);
        $r->post('/rules/simulate', [RuleController::class, 'simulate'], [RoleMiddleware::require('rules.simulate')]);
        $r->patch('/rules/{rule_id}', [RuleController::class, 'update'], [RoleMiddleware::require('rules.write')]);
        $r->post('/rules/{rule_id}/toggle', [RuleController::class, 'toggle'], [RoleMiddleware::require('rules.write')]);
        $r->delete('/rules/{rule_id}', [RuleController::class, 'destroy'], [RoleMiddleware::require('rules.write')]);

        // Monitored User Risk Profiles & Timeline
        $r->get('/users/risk', [UserRiskController::class, 'index'], [RoleMiddleware::require('users.read')]);
        $r->get('/users/{user_id}/timeline', [UserRiskController::class, 'timeline'], [RoleMiddleware::require('users.read')]);
    });
};
