<?php
declare(strict_types=1);

namespace ShadowWatch\Controllers\Api;

use RuntimeException;
use ShadowWatch\Core\Database;
use ShadowWatch\Core\Request;
use ShadowWatch\Core\Response;
use ShadowWatch\Models\AuditLog;
use ShadowWatch\Models\MonitoredApp;
use Throwable;

final class ApplicationController
{
    public function index(Request $request): Response
    {
        return Response::success(['applications' => MonitoredApp::all()]);
    }

    public function store(Request $request): Response
    {
        $data = $request->json() ?? [];
        $error = self::validate($data);
        if ($error !== null) {
            return Response::error($error, 422, 'VALIDATION_ERROR');
        }
        $actor = (string)($request->getAttribute('auth_user')['username'] ?? 'admin');
        try {
            $application = Database::transaction(static function () use ($data, $actor, $request): array {
                $created = MonitoredApp::create(
                    trim((string)$data['app_id']),
                    trim((string)$data['name']),
                    (int)($data['rate_limit_rpm'] ?? 1200),
                    isset($data['webhook_url']) && trim((string)$data['webhook_url']) !== '' ? trim((string)$data['webhook_url']) : null
                );
                if (!AuditLog::record('application.created', $actor, $created['app_id'], $request->ip(), [
                    'name' => $created['name'],
                    'rate_limit_rpm' => $created['rate_limit_rpm'],
                ])) {
                    throw new RuntimeException('Application creation was rolled back because its audit entry could not be stored.');
                }
                return $created;
            });
        } catch (Throwable $e) {
            return Response::error($e->getMessage(), 409, 'APPLICATION_CREATE_FAILED');
        }
        return Response::success(['application' => $application, 'credentials_are_one_time' => true], 201);
    }

    public function rotateKeys(Request $request): Response
    {
        $appId = (string)$request->param('app_id');
        $actor = (string)($request->getAttribute('auth_user')['username'] ?? 'admin');
        try {
            $credentials = Database::transaction(static function () use ($appId, $actor, $request): ?array {
                $rotated = MonitoredApp::rotateKeys($appId);
                if ($rotated === null) {
                    return null;
                }
                if (!AuditLog::record('application.credentials_rotated', $actor, $appId, $request->ip(), ['credentials_are_one_time' => true])) {
                    throw new RuntimeException('Key rotation was rolled back because its audit entry could not be stored.');
                }
                return $rotated;
            });
        } catch (Throwable $e) {
            return Response::error($e->getMessage(), 409, 'KEY_ROTATION_FAILED');
        }
        if ($credentials === null) {
            return Response::error("Application '{$appId}' not found.", 404, 'NOT_FOUND');
        }
        return Response::success(['application' => $credentials, 'credentials_are_one_time' => true]);
    }

    public function updateStatus(Request $request): Response
    {
        $appId = (string)$request->param('app_id');
        $data = $request->json() ?? [];
        $status = strtolower(trim((string)($data['status'] ?? '')));
        if (!in_array($status, ['active', 'suspended', 'revoked'], true)) {
            return Response::error('Application status must be active, suspended, or revoked.', 422, 'VALIDATION_ERROR');
        }
        $actor = (string)($request->getAttribute('auth_user')['username'] ?? 'admin');
        try {
            $application = Database::transaction(static function () use ($appId, $status, $actor, $request): ?array {
                $before = MonitoredApp::findByAppId($appId);
                if ($before === null) return null;
                if ($before['status'] !== $status && !MonitoredApp::updateStatus($appId, $status)) {
                    throw new RuntimeException('Application status update failed.');
                }
                if (!AuditLog::record('application.status_changed', $actor, $appId, $request->ip(), [
                    'previous_status' => $before['status'],
                    'status' => $status,
                ])) {
                    throw new RuntimeException('Status change was rolled back because its audit entry could not be stored.');
                }
                return MonitoredApp::findByAppId($appId);
            });
        } catch (Throwable $e) {
            return Response::error($e->getMessage(), 409, 'APPLICATION_STATUS_FAILED');
        }
        if ($application === null) {
            return Response::error("Application '{$appId}' not found.", 404, 'NOT_FOUND');
        }
        unset($application['api_key'], $application['hmac_secret']);
        return Response::success(['application' => $application]);
    }

    private static function validate(array $data): ?string
    {
        $appId = trim((string)($data['app_id'] ?? ''));
        $name = trim((string)($data['name'] ?? ''));
        $rate = filter_var($data['rate_limit_rpm'] ?? 1200, FILTER_VALIDATE_INT);
        $webhook = trim((string)($data['webhook_url'] ?? ''));
        if (preg_match('/^[a-zA-Z0-9][a-zA-Z0-9_-]{2,63}$/', $appId) !== 1) {
            return 'Application ID must be 3-64 characters and contain only letters, numbers, underscores, or hyphens.';
        }
        if ($name === '' || strlen($name) > 128) {
            return 'Application name is required and limited to 128 characters.';
        }
        if ($rate === false || $rate < 1 || $rate > 100000) {
            return 'Rate limit must be between 1 and 100000 requests per minute.';
        }
        if ($webhook !== '' && (filter_var($webhook, FILTER_VALIDATE_URL) === false || !in_array(strtolower((string)parse_url($webhook, PHP_URL_SCHEME)), ['https', 'http'], true))) {
            return 'Webhook URL must be a valid HTTP or HTTPS URL.';
        }
        return null;
    }
}
