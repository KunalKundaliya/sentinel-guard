<?php
declare(strict_types=1);

namespace ShadowWatch\Controllers\Api;

use ShadowWatch\Core\Config;
use ShadowWatch\Core\Database;
use ShadowWatch\Core\Request;
use ShadowWatch\Core\Response;

final class HealthController
{
    public function index(Request $request): Response
    {
        $dbOk = Database::ping();
        $status = $dbOk ? 200 : 503;

        return Response::json([
            'success' => $dbOk,
            'service' => Config::get('app.name', 'SHADOWWATCH'),
            'environment' => Config::get('app.env', 'production'),
            'database' => $dbOk ? 'connected' : 'unavailable',
            'php_version' => PHP_VERSION,
            'timestamp' => gmdate('c'),
        ], $status);
    }
}
