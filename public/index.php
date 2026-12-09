<?php
declare(strict_types=1);

// Allow PHP's built-in development server to serve static files directly
if (PHP_SAPI === 'cli-server') {
    $urlPath = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';
    $staticFile = __DIR__ . $urlPath;
    if ($urlPath !== '/' && is_file($staticFile)) {
        return false;
    }
}

$rootDir = dirname(__DIR__);

require_once $rootDir . '/src/Core/Autoloader.php';

use ShadowWatch\Core\Application;
use ShadowWatch\Core\Autoloader;
use ShadowWatch\Core\Request;

Autoloader::register($rootDir . '/src');

$app = (new Application($rootDir))->boot();
$request = Request::capture();
$response = $app->handle($request);
$response->send();
