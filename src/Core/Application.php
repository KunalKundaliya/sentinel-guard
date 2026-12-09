<?php
declare(strict_types=1);

namespace ShadowWatch\Core;

use Throwable;

/**
 * SHADOWWATCH Application Kernel.
 * Coordinates config loading, service registration, routing, and top-level exception handling.
 */
final class Application
{
    private string $rootDir;
    private Container $container;
    private Router $router;

    public function __construct(string $rootDir)
    {
        $this->rootDir = rtrim($rootDir, '/\\');
        $this->container = new Container();
        $this->router = new Router($this->container);
    }

    public function boot(): self
    {
        require_once $this->rootDir . '/config/env.php';

        Config::loadFiles([
            'app' => $this->rootDir . '/config/app.php',
            'database' => $this->rootDir . '/config/database.php',
        ]);

        date_default_timezone_set((string)Config::get('app.timezone', 'UTC'));
        View::setViewsPath($this->rootDir . '/views');

        $this->registerCoreBindings();
        $this->registerRoutes();

        return $this;
    }

    private function registerCoreBindings(): void
    {
        $this->container->instance(Container::class, $this->container);
        $this->container->instance(Router::class, $this->router);
    }

    private function registerRoutes(): void
    {
        $routesFile = $this->rootDir . '/config/routes.php';
        if (is_file($routesFile)) {
            $registrar = require $routesFile;
            if (is_callable($registrar)) {
                $registrar($this->router, $this->container);
            }
        }
    }

    public function router(): Router
    {
        return $this->router;
    }

    public function container(): Container
    {
        return $this->container;
    }

    public function handle(Request $request): Response
    {
        try {
            return $this->router->dispatch($request);
        } catch (Throwable $e) {
            return $this->handleException($request, $e);
        }
    }

    private function handleException(Request $request, Throwable $e): Response
    {
        $debug = (bool)Config::get('app.debug', false);
        $logDir = $this->rootDir . '/storage/logs';
        if (is_dir($logDir)) {
            @file_put_contents(
                $logDir . '/app.log',
                sprintf("[%s] %s in %s:%d\n", date('c'), $e->getMessage(), $e->getFile(), $e->getLine()),
                FILE_APPEND
            );
        }

        if ($request->expectsJson()) {
            $details = $debug ? [
                'exception' => $e::class,
                'file' => $e->getFile(),
                'line' => $e->getLine(),
            ] : [];
            return Response::error(
                $debug ? $e->getMessage() : 'Internal server error',
                500,
                'INTERNAL_ERROR',
                $details
            );
        }

        $msg = $debug ? View::e($e->getMessage()) : 'An unexpected internal error occurred.';
        return Response::html("<h1>500 Internal Server Error</h1><p>{$msg}</p>", 500);
    }
}
