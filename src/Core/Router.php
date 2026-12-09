<?php
declare(strict_types=1);

namespace ShadowWatch\Core;

use ShadowWatch\Middleware\MiddlewareInterface;

/**
 * Lightweight HTTP Router supporting route groups, parameterized paths, and middleware pipelines.
 */
final class Router
{
    private array $routes = [];
    private array $globalMiddleware = [];
    private string $groupPrefix = '';
    private array $groupMiddleware = [];
    private ?Container $container;

    public function __construct(?Container $container = null)
    {
        $this->container = $container;
    }

    public function use(string|callable $middleware): self
    {
        $this->globalMiddleware[] = $middleware;
        return $this;
    }

    public function group(string $prefix, array $middleware, callable $callback): void
    {
        $prevPrefix = $this->groupPrefix;
        $prevMiddleware = $this->groupMiddleware;

        $this->groupPrefix = rtrim($prevPrefix . '/' . trim($prefix, '/'), '/');
        $this->groupMiddleware = array_merge($prevMiddleware, $middleware);

        $callback($this);

        $this->groupPrefix = $prevPrefix;
        $this->groupMiddleware = $prevMiddleware;
    }

    public function get(string $path, callable|array $handler, array $middleware = []): self
    {
        return $this->add('GET', $path, $handler, $middleware);
    }

    public function post(string $path, callable|array $handler, array $middleware = []): self
    {
        return $this->add('POST', $path, $handler, $middleware);
    }

    public function put(string $path, callable|array $handler, array $middleware = []): self
    {
        return $this->add('PUT', $path, $handler, $middleware);
    }

    public function patch(string $path, callable|array $handler, array $middleware = []): self
    {
        return $this->add('PATCH', $path, $handler, $middleware);
    }

    public function delete(string $path, callable|array $handler, array $middleware = []): self
    {
        return $this->add('DELETE', $path, $handler, $middleware);
    }

    public function add(string $method, string $path, callable|array $handler, array $middleware = []): self
    {
        $fullPath = $this->groupPrefix . '/' . ltrim($path, '/');
        $normalizedPath = $fullPath !== '/' ? rtrim($fullPath, '/') : '/';
        if ($normalizedPath === '') {
            $normalizedPath = '/';
        }

        $this->routes[] = [
            'method' => strtoupper($method),
            'path' => $normalizedPath,
            'pattern' => $this->compilePattern($normalizedPath),
            'handler' => $handler,
            'middleware' => array_merge($this->groupMiddleware, $middleware),
        ];

        return $this;
    }

    private function compilePattern(string $path): string
    {
        $regex = preg_replace('/\{([a-zA-Z0-9_]+)\}/', '(?P<$1>[^/]+)', $path);
        return '#^' . $regex . '$#';
    }

    public function dispatch(Request $request): Response
    {
        $method = $request->method();
        $path = $request->path();

        if ($method === 'OPTIONS') {
            $origins = Config::get('app.security.cors_allowed_origins', '*');
            return (new Response('', 204))
                ->withHeader('Access-Control-Allow-Origin', (string)$origins)
                ->withHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS')
                ->withHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-ShadowWatch-Key, X-ShadowWatch-Signature, X-ShadowWatch-Timestamp, X-CSRF-Token')
                ->withHeader('Access-Control-Max-Age', '86400');
        }

        foreach ($this->routes as $route) {
            if ($route['method'] !== $method) {
                continue;
            }

            if (preg_match($route['pattern'], $path, $matches) === 1) {
                $params = [];
                foreach ($matches as $key => $val) {
                    if (is_string($key)) {
                        $params[$key] = urldecode($val);
                    }
                }
                $request->setRouteParams($params);

                $pipeline = array_merge($this->globalMiddleware, $route['middleware']);
                $coreHandler = fn(Request $req): Response => $this->invokeHandler($route['handler'], $req);

                return $this->runPipeline($pipeline, $request, $coreHandler);
            }
        }

        if ($request->expectsJson()) {
            return Response::error("Endpoint not found: {$method} {$path}", 404, 'NOT_FOUND');
        }

        return Response::html(
            View::render('errors/404', ['path' => $path], null),
            404
        );
    }

    private function runPipeline(array $middlewareList, Request $request, callable $destination): Response
    {
        $next = $destination;

        foreach (array_reverse($middlewareList) as $mw) {
            $next = function (Request $req) use ($mw, $next): Response {
                if (is_string($mw)) {
                    $instance = $this->container ? $this->container->make($mw) : new $mw();
                    if ($instance instanceof MiddlewareInterface) {
                        return $instance->handle($req, $next);
                    }
                    return $instance($req, $next);
                }

                return $mw($req, $next);
            };
        }

        return $next($request);
    }

    private function invokeHandler(callable|array $handler, Request $request): Response
    {
        if (is_array($handler) && count($handler) === 2) {
            [$class, $action] = $handler;
            $controller = $this->container ? $this->container->make($class) : new $class();
            return $controller->$action($request);
        }

        return $handler($request);
    }

    public function getRoutes(): array
    {
        return array_map(static fn(array $r): array => [
            'method' => $r['method'],
            'path' => $r['path'],
        ], $this->routes);
    }
}

