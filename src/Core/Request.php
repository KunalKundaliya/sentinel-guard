<?php
declare(strict_types=1);

namespace ShadowWatch\Core;

/**
 * Immutable-style HTTP Request wrapper supporting REST JSON, headers, query, and route attributes.
 */
final class Request
{
    private string $method;
    private string $uri;
    private string $path;
    private array $query;
    private array $headers;
    private string $rawBody;
    private mixed $parsedBody = null;
    private array $routeParams = [];
    private array $attributes = [];

    public function __construct(
        ?string $method = null,
        ?string $uri = null,
        ?array $query = null,
        ?array $headers = null,
        ?string $rawBody = null
    ) {
        $this->method = strtoupper($method ?? $_SERVER['REQUEST_METHOD'] ?? 'GET');
        $this->uri = $uri ?? $_SERVER['REQUEST_URI'] ?? '/';
        $rawPath = parse_url($this->uri, PHP_URL_PATH) ?: '/';
        $this->path = $rawPath !== '/' ? rtrim($rawPath, '/') : '/';
        $this->query = $query ?? $_GET;
        $this->headers = $headers ?? $this->extractHeaders();
        $this->rawBody = $rawBody ?? (file_get_contents('php://input') ?: '');

        if ($this->rawBody !== '' && $this->isJson()) {
            $decoded = json_decode($this->rawBody, true);
            $this->parsedBody = is_array($decoded) ? $decoded : null;
        } else {
            $this->parsedBody = $_POST ?: null;
        }
    }

    public static function capture(): self
    {
        return new self();
    }

    private function extractHeaders(): array
    {
        $headers = [];
        foreach ($_SERVER as $key => $value) {
            if (str_starts_with($key, 'HTTP_')) {
                $name = str_replace('_', '-', strtolower(substr($key, 5)));
                $headers[$name] = (string)$value;
            } elseif (in_array($key, ['CONTENT_TYPE', 'CONTENT_LENGTH'], true)) {
                $name = str_replace('_', '-', strtolower($key));
                $headers[$name] = (string)$value;
            }
        }
        return $headers;
    }

    public function method(): string
    {
        return $this->method;
    }

    public function path(): string
    {
        return $this->path;
    }

    public function uri(): string
    {
        return $this->uri;
    }

    public function query(string $key, mixed $default = null): mixed
    {
        return $this->query[$key] ?? $default;
    }

    public function queryAll(): array
    {
        return $this->query;
    }

    public function header(string $name, ?string $default = null): ?string
    {
        $normalized = strtolower(str_replace('_', '-', $name));
        return $this->headers[$normalized] ?? $default;
    }

    public function headers(): array
    {
        return $this->headers;
    }

    public function rawBody(): string
    {
        return $this->rawBody;
    }

    public function json(): ?array
    {
        if ($this->parsedBody !== null) {
            return is_array($this->parsedBody) ? $this->parsedBody : null;
        }
        if ($this->rawBody !== '') {
            $decoded = json_decode($this->rawBody, true);
            return is_array($decoded) ? $decoded : null;
        }
        return null;
    }

    public function input(string $key, mixed $default = null): mixed
    {
        if (is_array($this->parsedBody) && array_key_exists($key, $this->parsedBody)) {
            return $this->parsedBody[$key];
        }
        return $this->query[$key] ?? $default;
    }

    public function isJson(): bool
    {
        $contentType = $this->header('content-type', '');
        return str_contains(strtolower((string)$contentType), 'application/json');
    }

    public function expectsJson(): bool
    {
        $accept = strtolower((string)$this->header('accept', ''));
        return str_contains($accept, 'application/json') || str_starts_with($this->path, '/api/');
    }

    public function ip(): string
    {
        $remote = $_SERVER['REMOTE_ADDR'] ?? '127.0.0.1';
        $forwarded = $this->header('x-forwarded-for');
        if ($forwarded && ($remote === '127.0.0.1' || $remote === '::1')) {
            $parts = explode(',', $forwarded);
            $candidate = trim($parts[0]);
            if (filter_var($candidate, FILTER_VALIDATE_IP)) {
                return $candidate;
            }
        }
        return $remote;
    }

    public function userAgent(): string
    {
        return (string)($this->header('user-agent') ?? 'Unknown');
    }

    public function setRouteParams(array $params): void
    {
        $this->routeParams = $params;
    }

    public function param(string $key, mixed $default = null): mixed
    {
        return $this->routeParams[$key] ?? $default;
    }

    public function setAttribute(string $key, mixed $value): void
    {
        $this->attributes[$key] = $value;
    }

    public function getAttribute(string $key, mixed $default = null): mixed
    {
        return $this->attributes[$key] ?? $default;
    }
}

