<?php
declare(strict_types=1);

namespace ShadowWatch\Core;

use Closure;

/**
 * HTTP Response supporting JSON API envelopes, HTML views, redirects, and SSE streams.
 */
final class Response
{
    private int $status;
    /** @var array<string, string> */
    private array $headers;
    private string $body;
    private ?Closure $streamCallback = null;

    public function __construct(string $body = '', int $status = 200, array $headers = [])
    {
        $this->body = $body;
        $this->status = $status;
        $this->headers = $headers;
    }

    public static function json(array $data, int $status = 200, array $headers = []): self
    {
        $headers['Content-Type'] = 'application/json; charset=utf-8';
        $payload = json_encode($data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        return new self($payload !== false ? $payload : '{}', $status, $headers);
    }

    public static function success(array $data = [], int $status = 200, array $meta = []): self
    {
        $envelope = ['success' => true, 'data' => $data];
        if (!empty($meta)) {
            $envelope['meta'] = $meta;
        }
        return self::json($envelope, $status);
    }

    public static function error(string $message, int $status = 400, string $code = 'BAD_REQUEST', array $details = []): self
    {
        $error = [
            'message' => $message,
            'code' => $code,
            'status' => $status,
        ];
        if (!empty($details)) {
            $error['details'] = $details;
        }
        return self::json(['success' => false, 'error' => $error], $status);
    }

    public static function html(string $html, int $status = 200, array $headers = []): self
    {
        $headers['Content-Type'] = 'text/html; charset=utf-8';
        return new self($html, $status, $headers);
    }

    public static function redirect(string $location, int $status = 302): self
    {
        return new self('', $status, ['Location' => $location]);
    }

    public static function sse(Closure $callback): self
    {
        $res = new self('', 200, [
            'Content-Type' => 'text/event-stream; charset=utf-8',
            'Cache-Control' => 'no-cache, no-store, must-revalidate',
            'Connection' => 'keep-alive',
            'X-Accel-Buffering' => 'no',
        ]);
        $res->streamCallback = $callback;
        return $res;
    }

    public function withHeader(string $name, string $value): self
    {
        $this->headers[$name] = $value;
        return $this;
    }

    public function status(): int
    {
        return $this->status;
    }

    public function body(): string
    {
        return $this->body;
    }

    public function headers(): array
    {
        return $this->headers;
    }

    public function send(): void
    {
        if (!headers_sent()) {
            http_response_code($this->status);
            foreach ($this->headers as $name => $value) {
                header("{$name}: {$value}");
            }
        }

        if ($this->streamCallback !== null) {
            ($this->streamCallback)();
            return;
        }

        echo $this->body;
    }
}

