<?php
declare(strict_types=1);

namespace ShadowWatch\Core;

/**
 * Centralized typed configuration store loaded from .env and config/*.php.
 */
final class Config
{
    /** @var array<string, mixed> */
    private static array $items = [];

    /** @var array<string, string> */
    private static array $env = [];

    public static function loadEnv(string $envFile): void
    {
        if (!is_file($envFile)) {
            return;
        }

        $lines = file($envFile, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        if ($lines === false) {
            return;
        }

        foreach ($lines as $line) {
            $trimmed = trim($line);
            if ($trimmed === '' || str_starts_with($trimmed, '#')) {
                continue;
            }

            $eqPos = strpos($trimmed, '=');
            if ($eqPos === false) {
                continue;
            }

            $key = trim(substr($trimmed, 0, $eqPos));
            $val = trim(substr($trimmed, $eqPos + 1));

            if (
                (str_starts_with($val, '"') && str_ends_with($val, '"')) ||
                (str_starts_with($val, "'") && str_ends_with($val, "'"))
            ) {
                $val = substr($val, 1, -1);
            }

            self::$env[$key] = $val;
            if (!array_key_exists($key, $_ENV)) {
                $_ENV[$key] = $val;
            }
            if (!array_key_exists($key, $_SERVER)) {
                $_SERVER[$key] = $val;
            }
            putenv("{$key}={$val}");
        }
    }

    public static function loadFiles(array $configMap): void
    {
        foreach ($configMap as $namespace => $filePath) {
            if (is_file($filePath)) {
                $loaded = require $filePath;
                if (is_array($loaded)) {
                    self::$items[$namespace] = $loaded;
                }
            }
        }
    }

    public static function env(string $key, mixed $default = null): mixed
    {
        if (array_key_exists($key, self::$env)) {
            return self::$env[$key];
        }
        if (array_key_exists($key, $_ENV)) {
            return $_ENV[$key];
        }
        $sys = getenv($key);
        return $sys !== false ? $sys : $default;
    }

    public static function envInt(string $key, int $default = 0): int
    {
        $val = self::env($key);
        return ($val !== null && $val !== '') ? (int)$val : $default;
    }

    public static function envBool(string $key, bool $default = false): bool
    {
        $val = self::env($key);
        if ($val === null || $val === '') {
            return $default;
        }
        return in_array(strtolower((string)$val), ['1', 'true', 'yes', 'on'], true);
    }

    public static function get(string $dotKey, mixed $default = null): mixed
    {
        $segments = explode('.', $dotKey);
        $cursor = self::$items;

        foreach ($segments as $segment) {
            if (!is_array($cursor) || !array_key_exists($segment, $cursor)) {
                return $default;
            }
            $cursor = $cursor[$segment];
        }

        return $cursor;
    }

    public static function set(string $dotKey, mixed $value): void
    {
        $segments = explode('.', $dotKey);
        $cursor = &self::$items;

        while (count($segments) > 1) {
            $segment = array_shift($segments);
            if (!isset($cursor[$segment]) || !is_array($cursor[$segment])) {
                $cursor[$segment] = [];
            }
            $cursor = &$cursor[$segment];
        }

        $cursor[array_shift($segments)] = $value;
    }
}
