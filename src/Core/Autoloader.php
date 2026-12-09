<?php
declare(strict_types=1);

namespace ShadowWatch\Core;

/**
 * Zero-dependency PSR-4 compliant autoloader for the ShadowWatch namespace.
 */
final class Autoloader
{
    private static bool $registered = false;
    private static string $baseDir = '';

    public static function register(string $srcDir): void
    {
        if (self::$registered) {
            return;
        }

        self::$baseDir = rtrim($srcDir, '/\\') . DIRECTORY_SEPARATOR;

        spl_autoload_register(static function (string $class): void {
            $prefix = 'ShadowWatch\\';
            if (!str_starts_with($class, $prefix)) {
                return;
            }

            $relative = substr($class, strlen($prefix));
            $file = self::$baseDir . str_replace('\\', DIRECTORY_SEPARATOR, $relative) . '.php';

            if (is_file($file)) {
                require_once $file;
            }
        });

        self::$registered = true;
    }
}

