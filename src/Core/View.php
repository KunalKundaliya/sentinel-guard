<?php
declare(strict_types=1);

namespace ShadowWatch\Core;

use RuntimeException;

/**
 * Lightweight PHP view renderer with layout wrapping and XSS-safe escaping helpers.
 */
final class View
{
    private static string $viewsDir = '';

    public static function setViewsPath(string $path): void
    {
        self::$viewsDir = rtrim($path, '/\\') . DIRECTORY_SEPARATOR;
    }

    public static function render(string $template, array $data = [], ?string $layout = 'layouts/main'): string
    {
        $base = self::$viewsDir !== ''
            ? self::$viewsDir
            : dirname(__DIR__, 2) . DIRECTORY_SEPARATOR . 'views' . DIRECTORY_SEPARATOR;

        $templatePath = $base . str_replace('/', DIRECTORY_SEPARATOR, $template) . '.php';
        if (!is_file($templatePath)) {
            throw new RuntimeException("View template not found: {$template}");
        }

        $content = self::evaluateTemplate($templatePath, $data);

        if ($layout !== null) {
            $layoutPath = $base . str_replace('/', DIRECTORY_SEPARATOR, $layout) . '.php';
            if (!is_file($layoutPath)) {
                throw new RuntimeException("Layout template not found: {$layout}");
            }
            $data['content'] = $content;
            return self::evaluateTemplate($layoutPath, $data);
        }

        return $content;
    }

    private static function evaluateTemplate(string $filePath, array $data): string
    {
        extract($data, EXTR_SKIP);
        ob_start();
        include $filePath;
        return (string)ob_get_clean();
    }

    public static function e(mixed $value): string
    {
        return htmlspecialchars((string)$value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }
}
