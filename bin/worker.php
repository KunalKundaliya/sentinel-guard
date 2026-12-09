<?php
declare(strict_types=1);

require_once __DIR__ . '/../src/Core/Autoloader.php';

use ShadowWatch\Core\Autoloader;
use ShadowWatch\Core\Config;
use ShadowWatch\Services\SsePublisher;
use ShadowWatch\Services\EventPipeline;

$root = dirname(__DIR__);
Autoloader::register($root . '/src');
require_once $root . '/config/env.php';
Config::loadFiles([
    'app' => $root . '/config/app.php',
    'database' => $root . '/config/database.php',
]);

$once = in_array('--once', $argv, true);
$listener = $once ? null : SsePublisher::openNotificationListener();
echo "=== SHADOWWATCH Event Worker (" . ($once ? 'single pass' : 'daemon') . ") ===\n";

do {
    try {
        $processed = EventPipeline::processPendingBatch(50);
        if ($processed > 0) {
            echo sprintf("[%s] Processed %d queued event(s)\n", date('H:i:s'), $processed);
        }
    } catch (Throwable $e) {
        fwrite(STDERR, "[" . date('H:i:s') . "] Worker error: " . $e->getMessage() . "\n");
    }

    if ($once) {
        break;
    }

    if ($listener !== null) {
        if (SsePublisher::waitForNotification($listener, 5000) === null) {
            @pg_close($listener);
            $listener = null;
        }
    }
    if ($listener === null) {
        usleep(1000000);
    }
} while (true);

if ($listener !== null) {
    @pg_close($listener);
}
