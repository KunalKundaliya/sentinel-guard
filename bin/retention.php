<?php
declare(strict_types=1);

require_once __DIR__ . '/../src/Core/Autoloader.php';

use ShadowWatch\Core\Autoloader;
use ShadowWatch\Core\Config;
use ShadowWatch\Core\Database;

$root = dirname(__DIR__);
Autoloader::register($root . '/src');
require_once $root . '/config/env.php';
Config::loadFiles([
    'app' => $root . '/config/app.php',
    'database' => $root . '/config/database.php',
]);

$once = in_array('--once', $argv, true);
$dryRun = in_array('--dry-run', $argv, true);
$retentionDays = (int)Config::get('app.retention.event_days', 365);
$batchSize = max(100, min(50000, (int)Config::get('app.retention.batch_size', 5000)));

if ($retentionDays <= 0) {
    echo "Event retention is disabled (EVENT_RETENTION_DAYS <= 0).\n";
    exit(0);
}

$cutoff = gmdate('Y-m-d H:i:sP', time() - ($retentionDays * 86400));
if ($dryRun) {
    $count = (int)Database::fetchColumn(
        "SELECT COUNT(*) FROM security_events
         WHERE event_timestamp < :cutoff AND processing_status IN ('processed', 'failed')",
        ['cutoff' => $cutoff]
    );
    echo "Dry run: {$count} processed/failed event(s) older than {$retentionDays} days would be removed.\n";
    exit(0);
}

$totalDeleted = 0;
do {
    $deleted = Database::fetchAll(
        "WITH expired AS (
            SELECT id FROM security_events
            WHERE event_timestamp < :cutoff
              AND processing_status IN ('processed', 'failed')
            ORDER BY event_timestamp ASC
            LIMIT :batch_size
        )
        DELETE FROM security_events AS event
        USING expired
        WHERE event.id = expired.id
        RETURNING event.id",
        ['cutoff' => $cutoff, 'batch_size' => $batchSize]
    );
    $batchDeleted = count($deleted);
    $totalDeleted += $batchDeleted;
    if ($batchDeleted === 0 || $once) break;
} while (true);

echo sprintf("Removed %d expired event(s) using a %d-day retention window.\n", $totalDeleted, $retentionDays);

if (!$once) {
    while (true) {
        sleep(86400);
        $cutoff = gmdate('Y-m-d H:i:sP', time() - ($retentionDays * 86400));
        $deleted = Database::fetchAll(
            "WITH expired AS (
                SELECT id FROM security_events
                WHERE event_timestamp < :cutoff
                  AND processing_status IN ('processed', 'failed')
                ORDER BY event_timestamp ASC
                LIMIT :batch_size
            )
            DELETE FROM security_events AS event
            USING expired
            WHERE event.id = expired.id
            RETURNING event.id",
            ['cutoff' => $cutoff, 'batch_size' => $batchSize]
        );
        $batchDeleted = count($deleted);
        echo sprintf("[%s] Removed %d expired event(s).\n", gmdate('c'), $batchDeleted);
    }
}
