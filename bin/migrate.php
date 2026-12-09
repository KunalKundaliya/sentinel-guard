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

echo "=== SHADOWWATCH PostgreSQL Migration Runner ===\n";

try {
    $pdo = Database::connect();
    $pdo->exec("
        CREATE TABLE IF NOT EXISTS schema_migrations (
            migration VARCHAR(255) PRIMARY KEY,
            applied_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
        );
    ");

    $applied = $pdo->query("SELECT migration FROM schema_migrations")->fetchAll(PDO::FETCH_COLUMN);
    $files = glob($root . '/database/migrations/*.sql') ?: [];
    sort($files);

    $count = 0;
    foreach ($files as $file) {
        $name = basename($file);
        if (in_array($name, $applied, true)) {
            echo "  [skip] {$name}\n";
            continue;
        }

        $sql = file_get_contents($file);
        if ($sql === false || trim($sql) === '') {
            continue;
        }

        Database::transaction(function (PDO $conn) use ($name, $sql): void {
            $conn->exec($sql);
            $stmt = $conn->prepare("INSERT INTO schema_migrations (migration) VALUES (:name)");
            $stmt->execute(['name' => $name]);
        });

        echo "  [applied] {$name}\n";
        $count++;
    }

    echo $count === 0 ? "Database is already up to date.\n" : "Successfully applied {$count} migration(s).\n";
} catch (Throwable $e) {
    fwrite(STDERR, "Migration error: " . $e->getMessage() . "\n");
    exit(1);
}

