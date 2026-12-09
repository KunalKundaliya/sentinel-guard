<?php
declare(strict_types=1);

use ShadowWatch\Core\Config;

return [
    'default' => Config::env('DB_CONNECTION', 'pgsql'),
    'connections' => [
        'pgsql' => [
            'driver' => 'pgsql',
            'host' => Config::env('DB_HOST', '127.0.0.1'),
            'port' => Config::envInt('DB_PORT', 5432),
            'database' => Config::env('DB_DATABASE', 'shadowwatch'),
            'username' => Config::env('DB_USERNAME', 'postgres'),
            'password' => Config::env('DB_PASSWORD', ''),
            'sslmode' => Config::env('DB_SSLMODE', 'prefer'),
            'charset' => 'utf8',
            'timeout' => 5,
        ],
    ],
];
