<?php
declare(strict_types=1);

use ShadowWatch\Core\Config;

/**
 * Environment bootstrapper returning normalized env helper closures.
 */
$rootDir = dirname(__DIR__);
Config::loadEnv($rootDir . DIRECTORY_SEPARATOR . '.env');
