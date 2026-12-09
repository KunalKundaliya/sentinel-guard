<?php
declare(strict_types=1);

namespace ShadowWatch\Core;

use PDO;
use PDOException;
use PDOStatement;
use RuntimeException;
use Throwable;

/**
 * PostgreSQL PDO abstraction with prepared statements and transactional helpers.
 */
final class Database
{
    private static ?PDO $pdo = null;

    public static function connect(): PDO
    {
        if (self::$pdo !== null) {
            return self::$pdo;
        }

        $cfg = Config::get('database.connections.pgsql', []);
        $host = $cfg['host'] ?? Config::env('DB_HOST', '127.0.0.1');
        $port = $cfg['port'] ?? Config::envInt('DB_PORT', 5432);
        $dbname = $cfg['database'] ?? Config::env('DB_DATABASE', 'shadowwatch');
        $user = $cfg['username'] ?? Config::env('DB_USERNAME', 'postgres');
        $password = $cfg['password'] ?? Config::env('DB_PASSWORD', '');
        $sslmode = $cfg['sslmode'] ?? Config::env('DB_SSLMODE', 'prefer');
        $timeout = (int)($cfg['timeout'] ?? 5);

        $dsn = sprintf(
            'pgsql:host=%s;port=%d;dbname=%s;sslmode=%s',
            $host,
            $port,
            $dbname,
            $sslmode
        );

        try {
            self::$pdo = new PDO($dsn, $user, $password, [
                PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
                PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                PDO::ATTR_EMULATE_PREPARES => false,
                PDO::ATTR_STRINGIFY_FETCHES => false,
                PDO::ATTR_TIMEOUT => $timeout,
            ]);

            self::$pdo->exec("SET TIME ZONE 'UTC'");
            return self::$pdo;
        } catch (PDOException $e) {
            throw new RuntimeException('PostgreSQL connection failed: ' . $e->getMessage(), 500, $e);
        }
    }

    public static function setConnection(PDO $pdo): void
    {
        self::$pdo = $pdo;
    }

    public static function disconnect(): void
    {
        self::$pdo = null;
    }

    public static function query(string $sql, array $params = []): PDOStatement
    {
        $stmt = self::connect()->prepare($sql);
        $stmt->execute($params);
        return $stmt;
    }

    public static function fetchAll(string $sql, array $params = []): array
    {
        return self::query($sql, $params)->fetchAll();
    }

    public static function fetchOne(string $sql, array $params = []): ?array
    {
        $row = self::query($sql, $params)->fetch();
        return $row !== false ? $row : null;
    }

    public static function fetchColumn(string $sql, array $params = []): mixed
    {
        return self::query($sql, $params)->fetchColumn();
    }

    public static function execute(string $sql, array $params = []): int
    {
        return self::query($sql, $params)->rowCount();
    }

    public static function transaction(callable $callback): mixed
    {
        $pdo = self::connect();
        if ($pdo->inTransaction()) {
            return $callback($pdo);
        }

        $pdo->beginTransaction();
        try {
            $result = $callback($pdo);
            $pdo->commit();
            return $result;
        } catch (Throwable $e) {
            if ($pdo->inTransaction()) {
                $pdo->rollBack();
            }
            throw $e;
        }
    }

    public static function ping(): bool
    {
        try {
            return (int)self::fetchColumn('SELECT 1') === 1;
        } catch (Throwable) {
            return false;
        }
    }
}

