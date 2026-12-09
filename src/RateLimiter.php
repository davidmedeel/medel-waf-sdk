<?php

declare(strict_types=1);

namespace Medel\Waf;

use PDO;

/**
 * Fixed-window rate limiter backed by SQLite WAL (with in-memory fallback).
 */
final class RateLimiter
{
    private ?PDO $pdo = null;

    /** @var array<string,array{count:int,reset_at:int}> */
    private array $memory = [];

    public function __construct(?string $sqlitePath = null)
    {
        if ($sqlitePath !== null && class_exists(PDO::class) && in_array('sqlite', PDO::getAvailableDrivers(), true)) {
            $dir = dirname($sqlitePath);
            if ($sqlitePath !== ':memory:' && !is_dir($dir)) {
                @mkdir($dir, 0775, true);
            }

            $this->pdo = new PDO('sqlite:' . $sqlitePath);
            $this->pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
            $this->pdo->exec('PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;');
            $this->pdo->exec(
                'CREATE TABLE IF NOT EXISTS rate_limits (
                    bucket TEXT PRIMARY KEY,
                    hits INTEGER NOT NULL,
                    reset_at INTEGER NOT NULL
                )'
            );
        }
    }

    /**
     * @return array{allowed:bool,remaining:int,reset_at:int}
     */
    public function attempt(string $key, int $maxRequests = 60, int $windowSeconds = 60, ?int $now = null): array
    {
        $now = $now ?? time();
        $resetAt = $now + $windowSeconds;

        if ($this->pdo === null) {
            $entry = $this->memory[$key] ?? null;
            if ($entry === null || $entry['reset_at'] <= $now) {
                $entry = ['count' => 1, 'reset_at' => $resetAt];
            } else {
                $entry['count']++;
            }
            $this->memory[$key] = $entry;

            return [
                'allowed' => $entry['count'] <= $maxRequests,
                'remaining' => max(0, $maxRequests - $entry['count']),
                'reset_at' => $entry['reset_at'],
            ];
        }

        $this->pdo->beginTransaction();
        try {
            $stmt = $this->pdo->prepare('SELECT hits, reset_at FROM rate_limits WHERE bucket = :b');
            $stmt->execute([':b' => $key]);
            $row = $stmt->fetch(PDO::FETCH_ASSOC);

            if (!is_array($row) || (int) $row['reset_at'] <= $now) {
                $hits = 1;
                $upsert = $this->pdo->prepare(
                    'INSERT INTO rate_limits (bucket, hits, reset_at) VALUES (:b, :h, :r)
                     ON CONFLICT(bucket) DO UPDATE SET hits = :h, reset_at = :r'
                );
                $upsert->execute([':b' => $key, ':h' => $hits, ':r' => $resetAt]);
                $effectiveReset = $resetAt;
            } else {
                $hits = ((int) $row['hits']) + 1;
                $effectiveReset = (int) $row['reset_at'];
                $upd = $this->pdo->prepare('UPDATE rate_limits SET hits = :h WHERE bucket = :b');
                $upd->execute([':h' => $hits, ':b' => $key]);
            }

            $this->pdo->commit();

            return [
                'allowed' => $hits <= $maxRequests,
                'remaining' => max(0, $maxRequests - $hits),
                'reset_at' => $effectiveReset,
            ];
        } catch (\Throwable $e) {
            $this->pdo->rollBack();
            throw $e;
        }
    }
}
