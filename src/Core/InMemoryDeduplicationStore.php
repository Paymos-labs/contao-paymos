<?php

declare(strict_types=1);

namespace Paymos\ContaoBundle\Core;

/**
 * Bounded in-memory webhook deduplication store for tests and single-process workflows.
 *
 * For multi-worker Contao installations, bind a persistent implementation of
 * DeduplicationStoreInterface backed by Doctrine DBAL, Redis, or Symfony Cache.
 */
final class InMemoryDeduplicationStore implements DeduplicationStoreInterface
{
    /** @var array<string, int> key => expiresAt */
    private array $entries = [];

    private int $maxEntries;

    public function __construct(int $maxEntries = 10000)
    {
        $this->maxEntries = max(1, $maxEntries);
    }

    public function has(string $key, ?int $now = null): bool
    {
        $cleanKey = trim($key);
        if ($cleanKey === '') {
            return false;
        }

        $ts = $now ?? time();
        $this->pruneExpired($ts);

        return isset($this->entries[$cleanKey]) && $this->entries[$cleanKey] > $ts;
    }

    public function claim(string $key, int $ttlSeconds = 604800, ?int $now = null): bool
    {
        $cleanKey = trim($key);
        if ($cleanKey === '') {
            return false;
        }

        $ts = $now ?? time();
        $this->pruneExpired($ts);

        if (isset($this->entries[$cleanKey]) && $this->entries[$cleanKey] > $ts) {
            return false;
        }

        if (count($this->entries) >= $this->maxEntries) {
            asort($this->entries, SORT_NUMERIC);
            $oldestKey = array_key_first($this->entries);
            if ($oldestKey !== null) {
                unset($this->entries[$oldestKey]);
            }
        }

        $this->entries[$cleanKey] = $ts + max(1, $ttlSeconds);

        return true;
    }

    public function release(string $key): void
    {
        unset($this->entries[trim($key)]);
    }

    public function count(): int
    {
        return count($this->entries);
    }

    private function pruneExpired(int $now): void
    {
        foreach ($this->entries as $key => $expiresAt) {
            if ($expiresAt <= $now) {
                unset($this->entries[$key]);
            }
        }
    }
}
