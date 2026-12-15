<?php

declare(strict_types=1);

namespace Paymos\ContaoBundle\Core;

/**
 * Idempotency store interface for deduplicating verified Paymos webhook deliveries by event_id.
 */
interface DeduplicationStoreInterface
{
    /**
     * Check whether a deduplication key is currently active (not expired).
     */
    public function has(string $key, ?int $now = null): bool;

    /**
     * Atomically claim a deduplication key if absent or expired.
     *
     * @return bool True if newly claimed; false if already processed within TTL.
     */
    public function claim(string $key, int $ttlSeconds = 604800, ?int $now = null): bool;

    /**
     * Release a previously claimed deduplication key (called when downstream event
     * processing throws so Paymos webhook retries can re-process the delivery).
     */
    public function release(string $key): void;

    /**
     * Return the number of currently tracked entries.
     */
    public function count(): int;
}
