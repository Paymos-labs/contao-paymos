<?php

declare(strict_types=1);

namespace Paymos\ContaoBundle\Event;

use Symfony\Contracts\EventDispatcher\Event;

/**
 * Symfony Event dispatched after a Paymos webhook delivery passes fail-closed
 * X-Webhook-Signature verification and envelope validation.
 */
final class PaymosWebhookReceivedEvent extends Event
{
    /**
     * @param array<string, mixed> $payload Full verified Paymos webhook JSON envelope.
     */
    public function __construct(
        public readonly string $eventId,
        public readonly string $eventType,
        public readonly int $timestamp,
        public readonly array $payload,
        public readonly string $rawBody
    ) {
    }

    public function getEventId(): string
    {
        return $this->eventId;
    }

    public function getEventType(): string
    {
        return $this->eventType;
    }

    public function getTimestamp(): int
    {
        return $this->timestamp;
    }

    public function getVersion(): int
    {
        return (int) ($this->payload['version'] ?? 1);
    }

    public function getOccurredAt(): int
    {
        return (int) ($this->payload['occurred_at'] ?? 0);
    }

    /**
     * @return array<string, mixed>
     */
    public function getPayload(): array
    {
        return $this->payload;
    }

    /**
     * @return array<string, mixed>
     */
    public function getData(): array
    {
        $data = $this->payload['data'] ?? [];

        return is_array($data) ? $data : [];
    }

    public function getRawBody(): string
    {
        return $this->rawBody;
    }

    public function isTest(): bool
    {
        $data = $this->getData();

        return (bool) ($data['is_test'] ?? false);
    }
}
