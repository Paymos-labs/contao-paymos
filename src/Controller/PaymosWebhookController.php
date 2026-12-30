<?php

declare(strict_types=1);

namespace Paymos\ContaoBundle\Controller;

use Paymos\ContaoBundle\Core\Constants;
use Paymos\ContaoBundle\Core\DeduplicationStoreInterface;
use Paymos\ContaoBundle\Core\PaymosException;
use Paymos\ContaoBundle\Core\ProblemDetails;
use Paymos\ContaoBundle\Core\WebhookVerifier;
use Paymos\ContaoBundle\Event\PaymosWebhookReceivedEvent;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Contracts\EventDispatcher\EventDispatcherInterface;

/**
 * Fail-closed Contao 5 / Symfony HTTP controller receiving verified Paymos webhooks.
 *
 * Security invariants:
 * - Enforces HTTP POST strictly (405 + Allow: POST on other methods).
 * - Caps raw payload size at 2 MiB (413).
 * - Rejects missing or duplicate X-Webhook-Signature headers with uniform 401 invalid_webhook_signature.
 * - Verifies HMAC-SHA256 against exact raw body bytes before JSON decoding.
 * - Claims event_id before dispatching PaymosWebhookReceivedEvent and releases on listener exception so retries work.
 * - Emits RFC 9457 application/problem+json; charset=utf-8 with Cache-Control: no-store and X-Content-Type-Options: nosniff,
 *   never exposing secrets or raw exception messages.
 */
final class PaymosWebhookController
{
    /** @var callable(): int */
    private $clock;

    /**
     * @param callable(): int|null $clock               Optional deterministic Unix-seconds clock for tests.
     * @param string|null          $apiKey              Optional configured Paymos API key for webhook environment parity.
     * @param string|null          $expectedEnvironment Optional explicit environment guard ("live" or "sandbox").
     */
    public function __construct(
        private readonly WebhookVerifier $verifier,
        private readonly EventDispatcherInterface $eventDispatcher,
        private readonly ?DeduplicationStoreInterface $deduplicationStore = null,
        private readonly int $deduplicationTtlSeconds = 604800,
        private readonly int $maxBodyBytes = Constants::MAX_WEBHOOK_BODY_BYTES,
        ?callable $clock = null,
        private readonly ?string $apiKey = null,
        private readonly ?string $expectedEnvironment = null
    ) {
        $this->clock = $clock ?? static fn(): int => time();
    }

    public function __invoke(Request $request): Response
    {
        if (strtoupper($request->getMethod()) !== 'POST') {
            return self::problemResponse(
                ProblemDetails::fromCode(
                    405,
                    'method_not_allowed',
                    'Method Not Allowed',
                    'Paymos webhook endpoint only accepts HTTP POST requests.'
                ),
                ['Allow' => 'POST']
            );
        }

        $effectiveMaxBytes = min($this->maxBodyBytes, $this->verifier->getMaxBodyBytes());

        $contentLengthHeaders = $request->headers->all('Content-Length');
        if ($contentLengthHeaders !== []) {
            $distinctLengths = [];
            foreach ($contentLengthHeaders as $rawLength) {
                if (!is_string($rawLength)) {
                    return self::problemResponse(
                        ProblemDetails::fromCode(
                            400,
                            'invalid_content_length',
                            'Bad Request',
                            'Invalid Content-Length header.'
                        )
                    );
                }

                $trimmedLength = trim($rawLength);
                if (preg_match('/^(?:0|[1-9][0-9]*)$/', $trimmedLength) !== 1) {
                    return self::problemResponse(
                        ProblemDetails::fromCode(
                            400,
                            'invalid_content_length',
                            'Bad Request',
                            'Invalid Content-Length header.'
                        )
                    );
                }

                $parsedLength = filter_var($trimmedLength, FILTER_VALIDATE_INT, ['options' => ['min_range' => 0]]);
                if (!is_int($parsedLength) || $parsedLength > $effectiveMaxBytes) {
                    return self::problemResponse(
                        ProblemDetails::fromCode(
                            413,
                            'payload_too_large',
                            'Payload Too Large',
                            'Webhook payload exceeds maximum permitted size.'
                        )
                    );
                }

                $distinctLengths[$parsedLength] = true;
            }

            if (count($distinctLengths) > 1) {
                return self::problemResponse(
                    ProblemDetails::fromCode(
                        400,
                        'invalid_content_length',
                        'Bad Request',
                        'Conflicting Content-Length headers are not permitted.'
                    )
                );
            }
        }

        $rawBody = self::readBoundedBody($request, $effectiveMaxBytes);
        if ($rawBody === null) {
            return self::problemResponse(
                ProblemDetails::fromCode(
                    413,
                    'payload_too_large',
                    'Payload Too Large',
                    'Webhook payload exceeds maximum permitted size.'
                )
            );
        }

        $now = ($this->clock)();

        try {
            $signatureHeader = WebhookVerifier::extractSignatureHeader($request->headers->all());
            $verified = $this->verifier->verifyAndParseWithMatchedSecrets($rawBody, $signatureHeader, $now);
            $this->verifier->assertEnvironmentParity(
                $verified['payload'],
                $verified['matched_secrets'],
                $this->apiKey,
                $this->expectedEnvironment
            );
        } catch (PaymosException $exception) {
            return self::problemResponse($exception->problem);
        }

        /** @var array<string, mixed> $payload */
        $payload = $verified['payload'];
        $eventId = (string) $payload['event_id'];
        $eventType = (string) $payload['event_type'];
        $timestamp = $verified['timestamp'];

        $claimed = false;
        if ($this->deduplicationStore !== null) {
            try {
                $claimed = $this->deduplicationStore->claim($eventId, $this->deduplicationTtlSeconds, $now);
            } catch (\Throwable) {
                return self::problemResponse(
                    ProblemDetails::fromCode(
                        500,
                        'webhook_processing_failed',
                        'Internal Server Error',
                        'Webhook event processing failed.'
                    )
                );
            }

            if (!$claimed) {
                return self::jsonResponse(200, [
                    'received' => true,
                    'duplicate' => true,
                    'event_id' => $eventId,
                    'event_type' => $eventType,
                ]);
            }
        }

        $event = new PaymosWebhookReceivedEvent(
            $eventId,
            $eventType,
            $timestamp,
            $payload,
            $rawBody
        );

        try {
            $this->eventDispatcher->dispatch($event);
        } catch (\Throwable) {
            if ($claimed && $this->deduplicationStore !== null) {
                try {
                    $this->deduplicationStore->release($eventId);
                } catch (\Throwable) {
                    // Fail closed to uniform 500 RFC 9457 response without leaking storage errors.
                }
            }

            return self::problemResponse(
                ProblemDetails::fromCode(
                    500,
                    'webhook_processing_failed',
                    'Internal Server Error',
                    'Webhook event processing failed.'
                )
            );
        }

        return self::jsonResponse(200, [
            'received' => true,
            'duplicate' => false,
            'event_id' => $eventId,
            'event_type' => $eventType,
        ]);
    }

    /**
     * Read the raw HTTP request body bounded to $maxBytes without buffering unbounded streams.
     *
     * Returns null if the body exceeds $maxBytes.
     */
    private static function readBoundedBody(Request $request, int $maxBytes): ?string
    {
        $limit = $maxBytes + 1;
        $stream = $request->getContent(true);

        if (is_resource($stream)) {
            $buffer = '';
            $bytesRead = 0;

            while (!feof($stream) && $bytesRead < $limit) {
                $chunk = fread($stream, min(8192, $limit - $bytesRead));
                if ($chunk === false || $chunk === '') {
                    break;
                }
                $buffer .= $chunk;
                $bytesRead += strlen($chunk);
            }

            return $bytesRead > $maxBytes ? null : $buffer;
        }

        $content = (string) $request->getContent();

        return strlen($content) > $maxBytes ? null : $content;
    }

    /**
     * @param array<string, string> $extraHeaders
     */
    private static function problemResponse(ProblemDetails $problem, array $extraHeaders = []): Response
    {
        return new Response(
            $problem->toJson(),
            $problem->status,
            ProblemDetails::responseHeaders($extraHeaders)
        );
    }

    /**
     * @param array<string, mixed> $data
     */
    private static function jsonResponse(int $status, array $data): Response
    {
        $json = json_encode(
            $data,
            JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE
        );

        return new Response(
            $json,
            $status,
            [
                'Content-Type' => 'application/json; charset=utf-8',
                'X-Content-Type-Options' => 'nosniff',
                'Cache-Control' => 'no-store',
            ]
        );
    }
}
