<?php

declare(strict_types=1);

namespace Paymos\ContaoBundle\Core;

/**
 * Fail-closed zero-oracle verifier for Paymos X-Webhook-Signature deliveries.
 *
 * Supports:
 * - Constant-time HMAC-SHA256 verification via hash_equals()
 * - Multiple v1 signatures (max 10 per header) and dual configured secrets for 24h rotation
 * - Configurable replay-skew window (1-3600s, default 300s)
 * - Fail-closed uniform 401 invalid_webhook_signature error with zero secret-presence or timestamp oracle
 * - 2 MiB raw body size cap (413) and depth-bounded JSON decoding
 */
final class WebhookVerifier
{
    /** @var list<string> */
    private array $secrets;
    private int $toleranceSeconds;
    private int $maxBodyBytes;
    private string $apiKey;
    private string $expectedEnvironment;

    /** @var callable(): int */
    private $clock;

    /**
     * @param string|list<string|null>|null $secrets             Primary webhook secret or list of active secrets (e.g. primary + previous).
     * @param callable(): int|null          $clock               Optional Unix-seconds clock for deterministic tests.
     * @param string|null                   $apiKey              Optional configured Paymos API key for webhook environment parity.
     * @param string|null                   $expectedEnvironment Optional explicit environment guard ("live" or "sandbox").
     */
    public function __construct(
        string|array|null $secrets,
        int $toleranceSeconds = Constants::DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
        int $maxBodyBytes = Constants::MAX_WEBHOOK_BODY_BYTES,
        ?callable $clock = null,
        ?string $apiKey = null,
        ?string $expectedEnvironment = null
    ) {
        if (
            $toleranceSeconds < Constants::MIN_WEBHOOK_TOLERANCE_SECONDS
            || $toleranceSeconds > Constants::MAX_WEBHOOK_TOLERANCE_SECONDS
        ) {
            throw PaymosException::fromCode(
                400,
                'invalid_webhook_tolerance',
                'Invalid Webhook Tolerance',
                'Webhook tolerance must be between '
                    . Constants::MIN_WEBHOOK_TOLERANCE_SECONDS
                    . ' and '
                    . Constants::MAX_WEBHOOK_TOLERANCE_SECONDS
                    . ' seconds.'
            );
        }
        if ($maxBodyBytes < 64 || $maxBodyBytes > Constants::MAX_WEBHOOK_BODY_BYTES) {
            throw PaymosException::fromCode(
                400,
                'invalid_max_body_bytes',
                'Invalid Webhook Body Limit',
                'Webhook body size limit is out of permitted bounds.'
            );
        }

        $rawList = is_array($secrets) ? $secrets : ($secrets === null ? [] : [$secrets]);
        $cleanSecrets = [];
        foreach ($rawList as $candidate) {
            if (!is_string($candidate)) {
                continue;
            }
            if (preg_match('/[\x00-\x1F\x7F]/', $candidate) === 1) {
                throw PaymosException::fromCode(
                    400,
                    'invalid_webhook_secret',
                    'Invalid Webhook Secret',
                    'Webhook secret must not contain control characters.'
                );
            }
            $trimmed = trim($candidate);
            if ($trimmed === '') {
                continue;
            }
            if (preg_match('/\s/', $trimmed) === 1) {
                throw PaymosException::fromCode(
                    400,
                    'invalid_webhook_secret',
                    'Invalid Webhook Secret',
                    'Webhook secret must not contain whitespace or control characters.'
                );
            }
            $cleanSecrets[] = $trimmed;
        }

        $this->secrets = array_values(array_unique($cleanSecrets));
        $this->toleranceSeconds = $toleranceSeconds;
        $this->maxBodyBytes = $maxBodyBytes;
        $this->clock = $clock ?? static fn(): int => time();
        $this->apiKey = is_string($apiKey) ? trim($apiKey) : '';
        $this->expectedEnvironment = is_string($expectedEnvironment) ? trim($expectedEnvironment) : '';
    }

    public function hasSecrets(): bool
    {
        return $this->secrets !== [];
    }

    public function getToleranceSeconds(): int
    {
        return $this->toleranceSeconds;
    }

    public function getMaxBodyBytes(): int
    {
        return $this->maxBodyBytes;
    }

    public function getApiKey(): string
    {
        return $this->apiKey;
    }

    public function getExpectedEnvironment(): string
    {
        return $this->expectedEnvironment;
    }

    /**
     * Infer expected is_test flag from a Paymos API key prefix (pk_live_/rk_live_ -> false, pk_test_/rk_test_ -> true).
     */
    public static function inferApiKeyIsTest(?string $apiKey): ?bool
    {
        if (!is_string($apiKey)) {
            return null;
        }
        $trimmed = trim($apiKey);
        if (str_starts_with($trimmed, 'pk_live_') || str_starts_with($trimmed, 'rk_live_')) {
            return false;
        }
        if (str_starts_with($trimmed, 'pk_test_') || str_starts_with($trimmed, 'rk_test_')) {
            return true;
        }

        return null;
    }

    /**
     * Infer expected is_test flag from an explicit webhook signing secret prefix (whsec_live_ -> false, whsec_test_ -> true).
     */
    public static function inferWebhookSecretIsTest(?string $secret): ?bool
    {
        if (!is_string($secret)) {
            return null;
        }
        $trimmed = trim($secret);
        if (str_starts_with($trimmed, 'whsec_live_')) {
            return false;
        }
        if (str_starts_with($trimmed, 'whsec_test_')) {
            return true;
        }

        return null;
    }

    /**
     * Infer expected is_test flag from an explicit environment setting ("live"/"production" -> false, "sandbox"/"test" -> true).
     */
    public static function inferEnvironmentIsTest(?string $environment): ?bool
    {
        if (!is_string($environment)) {
            return null;
        }
        $normalized = strtolower(trim($environment));
        if ($normalized === '') {
            return null;
        }
        if ($normalized === 'live' || $normalized === 'production') {
            return false;
        }
        if ($normalized === 'sandbox' || $normalized === 'test') {
            return true;
        }

        throw PaymosException::fromCode(
            403,
            'environment_mismatch',
            'Forbidden',
            'Webhook environment does not match configured Paymos environment.'
        );
    }

    /**
     * Extract the single canonical X-Webhook-Signature header value from an HTTP header map.
     *
     * Fails closed with uniform 401 invalid_webhook_signature if the header is missing, empty,
     * or duplicated (multiple header lines or array entries). Never accepts non-canonical header aliases.
     *
     * @param array<string, string|list<string|null>> $headers
     */
    public static function extractSignatureHeader(array $headers): string
    {
        $matches = [];
        foreach ($headers as $name => $value) {
            if (strtolower(trim((string) $name)) !== 'x-webhook-signature') {
                continue;
            }
            if (is_array($value)) {
                if (count($value) !== 1) {
                    throw new PaymosException(ProblemDetails::invalidSignature());
                }
                $first = reset($value);
                $matches[] = is_string($first) ? $first : '';
            } else {
                $matches[] = (string) $value;
            }
        }

        if (count($matches) !== 1) {
            throw new PaymosException(ProblemDetails::invalidSignature());
        }

        $header = trim($matches[0]);
        if ($header === '') {
            throw new PaymosException(ProblemDetails::invalidSignature());
        }

        return $header;
    }

    /**
     * Compute a canonical X-Webhook-Signature header value for testing or tooling.
     */
    public static function sign(string $rawBody, string $secret, int $timestamp): string
    {
        $trimmedSecret = trim($secret);
        if ($trimmedSecret === '' || preg_match('/[\x00-\x1F\x7F\s]/', $trimmedSecret) === 1) {
            throw PaymosException::fromCode(
                400,
                'invalid_webhook_secret',
                'Invalid Webhook Secret',
                'Webhook secret is required and must not contain whitespace or control characters.'
            );
        }
        if ($timestamp < 1) {
            throw PaymosException::fromCode(
                400,
                'invalid_timestamp',
                'Invalid Timestamp',
                'Webhook signature timestamp must be a positive Unix epoch.'
            );
        }

        $digest = hash_hmac('sha256', $timestamp . '.' . $rawBody, $trimmedSecret);

        return 't=' . $timestamp . ',v1=' . $digest;
    }

    /**
     * Strictly verify a raw webhook payload against X-Webhook-Signature.
     *
     * Returns verified metadata on success. Throws PaymosException with RFC 9457
     * ProblemDetails (413 for oversized body, uniform zero-oracle 401 invalid_webhook_signature
     * for every signature, timestamp, header, or unconfigured-secret failure).
     *
     * @return array{timestamp:int, matched_signatures:int}
     */
    public function verifyStrict(string $rawBody, string $signatureHeader, ?int $now = null): array
    {
        $verified = $this->verifyStrictInternal($rawBody, $signatureHeader, $now);

        return [
            'timestamp' => $verified['timestamp'],
            'matched_signatures' => $verified['matched_signatures'],
        ];
    }

    /**
     * @return array{timestamp:int, matched_signatures:int, matched_secrets:list<string>}
     */
    private function verifyStrictInternal(string $rawBody, string $signatureHeader, ?int $now = null): array
    {
        if (strlen($rawBody) > $this->maxBodyBytes) {
            throw PaymosException::fromCode(
                413,
                'payload_too_large',
                'Payload Too Large',
                'Webhook payload exceeds maximum permitted size.'
            );
        }

        $currentTime = $now ?? ($this->clock)();
        $parsed = self::tryParseSignatureHeader($signatureHeader);

        if ($parsed === null) {
            $dummy = hash_hmac('sha256', $currentTime . '.' . $rawBody, $this->secrets[0] ?? 'unconfigured');
            hash_equals($dummy, str_repeat('0', 64));
            throw new PaymosException(ProblemDetails::invalidSignature());
        }

        $timestamp = $parsed['timestamp'];
        $signatures = $parsed['signatures'];
        $withinWindow = abs($currentTime - $timestamp) <= $this->toleranceSeconds;

        if ($this->secrets === []) {
            $dummy = hash_hmac('sha256', $timestamp . '.' . $rawBody, 'unconfigured');
            hash_equals($dummy, $signatures[0]);
            throw new PaymosException(ProblemDetails::invalidSignature());
        }

        $signedPayload = $timestamp . '.' . $rawBody;
        $matchedCount = 0;
        $matchedSecrets = [];

        // Evaluate all configured secrets against all v1 signatures unconditionally without early exit
        // before enforcing the replay window so expired timestamps match invalid-signature timing across secret counts.
        foreach ($this->secrets as $secret) {
            $expected = hash_hmac('sha256', $signedPayload, $secret);
            $secretMatched = false;
            foreach ($signatures as $candidate) {
                if (hash_equals($expected, $candidate)) {
                    $matchedCount++;
                    $secretMatched = true;
                }
            }
            if ($secretMatched) {
                $matchedSecrets[] = $secret;
            }
        }

        if (!$withinWindow || $matchedCount === 0) {
            throw new PaymosException(ProblemDetails::invalidSignature());
        }

        return [
            'timestamp' => $timestamp,
            'matched_signatures' => $matchedCount,
            'matched_secrets' => $matchedSecrets,
        ];
    }

    /**
     * Boolean convenience wrapper around verifyStrict().
     */
    public function verify(string $rawBody, string $signatureHeader, ?int $now = null): bool
    {
        try {
            $this->verifyStrict($rawBody, $signatureHeader, $now);

            return true;
        } catch (PaymosException) {
            return false;
        }
    }

    /**
     * Verify exact raw bytes FIRST, then depth-bounded JSON decode and validate
     * the Paymos webhook envelope schema, returning both signature metadata and payload.
     *
     * Preserves default backwards-compatible behavior for standalone conformance tests.
     *
     * @param list<int> $allowedVersions Supported envelope schema versions (default: [1, 2]).
     * @return array{timestamp:int, matched_signatures:int, payload:array<string, mixed>}
     */
    public function verifyAndParseWithMetadata(
        string $rawBody,
        string $signatureHeader,
        ?int $now = null,
        array $allowedVersions = [1, 2]
    ): array {
        $verified = $this->verifyAndParseWithMatchedSecrets($rawBody, $signatureHeader, $now, $allowedVersions);

        return [
            'timestamp' => $verified['timestamp'],
            'matched_signatures' => $verified['matched_signatures'],
            'payload' => $verified['payload'],
        ];
    }

    /**
     * Verify exact raw bytes FIRST, then depth-bounded JSON decode and validate
     * the Paymos webhook envelope schema, also returning the matched signing secret(s)
     * so HTTP controllers can enforce environment parity before dedup/event dispatch.
     *
     * @param list<int> $allowedVersions Supported envelope schema versions (default: [1, 2]).
     * @return array{timestamp:int, matched_signatures:int, matched_secrets:list<string>, payload:array<string, mixed>}
     */
    public function verifyAndParseWithMatchedSecrets(
        string $rawBody,
        string $signatureHeader,
        ?int $now = null,
        array $allowedVersions = [1, 2]
    ): array {
        $verified = $this->verifyStrictInternal($rawBody, $signatureHeader, $now);

        if (trim($rawBody) === '') {
            throw PaymosException::fromCode(
                400,
                'invalid_webhook_payload',
                'Bad Request',
                'Webhook body must be a non-empty JSON object.'
            );
        }

        try {
            $decodedObject = json_decode($rawBody, false, Constants::MAX_JSON_DEPTH, JSON_THROW_ON_ERROR);
            $decoded = json_decode($rawBody, true, Constants::MAX_JSON_DEPTH, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            throw PaymosException::fromCode(
                400,
                'invalid_webhook_json',
                'Bad Request',
                'Webhook body is not valid JSON or exceeds maximum nesting depth.'
            );
        }

        if (!($decodedObject instanceof \stdClass) || !is_array($decoded) || $decoded === []) {
            throw PaymosException::fromCode(
                400,
                'invalid_webhook_payload',
                'Bad Request',
                'Webhook payload must be a JSON object.'
            );
        }

        $eventId = $decoded['event_id'] ?? null;
        if (
            !is_string($eventId)
            || $eventId === ''
            || $eventId !== trim($eventId)
            || preg_match('/[\x00-\x1F\x7F\s]/', $eventId) === 1
            || strlen($eventId) > 128
        ) {
            throw PaymosException::fromCode(
                400,
                'invalid_webhook_envelope',
                'Bad Request',
                'Webhook payload requires a valid string event_id.'
            );
        }

        $eventType = $decoded['event_type'] ?? null;
        if (!is_string($eventType) || preg_match('/^[a-z0-9._-]{3,128}$/', $eventType) !== 1) {
            throw PaymosException::fromCode(
                400,
                'invalid_webhook_envelope',
                'Bad Request',
                'Webhook payload requires a valid string event_type.'
            );
        }

        $version = $decoded['version'] ?? null;
        if (!is_int($version) || !in_array($version, $allowedVersions, true)) {
            throw PaymosException::fromCode(
                400,
                'unsupported_webhook_version',
                'Bad Request',
                'Webhook payload schema version is missing or unsupported.'
            );
        }

        $occurredAt = $decoded['occurred_at'] ?? null;
        if (!is_int($occurredAt) || $occurredAt < 0) {
            throw PaymosException::fromCode(
                400,
                'invalid_webhook_envelope',
                'Bad Request',
                'Webhook payload requires a non-negative integer occurred_at timestamp.'
            );
        }

        if (!property_exists($decodedObject, 'data') || !($decodedObject->data instanceof \stdClass)) {
            throw PaymosException::fromCode(
                400,
                'invalid_webhook_envelope',
                'Bad Request',
                'Webhook payload requires an object data field.'
            );
        }

        return [
            'timestamp' => $verified['timestamp'],
            'matched_signatures' => $verified['matched_signatures'],
            'matched_secrets' => $verified['matched_secrets'],
            'payload' => $decoded,
        ];
    }

    /**
     * Enforce fail-closed environment parity across configured API key, explicit environment,
     * matched webhook secret prefix (whsec_live_ / whsec_test_), and strict boolean data.is_test.
     *
     * Throws HTTP 403 environment_mismatch on any credential conflict or payload mismatch.
     *
     * @param array<string, mixed> $payload
     * @param list<string>         $matchedSecrets
     */
    public function assertEnvironmentParity(
        array $payload,
        array $matchedSecrets = [],
        ?string $apiKey = null,
        ?string $expectedEnvironment = null
    ): void {
        /** @var list<bool> $expectations */
        $expectations = [];

        foreach ([$this->apiKey, $apiKey] as $candidateKey) {
            $inferred = self::inferApiKeyIsTest($candidateKey);
            if ($inferred !== null) {
                $expectations[] = $inferred;
            }
        }

        foreach ([$this->expectedEnvironment, $expectedEnvironment] as $candidateEnv) {
            $inferred = self::inferEnvironmentIsTest($candidateEnv);
            if ($inferred !== null) {
                $expectations[] = $inferred;
            }
        }

        foreach ($matchedSecrets as $secret) {
            $inferred = self::inferWebhookSecretIsTest($secret);
            if ($inferred !== null) {
                $expectations[] = $inferred;
            }
        }

        if ($expectations === []) {
            return;
        }

        $expectedIsTest = $expectations[0];
        foreach ($expectations as $item) {
            if ($item !== $expectedIsTest) {
                throw PaymosException::fromCode(
                    403,
                    'environment_mismatch',
                    'Forbidden',
                    'Webhook environment does not match configured Paymos environment.'
                );
            }
        }

        $data = $payload['data'] ?? null;
        if (
            !is_array($data)
            || !array_key_exists('is_test', $data)
            || !is_bool($data['is_test'])
            || $data['is_test'] !== $expectedIsTest
        ) {
            throw PaymosException::fromCode(
                403,
                'environment_mismatch',
                'Forbidden',
                'Webhook payload environment does not match configured Paymos environment.'
            );
        }
    }

    /**
     * Verify exact raw bytes FIRST, then return the decoded and validated webhook envelope.
     *
     * @param list<int> $allowedVersions Supported envelope schema versions (default: [1, 2]).
     * @return array<string, mixed>
     */
    public function verifyAndParse(
        string $rawBody,
        string $signatureHeader,
        ?int $now = null,
        array $allowedVersions = [1, 2]
    ): array {
        return $this->verifyAndParseWithMetadata($rawBody, $signatureHeader, $now, $allowedVersions)['payload'];
    }

    /**
     * Convenience entry point accepting an HTTP header map directly.
     *
     * @param array<string, string|list<string|null>> $headers
     * @param list<int> $allowedVersions
     * @return array<string, mixed>
     */
    public function verifyAndParseFromHeaders(
        string $rawBody,
        array $headers,
        ?int $now = null,
        array $allowedVersions = [1, 2]
    ): array {
        $signatureHeader = self::extractSignatureHeader($headers);

        return $this->verifyAndParse($rawBody, $signatureHeader, $now, $allowedVersions);
    }

    /**
     * Strictly parse a Paymos X-Webhook-Signature header: t={unix},v1={64-lower-hex}[,v1=...].
     *
     * Throws uniform 401 invalid_webhook_signature on any syntax violation.
     *
     * @return array{timestamp:int, signatures:list<string>}
     */
    public static function parseSignatureHeader(string $signatureHeader): array
    {
        $parsed = self::tryParseSignatureHeader($signatureHeader);
        if ($parsed === null) {
            throw new PaymosException(ProblemDetails::invalidSignature());
        }

        return $parsed;
    }

    /**
     * @return array{timestamp:int, signatures:list<string>}|null
     */
    private static function tryParseSignatureHeader(string $signatureHeader): ?array
    {
        if (strlen($signatureHeader) > Constants::MAX_WEBHOOK_HEADER_BYTES) {
            return null;
        }

        if (preg_match('/[\x00-\x1F\x7F]/', $signatureHeader) === 1) {
            return null;
        }

        $header = trim($signatureHeader);
        if ($header === '' || strlen($header) > Constants::MAX_WEBHOOK_HEADER_BYTES) {
            return null;
        }

        $timestamp = null;
        $signatures = [];
        $parts = explode(',', $header, Constants::MAX_WEBHOOK_HEADER_SEGMENTS + 2);
        if (count($parts) > Constants::MAX_WEBHOOK_HEADER_SEGMENTS) {
            return null;
        }

        foreach ($parts as $rawPart) {
            $part = trim($rawPart);
            if ($part === '' || !str_contains($part, '=')) {
                return null;
            }

            [$key, $value] = explode('=', $part, 2);

            if ($key === '' || $value === '' || preg_match('/\s/', $key) === 1 || preg_match('/\s/', $value) === 1) {
                return null;
            }

            if ($key === 't') {
                if ($timestamp !== null) {
                    return null;
                }
                if (preg_match('/^[1-9][0-9]*$/', $value) !== 1) {
                    return null;
                }
                $parsedTs = filter_var($value, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
                if (!is_int($parsedTs)) {
                    return null;
                }
                $timestamp = $parsedTs;
            } elseif ($key === 'v1') {
                if (preg_match('/^[0-9a-f]{64}$/', $value) !== 1) {
                    return null;
                }
                if (count($signatures) >= Constants::MAX_WEBHOOK_SIGNATURES_PER_HEADER) {
                    return null;
                }
                $signatures[] = $value;
            } elseif (preg_match('/^[a-z][a-z0-9_]{0,15}$/', $key) !== 1) {
                return null;
            }
        }

        if ($timestamp === null || $signatures === []) {
            return null;
        }

        return [
            'timestamp' => $timestamp,
            'signatures' => $signatures,
        ];
    }
}
