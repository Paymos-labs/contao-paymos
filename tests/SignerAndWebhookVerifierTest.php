<?php

declare(strict_types=1);

namespace Paymos\ContaoBundle\Tests;

use Paymos\ContaoBundle\Core\Constants;
use Paymos\ContaoBundle\Core\PaymosException;
use Paymos\ContaoBundle\Core\ProblemDetails;
use Paymos\ContaoBundle\Core\Signer;
use Paymos\ContaoBundle\Core\WebhookVerifier;
use PHPUnit\Framework\TestCase;

final class SignerAndWebhookVerifierTest extends TestCase
{
    public function testSignerRejectsWidgetKeyUnknownPrefixAndEnvMismatch(): void
    {
        try {
            Signer::buildAuthorizationHeader('wgt_public_abc', 'sk_test_secret', '1700000000', 'GET', '/v1/invoices');
            self::fail('Expected widget key to be rejected.');
        } catch (PaymosException $e) {
            self::assertSame('widget_key_not_allowed', $e->problem->code);
        }

        try {
            Signer::buildAuthorizationHeader('xx_live_abc', 'sk_live_secret', '1700000000', 'GET', '/v1/invoices');
            self::fail('Expected unknown prefix key to be rejected.');
        } catch (PaymosException $e) {
            self::assertSame('invalid_api_key', $e->problem->code);
        }

        try {
            Signer::buildAuthorizationHeader('pk_live_abc', 'sk_test_secret', '1700000000', 'GET', '/v1/invoices');
            self::fail('Expected live key + test secret mismatch to be rejected.');
        } catch (PaymosException $e) {
            self::assertSame('api_key_environment_mismatch', $e->problem->code);
        }

        try {
            Signer::buildAuthorizationHeader('rk_test_abc', 'sk_live_secret', '1700000000', 'GET', '/v1/balances');
            self::fail('Expected test key + live secret mismatch to be rejected.');
        } catch (PaymosException $e) {
            self::assertSame('api_key_environment_mismatch', $e->problem->code);
        }
    }

    public function testSignerRejectsPathTraversalQueryFragmentAndBadTimestamp(): void
    {
        try {
            Signer::canonicalString('1700000000', 'GET', '/v1/../balances');
            self::fail('Expected path traversal to be rejected.');
        } catch (PaymosException $e) {
            self::assertSame('invalid_path', $e->problem->code);
        }

        try {
            Signer::canonicalString('01700000000', 'GET', '/v1/time');
            self::fail('Expected leading-zero timestamp to be rejected.');
        } catch (PaymosException $e) {
            self::assertSame('invalid_timestamp', $e->problem->code);
        }

        try {
            Signer::buildSignedHeaders('pk_test_key', 'sk_test_secret', "1700000000\r\n", 'GET', '/v1/invoices');
            self::fail('Expected CRLF timestamp to be rejected without trimming.');
        } catch (PaymosException $e) {
            self::assertSame('invalid_timestamp', $e->problem->code);
        }

        try {
            Signer::canonicalString('1700000000', 'GET', '/v1/invoices', '?limit=1#frag');
            self::fail('Expected fragment inside query string to be rejected.');
        } catch (PaymosException $e) {
            self::assertSame('invalid_query', $e->problem->code);
        }
    }

    public function testWebhookVerifierZeroOracleUniform401AcrossAllFailureModes(): void
    {
        $expectedProblem = ProblemDetails::invalidSignature()->toArray();
        $body = '{"event_id":"evt_zero","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}';
        $validSig = WebhookVerifier::sign($body, 'whsec_primary', 1700000000);

        $cases = [
            'empty_secrets' => static function () use ($body, $validSig): void {
                $v = new WebhookVerifier([], 300);
                $v->verifyStrict($body, $validSig, 1700000000);
            },
            'blank_secret_string' => static function () use ($body, $validSig): void {
                $v = new WebhookVerifier('', 300);
                $v->verifyStrict($body, $validSig, 1700000000);
            },
            'null_secret' => static function () use ($body, $validSig): void {
                $v = new WebhookVerifier(null, 300);
                $v->verifyStrict($body, $validSig, 1700000000);
            },
            'zero_timestamp' => static function () use ($body): void {
                $v = new WebhookVerifier('whsec_primary', 300);
                $digest = hash_hmac('sha256', '0.' . $body, 'whsec_primary');
                $v->verifyStrict($body, 't=0,v1=' . $digest, 0);
            },
            'oversized_header_bytes' => static function () use ($body): void {
                $v = new WebhookVerifier('whsec_primary', 300);
                $digest = hash_hmac('sha256', '1700000000.' . $body, 'whsec_primary');
                $padding = str_repeat('a', Constants::MAX_WEBHOOK_HEADER_BYTES);
                $v->verifyStrict($body, 't=1700000000,v1=' . $digest . ',ext=' . $padding, 1700000000);
            },
            'too_many_header_segments' => static function () use ($body): void {
                $v = new WebhookVerifier('whsec_primary', 300);
                $digest = hash_hmac('sha256', '1700000000.' . $body, 'whsec_primary');
                $extras = [];
                for ($i = 0; $i < Constants::MAX_WEBHOOK_HEADER_SEGMENTS - 1; $i++) {
                    $extras[] = 'x' . $i . '=1';
                }
                // 1 (t) + 1 (v1) + 31 (extras) = 33 segments > MAX_WEBHOOK_HEADER_SEGMENTS (32)
                $header = 't=1700000000,v1=' . $digest . ',' . implode(',', $extras);
                $v->verifyStrict($body, $header, 1700000000);
            },
            'expired_timestamp' => static function () use ($body, $validSig): void {
                $v = new WebhookVerifier('whsec_primary', 300);
                $v->verifyStrict($body, $validSig, 1700000301);
            },
            'future_timestamp' => static function () use ($body, $validSig): void {
                $v = new WebhookVerifier('whsec_primary', 300);
                $v->verifyStrict($body, $validSig, 1699999699);
            },
            'wrong_hmac' => static function () use ($body): void {
                $v = new WebhookVerifier('whsec_primary', 300);
                $wrong = WebhookVerifier::sign($body, 'whsec_other', 1700000000);
                $v->verifyStrict($body, $wrong, 1700000000);
            },
            'malformed_header' => static function () use ($body): void {
                $v = new WebhookVerifier('whsec_primary', 300);
                $v->verifyStrict($body, 'not-a-valid-header', 1700000000);
            },
            'invalid_timestamp_format' => static function () use ($body): void {
                $v = new WebhookVerifier('whsec_primary', 300);
                $v->verifyStrict($body, 't=abc,v1=' . str_repeat('a', 64), 1700000000);
            },
            'uppercase_hex_digest' => static function () use ($body): void {
                $v = new WebhookVerifier('whsec_primary', 300);
                $digest = strtoupper(hash_hmac('sha256', '1700000000.' . $body, 'whsec_primary'));
                $v->verifyStrict($body, 't=1700000000,v1=' . $digest, 1700000000);
            },
            'duplicate_timestamp_param' => static function () use ($body): void {
                $v = new WebhookVerifier('whsec_primary', 300);
                $digest = hash_hmac('sha256', '1700000000.' . $body, 'whsec_primary');
                $v->verifyStrict($body, 't=1700000000,t=1700000000,v1=' . $digest, 1700000000);
            },
            'eleven_v1_signatures' => static function () use ($body): void {
                $v = new WebhookVerifier('whsec_primary', 300);
                $validDigest = hash_hmac('sha256', '1700000000.' . $body, 'whsec_primary');
                $sigs = array_fill(0, 10, str_repeat('a', 64));
                $sigs[] = $validDigest;
                $header = 't=1700000000,v1=' . implode(',v1=', $sigs);
                $v->verifyStrict($body, $header, 1700000000);
            },
            'missing_header' => static function () use ($body): void {
                $v = new WebhookVerifier('whsec_primary', 300);
                $v->verifyAndParseFromHeaders($body, ['X-Other-Signature' => 't=1700000000,v1=' . str_repeat('a', 64)], 1700000000);
            },
            'duplicate_headers' => static function () use ($body, $validSig): void {
                $v = new WebhookVerifier('whsec_primary', 300);
                $v->verifyAndParseFromHeaders($body, ['X-Webhook-Signature' => [$validSig, $validSig]], 1700000000);
            },
        ];

        foreach ($cases as $name => $fn) {
            try {
                $fn();
                self::fail('Expected uniform 401 invalid_webhook_signature for case: ' . $name);
            } catch (PaymosException $e) {
                self::assertSame(401, $e->problem->status, 'Status mismatch for ' . $name);
                self::assertSame('invalid_webhook_signature', $e->problem->code, 'Code mismatch for ' . $name);
                self::assertSame($expectedProblem, $e->problem->toArray(), 'Zero-oracle payload mismatch for ' . $name);
            }
        }
    }

    public function testWebhookVerifierDualSecretRotationAndTenSignatureLimit(): void
    {
        $body = '{"event_id":"evt_rot","event_type":"invoice.paid_over","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_rot"}}';
        $verifier = new WebhookVerifier(['whsec_new_secret', 'whsec_old_secret'], 300);

        $oldHeader = WebhookVerifier::sign($body, 'whsec_old_secret', 1700000000);
        self::assertTrue($verifier->verify($body, $oldHeader, 1700000000));

        $newHeader = WebhookVerifier::sign($body, 'whsec_new_secret', 1700000000);
        self::assertTrue($verifier->verify($body, $newHeader, 1700000000));

        // Exactly 10 v1 digests (9 decoys + 1 valid) is accepted
        $validDigest = hash_hmac('sha256', '1700000000.' . $body, 'whsec_new_secret');
        $tenHeader = 't=1700000000,v1=' . implode(',v1=', array_merge(array_fill(0, 9, str_repeat('0', 64)), [$validDigest]));
        $meta = $verifier->verifyStrict($body, $tenHeader, 1700000000);
        self::assertSame(1, $meta['matched_signatures']);

        // Exactly 32 header segments is accepted (1 t + 1 v1 + 30 extra metadata segments)
        $extras = [];
        for ($i = 0; $i < Constants::MAX_WEBHOOK_HEADER_SEGMENTS - 2; $i++) {
            $extras[] = 'x' . $i . '=1';
        }
        $thirtyTwoHeader = 't=1700000000,v1=' . $validDigest . ',' . implode(',', $extras);
        self::assertTrue($verifier->verify($body, $thirtyTwoHeader, 1700000000));
    }

    public function testEnvelopeRejectsUntrimmedFieldsAndArrayDataWhileAllowingEmptyObjectData(): void
    {
        $verifier = new WebhookVerifier('whsec_primary', 300);

        // Empty JSON object "data": {} is valid
        $emptyObjBody = '{"event_id":"evt_empty_obj","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}';
        $emptyObjSig = WebhookVerifier::sign($emptyObjBody, 'whsec_primary', 1700000000);
        $parsed = $verifier->verifyAndParse($emptyObjBody, $emptyObjSig, 1700000000);
        self::assertSame([], $parsed['data']);

        // JSON array "data": [] is rejected
        $arrayDataBody = '{"event_id":"evt_arr_data","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":[]}';
        try {
            $verifier->verifyAndParse($arrayDataBody, WebhookVerifier::sign($arrayDataBody, 'whsec_primary', 1700000000), 1700000000);
            self::fail('Expected array data field to be rejected.');
        } catch (PaymosException $e) {
            self::assertSame('invalid_webhook_envelope', $e->problem->code);
        }

        // Leading/trailing whitespace in event_id or event_type is rejected
        $untrimmedIdBody = '{"event_id":" evt_ws ","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}';
        try {
            $verifier->verifyAndParse($untrimmedIdBody, WebhookVerifier::sign($untrimmedIdBody, 'whsec_primary', 1700000000), 1700000000);
            self::fail('Expected untrimmed event_id to be rejected.');
        } catch (PaymosException $e) {
            self::assertSame('invalid_webhook_envelope', $e->problem->code);
        }

        $untrimmedTypeBody = '{"event_id":"evt_ws_type","event_type":"invoice.paid ","version":1,"occurred_at":1700000000,"data":{}}';
        try {
            $verifier->verifyAndParse($untrimmedTypeBody, WebhookVerifier::sign($untrimmedTypeBody, 'whsec_primary', 1700000000), 1700000000);
            self::fail('Expected untrimmed event_type to be rejected.');
        } catch (PaymosException $e) {
            self::assertSame('invalid_webhook_envelope', $e->problem->code);
        }

        // WebhookVerifier::sign rejects timestamp 0
        try {
            WebhookVerifier::sign($emptyObjBody, 'whsec_primary', 0);
            self::fail('Expected timestamp 0 to be rejected in sign().');
        } catch (PaymosException $e) {
            self::assertSame('invalid_timestamp', $e->problem->code);
        }
    }

    public function testWebhookVerifierBodySizeCapAndToleranceBounds(): void
    {
        $verifier = new WebhookVerifier('whsec_primary', 300);
        $oversized = str_repeat('x', Constants::MAX_WEBHOOK_BODY_BYTES + 1);
        $header = WebhookVerifier::sign('small', 'whsec_primary', 1700000000);

        try {
            $verifier->verifyStrict($oversized, $header, 1700000000);
            self::fail('Expected 413 payload_too_large.');
        } catch (PaymosException $e) {
            self::assertSame(413, $e->problem->status);
            self::assertSame('payload_too_large', $e->problem->code);
        }

        // Tolerance boundaries: 1 and 3600 valid, 0 and 3601 rejected
        self::assertSame(1, (new WebhookVerifier('whsec_primary', 1))->getToleranceSeconds());
        self::assertSame(3600, (new WebhookVerifier('whsec_primary', 3600))->getToleranceSeconds());

        foreach ([0, -10, 3601] as $badTolerance) {
            try {
                new WebhookVerifier('whsec_primary', $badTolerance);
                self::fail('Expected invalid_webhook_tolerance for ' . $badTolerance);
            } catch (PaymosException $e) {
                self::assertSame('invalid_webhook_tolerance', $e->problem->code);
            }
        }
    }

    public function testRawBodyTamperingBreaksVerification(): void
    {
        $body = '{"event_id":"evt_raw","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}';
        $tampered = '{"event_id":"evt_raw", "event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}';
        $verifier = new WebhookVerifier('whsec_primary', 300);
        $header = WebhookVerifier::sign($body, 'whsec_primary', 1700000000);

        self::assertTrue($verifier->verify($body, $header, 1700000000));
        self::assertFalse($verifier->verify($tampered, $header, 1700000000));
    }

    public function testWebhookVerifierMatchedSecretsAndEnvironmentParityHelper(): void
    {
        $now = 1700000000;
        self::assertFalse(WebhookVerifier::inferApiKeyIsTest('pk_live_123'));
        self::assertFalse(WebhookVerifier::inferApiKeyIsTest('rk_live_123'));
        self::assertTrue(WebhookVerifier::inferApiKeyIsTest('pk_test_123'));
        self::assertTrue(WebhookVerifier::inferApiKeyIsTest('rk_test_123'));
        self::assertNull(WebhookVerifier::inferApiKeyIsTest(''));

        self::assertFalse(WebhookVerifier::inferWebhookSecretIsTest('whsec_live_123'));
        self::assertTrue(WebhookVerifier::inferWebhookSecretIsTest('whsec_test_123'));
        self::assertNull(WebhookVerifier::inferWebhookSecretIsTest('whsec_generic_123'));

        self::assertFalse(WebhookVerifier::inferEnvironmentIsTest('live'));
        self::assertFalse(WebhookVerifier::inferEnvironmentIsTest('production'));
        self::assertTrue(WebhookVerifier::inferEnvironmentIsTest('sandbox'));
        self::assertTrue(WebhookVerifier::inferEnvironmentIsTest('test'));
        self::assertNull(WebhookVerifier::inferEnvironmentIsTest(''));

        // Standalone verifyAndParse stays backwards compatible for whsec_test_* without data.is_test (PC-06)
        $bodyNoFlag = '{"event_id":"evt_compat","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}';
        $testVerifier = new WebhookVerifier(['whsec_live_primary', 'whsec_test_secondary'], 300);
        $sigSecondary = WebhookVerifier::sign($bodyNoFlag, 'whsec_test_secondary', $now);

        $compatPayload = $testVerifier->verifyAndParse($bodyNoFlag, $sigSecondary, $now);
        self::assertSame('evt_compat', $compatPayload['event_id']);

        $withMatched = $testVerifier->verifyAndParseWithMatchedSecrets($bodyNoFlag, $sigSecondary, $now);
        self::assertSame(['whsec_test_secondary'], $withMatched['matched_secrets']);

        // Enforcing parity on whsec_test_secondary rejects missing is_test with 403 environment_mismatch
        try {
            $testVerifier->assertEnvironmentParity($withMatched['payload'], $withMatched['matched_secrets']);
            self::fail('Expected 403 environment_mismatch for missing data.is_test.');
        } catch (PaymosException $e) {
            self::assertSame(403, $e->problem->status);
            self::assertSame('environment_mismatch', $e->problem->code);
        }

        // Valid sandbox payload with strict boolean is_test=true passes parity check
        $sandboxBody = '{"event_id":"evt_sbx","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_sbx","is_test":true}}';
        $sigSandbox = WebhookVerifier::sign($sandboxBody, 'whsec_test_secondary', $now);
        $parsedSandbox = $testVerifier->verifyAndParseWithMatchedSecrets($sandboxBody, $sigSandbox, $now);
        $testVerifier->assertEnvironmentParity($parsedSandbox['payload'], $parsedSandbox['matched_secrets'], 'pk_test_123', 'sandbox');
        self::assertSame(['whsec_test_secondary'], $parsedSandbox['matched_secrets']);
    }
}
