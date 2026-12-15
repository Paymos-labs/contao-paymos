<?php

declare(strict_types=1);

namespace Paymos\ContaoBundle\Tests;

use Paymos\ContaoBundle\Core\ApiClient;
use Paymos\ContaoBundle\Core\Constants;
use Paymos\ContaoBundle\Core\PaymosException;
use Paymos\ContaoBundle\Core\ProblemDetails;
use Paymos\ContaoBundle\Core\Signer;
use Paymos\ContaoBundle\Core\WebhookVerifier;
use PHPUnit\Framework\TestCase;

final class ConformanceVectorsTest extends TestCase
{
    /** @var array<string, mixed> */
    private static array $contract = [];

    public static function setUpBeforeClass(): void
    {
        $raw = file_get_contents(__DIR__ . '/Fixtures/contract.json');
        self::assertIsStringOrFail($raw);
        $decoded = json_decode($raw, true, 64, JSON_THROW_ON_ERROR);
        self::assertTrue(is_array($decoded));
        self::$contract = $decoded;
    }

    private static function assertIsStringOrFail(mixed $value): void
    {
        self::assertTrue(is_string($value) && $value !== '', 'Fixture contract.json could not be read.');
    }

    public function testContractBaseUrlAndSigningPostVector(): void
    {
        self::assertSame(Constants::API_BASE_URL, self::$contract['base_url']);

        $v = self::$contract['vectors']['post_signing'];
        self::assertSame($v['body_sha256'], Signer::hashBody($v['body']));

        $sig = Signer::sign(
            $v['api_secret'],
            $v['timestamp'],
            $v['method'],
            $v['path'],
            $v['query'],
            $v['body']
        );
        self::assertSame('AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=', $sig);
        self::assertSame($v['signature'], $sig);

        $headers = Signer::buildSignedHeaders(
            $v['api_key'],
            $v['api_secret'],
            $v['timestamp'],
            $v['method'],
            $v['path'],
            $v['query'],
            $v['body']
        );
        self::assertSame($v['authorization'], $headers['Authorization']);
        self::assertSame($v['timestamp'], $headers['X-Request-Timestamp']);
    }

    public function testSigningPostEmptyBodyVector(): void
    {
        $v = self::$contract['vectors']['post_empty_body_signing'];
        self::assertSame('', Signer::hashBody(''));
        self::assertSame($v['body_sha256'], Signer::hashBody($v['body']));

        $sig = Signer::sign(
            $v['api_secret'],
            $v['timestamp'],
            $v['method'],
            $v['path'],
            $v['query'],
            $v['body']
        );
        self::assertSame('3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=', $sig);
        self::assertSame($v['signature'], $sig);

        $auth = Signer::buildAuthorizationHeader(
            $v['api_key'],
            $v['api_secret'],
            $v['timestamp'],
            $v['method'],
            $v['path'],
            $v['query'],
            $v['body']
        );
        self::assertSame($v['authorization'], $auth);
    }

    public function testSigningGetQueryVector(): void
    {
        $v = self::$contract['vectors']['get_query_signing'];

        $builtQuery = Signer::buildCanonicalQuery([
            'status' => ['paid_over', 'paid'],
            'project_id' => 'prj/a',
            'limit' => 50,
            'ignored' => null,
        ]);
        self::assertSame($v['query'], $builtQuery);

        $sig = Signer::sign(
            $v['api_secret'],
            $v['timestamp'],
            $v['method'],
            $v['path'],
            $builtQuery,
            $v['body']
        );
        self::assertSame('O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=', $sig);
        self::assertSame($v['signature'], $sig);
    }

    public function testPrimaryWebhookDualV1RotationVector(): void
    {
        $v = self::$contract['vectors']['webhook'];
        self::assertSame(
            '8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b',
            $v['signature']
        );

        $verifier = new WebhookVerifier($v['secret'], $v['tolerance_seconds']);
        $result = $verifier->verifyAndParseWithMetadata($v['raw_body'], $v['header'], $v['now']);

        self::assertSame($v['timestamp'], $result['timestamp']);
        self::assertSame(1, $result['matched_signatures']);
        self::assertSame('evt_123', $result['payload']['event_id']);
        self::assertSame('invoice.paid', $result['payload']['event_type']);
        self::assertSame('inv_123', $result['payload']['data']['invoice_id']);
    }

    public function testAllSixteenTonWebhookVectors(): void
    {
        $suite = self::$contract['vectors']['ton_webhooks'];
        $vectors = $suite['vectors'];
        self::assertCount(16, $vectors, 'Expected exactly 16 TON webhook vectors in contract.json');

        $verifier = new WebhookVerifier($suite['secret'], 300);

        foreach ($vectors as $vector) {
            $parsed = $verifier->verifyAndParse($vector['raw_body'], $vector['header'], $suite['now']);

            self::assertSame($vector['event_id'], $parsed['event_id'], 'Vector ' . $vector['name'] . ' event_id');
            self::assertSame($vector['event_type'], $parsed['event_type'], 'Vector ' . $vector['name'] . ' event_type');
            self::assertSame($vector['version'], $parsed['version'], 'Vector ' . $vector['name'] . ' version');

            foreach ($vector['expect'] as $assertion) {
                $cursor = $parsed['data'];
                foreach ($assertion['path'] as $segment) {
                    self::assertTrue(
                        is_array($cursor) && array_key_exists($segment, $cursor),
                        'Missing path segment ' . $segment . ' in vector ' . $vector['name']
                    );
                    $cursor = $cursor[$segment];
                }
                self::assertSame(
                    $assertion['value'],
                    $cursor,
                    'Value mismatch for ' . $vector['name'] . ' at ' . implode('.', $assertion['path'])
                );
            }
        }
    }

    public function testProblemDetailsContractVectors(): void
    {
        $flat = self::$contract['vectors']['problem_details']['flat'];
        $parsedFlat = ProblemDetails::fromApiResponse(
            $flat['status'],
            json_encode($flat, JSON_THROW_ON_ERROR),
            '/v1/withdrawals'
        );
        self::assertSame(409, $parsedFlat->status);
        self::assertSame('about:blank', $parsedFlat->type);
        self::assertSame('Conflict', $parsedFlat->title);
        self::assertSame('conflict', $parsedFlat->code);
        self::assertSame('client_request_id', $parsedFlat->field);

        $multi = self::$contract['vectors']['problem_details']['multi'];
        $parsedMulti = ProblemDetails::fromApiResponse(
            $multi['status'],
            json_encode($multi, JSON_THROW_ON_ERROR),
            '/v1/withdrawals'
        );
        self::assertSame(400, $parsedMulti->status);
        self::assertSame('validation_failed', $parsedMulti->code);
        self::assertCount(1, $parsedMulti->errors);
        self::assertSame('field_required', $parsedMulti->errors[0]['code']);
        self::assertSame('address', $parsedMulti->errors[0]['field']);
        self::assertSame('Required.', $parsedMulti->errors[0]['message']);
    }

    public function testRefundContractRejectsForbiddenFields(): void
    {
        $refundVec = self::$contract['vectors']['refunds']['create'];
        $client = new ApiClient(
            'pk_test_key',
            'sk_test_secret',
            'prj_1',
            15,
            'sandbox',
            static fn(): array => ['status' => 201, 'body' => '{"withdrawal_id":"wdr_1"}'],
            static fn(): int => 1700000000
        );

        foreach ($refundVec['rejected_fields'] as $forbiddenField) {
            $params = $refundVec['body'];
            $params[$forbiddenField] = 'override';
            try {
                $client->createRefund($params);
                self::fail('Expected forbidden refund field rejection for ' . $forbiddenField);
            } catch (PaymosException $e) {
                self::assertSame(400, $e->problem->status);
                self::assertSame('forbidden_refund_field', $e->problem->code);
                self::assertSame($forbiddenField, $e->problem->field);
            }
        }
    }

    public function testInvoiceProductsContractVectors(): void
    {
        $invoices = self::$contract['vectors']['invoices'];
        $capturedBodies = [];

        foreach (['create_single_product', 'create_multi_product', 'legacy_without_products', 'null_products'] as $case) {
            $vec = $invoices[$case];
            $client = new ApiClient(
                'pk_test_key',
                'sk_test_secret',
                '',
                15,
                'sandbox',
                static function (string $method, string $url, array $headers, string $body) use ($vec, &$capturedBodies, $case): array {
                    $capturedBodies[$case] = json_decode($body, true, 32, JSON_THROW_ON_ERROR);

                    return [
                        'status' => 201,
                        'body' => json_encode($vec['response'], JSON_THROW_ON_ERROR),
                    ];
                },
                static fn(): int => 1700000000
            );

            $response = $client->createInvoice($vec['body']);
            self::assertSame($vec['response']['invoice_id'], $response['invoice_id']);
            self::assertSame($vec['response']['payment_url'], $response['payment_url']);
        }

        self::assertArrayNotHasKey('description', $capturedBodies['create_multi_product']['products'][1]);
        self::assertArrayNotHasKey('products', $capturedBodies['null_products']);
    }
}
