<?php

declare(strict_types=1);

namespace Paymos\ContaoBundle\Tests;

use Paymos\ContaoBundle\Core\ApiClient;
use Paymos\ContaoBundle\Core\Constants;
use Paymos\ContaoBundle\Core\PaymosException;
use PHPUnit\Framework\TestCase;

final class ApiClientTest extends TestCase
{
    public function testStrictHostLockToCanonicalApiPaymosIo(): void
    {
        self::assertSame('https://api.paymos.io', ApiClient::validateBaseUrl('https://api.paymos.io'));
        self::assertSame('https://api.paymos.io', ApiClient::validateBaseUrl('https://api.paymos.io/'));

        $disallowed = [
            'http://api.paymos.io',
            'https://evil.example.com',
            'https://other.paymos.io',
            'https://api.paymos.io:8443',
            'https://api.paymos.io/v1',
            'https://user:pass@api.paymos.io',
            'https://api.paymos.io?foo=1',
            'https://api.paymos.io#frag',
        ];

        foreach ($disallowed as $url) {
            try {
                new ApiClient('pk_test_key', 'sk_test_secret', '', 15, 'sandbox', null, null, $url);
                self::fail('Expected host-lock rejection for ' . $url);
            } catch (PaymosException $e) {
                self::assertSame(400, $e->problem->status);
                self::assertSame('invalid_base_url', $e->problem->code);
            }
        }
    }

    public function testRejectsWidgetKeysAndLiveSandboxMismatches(): void
    {
        try {
            new ApiClient('wgt_live_abc', 'sk_live_secret');
            self::fail('Expected widget key rejection.');
        } catch (PaymosException $e) {
            self::assertSame('widget_key_not_allowed', $e->problem->code);
        }

        $mismatches = [
            ['pk_test_abc', 'sk_test_secret', 'live'],
            ['rk_test_abc', 'sk_test_secret', 'live'],
            ['pk_live_abc', 'sk_live_secret', 'sandbox'],
            ['rk_live_abc', 'sk_live_secret', 'sandbox'],
            ['pk_live_abc', 'sk_test_secret', ''],
            ['rk_test_abc', 'sk_live_secret', ''],
        ];

        foreach ($mismatches as [$key, $secret, $env]) {
            try {
                new ApiClient($key, $secret, '', 15, $env);
                self::fail("Expected mismatch rejection for {$key} / {$secret} / {$env}");
            } catch (PaymosException $e) {
                self::assertSame(400, $e->problem->status);
                self::assertSame('api_key_environment_mismatch', $e->problem->code);
            }
        }

        try {
            new ApiClient('pk_test_abc', 'sk_test_secret', '', 15, 'qa');
            self::fail('Expected invalid environment rejection.');
        } catch (PaymosException $e) {
            self::assertSame('invalid_environment', $e->problem->code);
        }
    }

    public function testHardenedCurlOptions(): void
    {
        $client = new ApiClient('pk_test_key', 'sk_test_secret', 'prj_1', 20);
        $opts = $client->buildCurlOptions('GET', 'https://api.paymos.io/v1/time', ['Accept' => 'application/json'], '');

        self::assertFalse($opts[CURLOPT_FOLLOWLOCATION]);
        self::assertSame(0, $opts[CURLOPT_MAXREDIRS]);
        self::assertTrue($opts[CURLOPT_SSL_VERIFYPEER]);
        self::assertSame(2, $opts[CURLOPT_SSL_VERIFYHOST]);
        self::assertSame(20, $opts[CURLOPT_TIMEOUT]);
        self::assertSame(10, $opts[CURLOPT_CONNECTTIMEOUT]);

        if (defined('CURLOPT_SSLVERSION') && defined('CURL_SSLVERSION_TLSv1_2')) {
            self::assertSame(CURL_SSLVERSION_TLSv1_2, $opts[CURLOPT_SSLVERSION]);
        }

        if (defined('CURLOPT_PROTOCOLS_STR')) {
            self::assertSame('https', $opts[CURLOPT_PROTOCOLS_STR]);
            self::assertArrayNotHasKey(CURLOPT_PROTOCOLS, $opts);
        } elseif (defined('CURLOPT_PROTOCOLS') && defined('CURLPROTO_HTTPS')) {
            self::assertSame(CURLPROTO_HTTPS, $opts[CURLOPT_PROTOCOLS]);
        }
    }

    public function testGetBalancesParsesCanonicalJsonArrayWithoutFabricatedFields(): void
    {
        $client = new ApiClient(
            'rk_test_payout',
            'sk_test_secret',
            '',
            15,
            'sandbox',
            static function (string $method, string $url, array $headers): array {
                self::assertSame('GET', $method);
                self::assertSame('https://api.paymos.io/v1/balances', $url);
                self::assertStringContainsString('HMAC-SHA256 rk_test_payout:', $headers['Authorization']);

                return [
                    'status' => 200,
                    'body' => '[{"currency":"USDT","available":"125.50"},{"currency":"XAUT","available":"0.050000"}]',
                ];
            },
            static fn(): int => 1700000000
        );

        $balances = $client->getBalances();
        self::assertCount(2, $balances);
        self::assertSame(['currency' => 'USDT', 'available' => '125.50'], $balances[0]);
        self::assertSame(['currency' => 'XAUT', 'available' => '0.050000'], $balances[1]);
        self::assertArrayNotHasKey('on_hold', $balances[0]);
        self::assertArrayNotHasKey('pending', $balances[0]);
    }

    public function testGetBalancesRejectsPaymentKeyAndNonArrayPayload(): void
    {
        $paymentClient = new ApiClient(
            'pk_test_payment',
            'sk_test_secret',
            '',
            15,
            'sandbox',
            static fn(): array => ['status' => 200, 'body' => '[]']
        );

        try {
            $paymentClient->getBalances();
            self::fail('Expected payment key rejection on /v1/balances.');
        } catch (PaymosException $e) {
            self::assertSame(403, $e->problem->status);
            self::assertSame('invalid_api_key_scope', $e->problem->code);
        }

        $badPayloadClient = new ApiClient(
            'rk_test_payout',
            'sk_test_secret',
            '',
            15,
            'sandbox',
            static fn(): array => ['status' => 200, 'body' => '{"USDT":"10.00"}']
        );

        try {
            $badPayloadClient->getBalances();
            self::fail('Expected non-array balances payload rejection.');
        } catch (PaymosException $e) {
            self::assertSame(502, $e->problem->status);
            self::assertSame('invalid_upstream_payload', $e->problem->code);
        }
    }

    public function testAcceptsNullOptionalEnvArgumentsWithoutTypeError(): void
    {
        $client = new ApiClient(null, null, null, 15, null);
        self::assertFalse($client->hasCredentials());
        self::assertSame('', $client->getExpectedEnvironment());
        self::assertSame('https://api.paymos.io', $client->getBaseUrl());
    }

    public function testDualProbeTestConnectionForPaymentAndPayoutKeys(): void
    {
        $pkCalls = [];
        $pkClient = new ApiClient(
            'pk_live_abc123',
            'sk_live_secret_value',
            'prj_live_1',
            15,
            'live',
            static function (string $method, string $url, array $headers) use (&$pkCalls): array {
                $pkCalls[] = [$method, $url, isset($headers['Authorization'])];
                if ($url === 'https://api.paymos.io/v1/time') {
                    return ['status' => 200, 'body' => '{"server_time":1700000005}'];
                }

                return ['status' => 200, 'body' => '{"items":[],"next_cursor":null}'];
            },
            static fn(): int => 1700000000
        );

        $pkResult = $pkClient->testConnection();
        self::assertTrue($pkResult['ok']);
        self::assertTrue($pkResult['probe_ok']);
        self::assertSame('payment', $pkResult['key_role']);
        self::assertSame('live', $pkResult['environment']);
        self::assertSame('GET /v1/invoices?limit=1', $pkResult['authenticated_probe']);
        self::assertSame(1700000005, $pkResult['server_unix_time']);
        self::assertSame(5, $pkResult['clock_skew_seconds']);
        self::assertSame([
            ['GET', 'https://api.paymos.io/v1/time', false],
            ['GET', 'https://api.paymos.io/v1/invoices?limit=1', true],
        ], $pkCalls);
        $encodedPk = json_encode($pkResult, JSON_THROW_ON_ERROR);
        self::assertStringNotContainsString('pk_live_abc123', $encodedPk);
        self::assertStringNotContainsString('sk_live_secret_value', $encodedPk);

        $rkCalls = [];
        $rkClient = new ApiClient(
            'rk_test_payout123',
            'sk_test_secret_value',
            '',
            15,
            'sandbox',
            static function (string $method, string $url, array $headers) use (&$rkCalls): array {
                $rkCalls[] = [$method, $url, isset($headers['Authorization'])];
                if ($url === 'https://api.paymos.io/v1/time') {
                    return ['status' => 200, 'body' => '{"server_time":1700000000,"unix_time":1600000000}'];
                }

                return ['status' => 200, 'body' => '[{"currency":"USDT","available":"10.00"}]'];
            },
            static fn(): int => 1700000000
        );

        $rkResult = $rkClient->testConnection();
        self::assertTrue($rkResult['ok']);
        self::assertSame('payout', $rkResult['key_role']);
        self::assertSame('sandbox', $rkResult['environment']);
        self::assertSame('GET /v1/balances', $rkResult['authenticated_probe']);
        self::assertSame(1700000000, $rkResult['server_unix_time']);
        self::assertSame(1, $rkResult['balance_asset_count']);
        self::assertSame([
            ['GET', 'https://api.paymos.io/v1/time', false],
            ['GET', 'https://api.paymos.io/v1/balances', true],
        ], $rkCalls);
    }

    public function testCancelInvoiceEmptyBodyAndUntrustedCheckoutUrlRejection(): void
    {
        $captured = [];
        $client = new ApiClient(
            'pk_test_key',
            'sk_test_secret',
            'prj_1',
            15,
            'sandbox',
            static function (string $method, string $url, array $headers, string $body) use (&$captured): array {
                $captured = ['method' => $method, 'url' => $url, 'headers' => $headers, 'body' => $body];

                return ['status' => 200, 'body' => '{"invoice_id":"inv_74BPZFhr9qy9Uz2fbRkdJX","status":"cancelled"}'];
            },
            static fn(): int => 1700000000
        );

        $res = $client->cancelInvoice('inv_74BPZFhr9qy9Uz2fbRkdJX');
        self::assertSame('cancelled', $res['status']);
        self::assertSame('', $captured['body']);
        self::assertSame('0', $captured['headers']['Content-Length']);
        self::assertSame(
            'HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=',
            $captured['headers']['Authorization']
        );

        $evilClient = new ApiClient(
            'pk_test_key',
            'sk_test_secret',
            'prj_1',
            15,
            'sandbox',
            static fn(): array => [
                'status' => 201,
                'body' => '{"invoice_id":"inv_1","payment_url":"https://phishing.example.com/i/inv_1"}',
            ],
            static fn(): int => 1700000000
        );

        try {
            $evilClient->createInvoice([
                'amount' => '10.00',
                'currency' => 'USD',
                'external_order_id' => 'ord-1',
            ]);
            self::fail('Expected untrusted checkout URL rejection.');
        } catch (PaymosException $e) {
            self::assertSame(502, $e->problem->status);
            self::assertSame('untrusted_checkout_url', $e->problem->code);
        }
    }

    public function testRejectsOversizedUpstreamResponseAndValidatesPrecision(): void
    {
        $bigClient = new ApiClient(
            'pk_test_key',
            'sk_test_secret',
            'prj_1',
            15,
            'sandbox',
            static fn(): array => ['status' => 200, 'body' => str_repeat('a', Constants::MAX_API_RESPONSE_BYTES + 1)]
        );

        try {
            $bigClient->getTime();
            self::fail('Expected 2 MiB upstream response cap error.');
        } catch (PaymosException $e) {
            self::assertSame(502, $e->problem->status);
            self::assertSame('response_too_large', $e->problem->code);
        }

        $client = new ApiClient(
            'pk_test_key',
            'sk_test_secret',
            'prj_1',
            15,
            'sandbox',
            static fn(): array => ['status' => 201, 'body' => '{"invoice_id":"inv_xaut","payment_url":"https://checkout.paymos.io/invoice/inv_xaut"}']
        );

        // XAUT allows 6 decimal places; JPY allows 0 decimal places
        $xaut = $client->createInvoice([
            'amount' => '0.004250',
            'currency' => 'XAUT',
            'network' => 'ERC20',
            'external_order_id' => 'ord-xaut-1',
        ]);
        self::assertSame('inv_xaut', $xaut['invoice_id']);

        try {
            $client->createInvoice([
                'amount' => '100.5',
                'currency' => 'JPY',
                'external_order_id' => 'ord-jpy-bad',
            ]);
            self::fail('Expected precision error for JPY fractional digits.');
        } catch (PaymosException $e) {
            self::assertSame('invalid_amount_precision', $e->problem->code);
        }
    }
}
