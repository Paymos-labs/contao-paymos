<?php

declare(strict_types=1);

namespace Paymos\ContaoBundle\Tests;

use Paymos\ContaoBundle\Core\Constants;
use Paymos\ContaoBundle\Core\InMemoryDeduplicationStore;
use Paymos\ContaoBundle\Core\ProblemDetails;
use Paymos\ContaoBundle\Core\SecretRedactor;
use PHPUnit\Framework\TestCase;

final class ConstantsAndRedactorTest extends TestCase
{
    public function testCanonicalAssetsNetworksFiatAndWebhookCounts(): void
    {
        // 4 stablecoins (2 dp) + 1 separate gold-backed asset XAUT (6 dp)
        self::assertSame(['USDT', 'USDC', 'USD1', 'DAI'], Constants::STABLECOIN_ASSETS);
        self::assertSame(['XAUT'], Constants::GOLD_BACKED_ASSETS);
        self::assertCount(5, Constants::SUPPORTED_ASSETS);
        self::assertTrue(Constants::isStablecoin('USDT'));
        self::assertFalse(Constants::isStablecoin('XAUT'));
        self::assertTrue(Constants::isGoldBackedAsset('XAUT'));
        self::assertSame(2, Constants::ASSET_INVOICE_DECIMALS['USDT']);
        self::assertSame(6, Constants::ASSET_INVOICE_DECIMALS['XAUT']);

        // 13 deposit networks vs 11 withdrawal networks (NEAR and SUI deposit-only)
        self::assertCount(13, Constants::DEPOSIT_NETWORKS);
        self::assertCount(11, Constants::WITHDRAWAL_NETWORKS);
        self::assertSame(['NEAR', 'SUI'], Constants::DEPOSIT_ONLY_NETWORKS);
        self::assertTrue(Constants::isSupportedDepositNetwork('NEAR'));
        self::assertTrue(Constants::isSupportedDepositNetwork('SUI'));
        self::assertFalse(Constants::isSupportedWithdrawalNetwork('NEAR'));
        self::assertFalse(Constants::isSupportedWithdrawalNetwork('SUI'));
        self::assertTrue(Constants::isSupportedWithdrawalNetwork('TRC20'));
        self::assertTrue(Constants::isSupportedWithdrawalNetwork('PLASMA'));

        // Exact 45 ISO 4217 fiat currencies
        self::assertCount(45, Constants::FIAT_CURRENCY_MINOR_UNITS);
        self::assertSame(0, Constants::FIAT_CURRENCY_MINOR_UNITS['JPY']);
        self::assertSame(0, Constants::FIAT_CURRENCY_MINOR_UNITS['KRW']);
        self::assertSame(0, Constants::FIAT_CURRENCY_MINOR_UNITS['VND']);
        self::assertSame(0, Constants::FIAT_CURRENCY_MINOR_UNITS['CLP']);
        self::assertSame(3, Constants::FIAT_CURRENCY_MINOR_UNITS['BHD']);
        self::assertSame(3, Constants::FIAT_CURRENCY_MINOR_UNITS['KWD']);
        self::assertSame(2, Constants::FIAT_CURRENCY_MINOR_UNITS['USD']);
        self::assertSame(2, Constants::FIAT_CURRENCY_MINOR_UNITS['EUR']);

        // Exact 18 canonical Paymos webhook event types
        self::assertCount(18, Constants::WEBHOOK_EVENT_TYPES);
        self::assertTrue(Constants::isCanonicalWebhookEventType('invoice.paid'));
        self::assertTrue(Constants::isCanonicalWebhookEventType('invoice.paid_over'));
        self::assertTrue(Constants::isCanonicalWebhookEventType('withdrawal.completed'));
        self::assertTrue(Constants::isCanonicalWebhookEventType('payment_channel.deposit.confirmed'));
        self::assertFalse(Constants::isCanonicalWebhookEventType('invoice.created'));
    }

    public function testCheckoutUrlAllowlist(): void
    {
        self::assertTrue(Constants::isAllowedCheckoutUrl('https://checkout.paymos.io/invoice/inv_123'));
        self::assertTrue(Constants::isAllowedCheckoutUrl('https://pay.paymos.io/i/inv_123'));
        self::assertFalse(Constants::isAllowedCheckoutUrl('https://checkout.paymos.io'));
        self::assertFalse(Constants::isAllowedCheckoutUrl('https://checkout.paymos.io/'));
        self::assertFalse(Constants::isAllowedCheckoutUrl('https://pay.paymos.io'));
        self::assertFalse(Constants::isAllowedCheckoutUrl('https://pay.paymos.io/'));
        self::assertFalse(Constants::isAllowedCheckoutUrl('http://checkout.paymos.io/invoice/inv_123'));
        self::assertFalse(Constants::isAllowedCheckoutUrl('https://paymos.io'));
        self::assertFalse(Constants::isAllowedCheckoutUrl('https://evil.example.com/invoice/inv_123'));
        self::assertFalse(Constants::isAllowedCheckoutUrl('https://checkout.paymos.io/invoice/inv_123?secret=sk_live_abc'));
        self::assertFalse(Constants::isAllowedCheckoutUrl('https://checkout.paymos.io/invoice/../admin'));
    }

    public function testSecretRedactorScrubsAllSensitiveFormsIncludingBase64AndEscapedJson(): void
    {
        $digest = str_repeat('a1', 32);
        $raw = implode("\n", [
            'pk_live_pub12345 rk_test_payout67890 sk_live_abc+def/ghi== wgt_widget+123/== whsec_hook+999/abc==',
            'Authorization: HMAC-SHA256 pk_live_pub12345:Base64Sig==',
            'X-Webhook-Signature: t=1700000000,v1=' . $digest,
            '{"api_secret":"my-raw\"quoted\\secret-1","webhook_secret":"raw\"wh-2","previous_webhook_secret":"raw-prev-3","password":"pw4"}',
            "'api_secret':'sq\\'escaped-7' secret=\"dq\\\"escaped-8\" secret='single\\'quoted-5' api_secret=bare_secret_6",
        ]);

        $redacted = SecretRedactor::redact($raw);

        self::assertStringNotContainsString('pk_live_pub12345', $redacted);
        self::assertStringNotContainsString('rk_test_payout67890', $redacted);
        self::assertStringNotContainsString('sk_live_abc', $redacted);
        self::assertStringNotContainsString('def/ghi==', $redacted);
        self::assertStringNotContainsString('wgt_widget', $redacted);
        self::assertStringNotContainsString('whsec_hook', $redacted);
        self::assertStringNotContainsString('999/abc==', $redacted);
        self::assertStringNotContainsString('Base64Sig==', $redacted);
        self::assertStringNotContainsString($digest, $redacted);
        self::assertStringNotContainsString('my-raw', $redacted);
        self::assertStringNotContainsString('quoted', $redacted);
        self::assertStringNotContainsString('raw"wh-2', $redacted);
        self::assertStringNotContainsString('raw-prev-3', $redacted);
        self::assertStringNotContainsString('pw4', $redacted);
        self::assertStringNotContainsString('single', $redacted);
        self::assertStringNotContainsString('escaped-7', $redacted);
        self::assertStringNotContainsString('escaped-8', $redacted);
        self::assertStringNotContainsString('bare_secret_6', $redacted);
        self::assertStringNotContainsString("\n", $redacted);

        $jsonRedacted = SecretRedactor::redact('{"api_secret":"part1\\"part2\\\\end","ok":true}');
        $decoded = json_decode($jsonRedacted, true, 16, JSON_THROW_ON_ERROR);
        self::assertSame('[REDACTED]', $decoded['api_secret']);
        self::assertTrue($decoded['ok']);
    }

    public function testInMemoryDeduplicationStoreTrimsAndEvictsWithoutReindexing(): void
    {
        $store = new InMemoryDeduplicationStore(2);
        self::assertTrue($store->claim(' 1001 ', 60, 1700000000));
        self::assertTrue($store->has('1001', 1700000000));
        self::assertTrue($store->has(' 1001 ', 1700000000));
        self::assertFalse($store->has('   ', 1700000000));

        self::assertTrue($store->claim('1002', 120, 1700000000));
        // Adding third entry evicts oldest ('1001') while keeping numeric string key '1002' intact
        self::assertTrue($store->claim('1003', 180, 1700000000));
        self::assertFalse($store->has('1001', 1700000000));
        self::assertTrue($store->has('1002', 1700000000));
        self::assertTrue($store->has('1003', 1700000000));
        self::assertSame(2, $store->count());
    }

    public function testProblemDetailsRfc9457HeadersAndRedaction(): void
    {
        $problem = ProblemDetails::fromCode(
            401,
            'invalid_webhook_signature',
            'Unauthorized sk_live_title_leak',
            'Failed for whsec_detail_leak {"api_secret":"json_leak"}'
        );

        $json = $problem->toJson();
        self::assertStringNotContainsString('sk_live_title_leak', $json);
        self::assertStringNotContainsString('whsec_detail_leak', $json);
        self::assertStringNotContainsString('json_leak', $json);
        self::assertSame('https://paymos.io/docs/errors/codes#invalid_webhook_signature', $problem->type);

        $headers = ProblemDetails::responseHeaders(['Allow' => 'POST', 'Content-Type' => 'text/html', "Bad\r\nHeader" => 'x']);
        self::assertSame('application/problem+json; charset=utf-8', $headers['Content-Type']);
        self::assertSame('nosniff', $headers['X-Content-Type-Options']);
        self::assertSame('no-store', $headers['Cache-Control']);
        self::assertSame('POST', $headers['Allow']);
        self::assertArrayNotHasKey("Bad\r\nHeader", $headers);
    }
}
