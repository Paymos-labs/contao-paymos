# Paymos Contao 5 Bundle (`paymos/contao-paymos-bundle`)

Official Contao 5 Symfony bundle for [Paymos](https://paymos.io) crypto payments — providing a hardened Merchant API v1 HMAC-SHA256 client, hosted checkout invoice creation, and a fail-closed zero-oracle webhook controller that dispatches Symfony events for Contao applications and shops.

## Highlights

- **Contao 5 Native Integration:** Ships a Symfony `AbstractBundle` (`Paymos\ContaoBundle\PaymosContaoBundle`) and a Contao Manager Plugin (`Paymos\ContaoBundle\ContaoManager\Plugin`) that automatically registers the bundle after `ContaoCoreBundle` and loads the webhook route (`POST /_paymos/webhook`, with `_token_check: false`).
- **Single Canonical API Host:** Both Production (`pk_live_*` / `rk_live_*`) and Sandbox (`pk_test_*` / `rk_test_*`) credentials talk exclusively to `https://api.paymos.io` over TLS 1.2+ with peer/host verification, redirects disabled, and a 2 MiB response cap.
- **Canonical HMAC-SHA256 Request Signing:** Signs `{timestamp}\n{METHOD}\n{path}\n{query}\n{body_sha256_hex_or_empty}` (empty string `""` for body-less requests), rejecting widget keys (`wgt_*`) and live/sandbox environment mismatches fail-closed.
- **Fail-Closed Zero-Oracle Webhook Verification:** Verifies `X-Webhook-Signature` (`t={unix},v1={64-lower-hex}`) against the exact raw UTF-8 payload using constant-time `hash_equals()`, supports dual-secret rotation and up to 10 `v1` signatures per header, enforces a 1-3600s replay window (default 300s), caps payloads at 2 MiB (`413`), rejects duplicate signature headers, and emits a uniform RFC 9457 `401 invalid_webhook_signature` error with zero secret-presence or timestamp-window oracle.
- **Event-Driven Fulfillment:** Dispatches `Paymos\ContaoBundle\Event\PaymosWebhookReceivedEvent` on every verified webhook with optional claim-before-dispatch / release-on-exception deduplication via `DeduplicationStoreInterface`.
- **Canonical Paymos Coverage:** Custodial crypto payment processor with unified double-entry merchant balances per asset — **4 stablecoins** (`USDT`, `USDC`, `USD1`, `DAI`, 2 decimal places) and **gold-backed `XAUT`** (6 decimal places), across **13 mainnet deposit networks** and **11 withdrawal networks** (`NEAR` and `SUI` are deposit-only), plus **45 ISO 4217 fiat invoicing currencies**. See [Supported Currencies](https://paymos.io/docs/supported-currencies) and [Pricing](https://paymos.io/pricing) (1.0% standard incoming processing fee, reduced down to 0.3% on request for high-volume merchants; 0% Paymos withdrawal commission with disclosed subsidised network fee; self-serve onboarding with no KYC/KYB gating Sandbox or Production at sign-up).

## Requirements

- PHP `^8.2` with `ext-curl`, `ext-hash`, and `ext-json`
- Contao `^5.3` (`contao/core-bundle`)
- Symfony `^6.4 || ^7.0`

## Installation

Install with Composer or Contao Manager:

```bash
composer require paymos/contao-paymos-bundle
```

The included Contao Manager Plugin (`Paymos\ContaoBundle\ContaoManager\Plugin`) automatically registers `PaymosContaoBundle` and imports `config/routes.yaml`.

## Configuration

Add the bundle configuration to `config/config.yaml`:

```yaml
paymos_contao:
    api_key: '%env(PAYMOS_API_KEY)%'
    api_secret: '%env(PAYMOS_API_SECRET)%'
    environment: '%env(default::PAYMOS_ENVIRONMENT)%' # optional: "live" or "sandbox"
    project_id: '%env(default::PAYMOS_PROJECT_ID)%'
    webhook_secret: '%env(PAYMOS_WEBHOOK_SECRET)%'
    previous_webhook_secret: '%env(default::PAYMOS_PREVIOUS_WEBHOOK_SECRET)%'
    webhook_tolerance_seconds: 300 # 1..3600
    webhook_path: '/_paymos/webhook'
    http_timeout_seconds: 15 # 5..60
```

Set the environment variables in `.env.local`:

```dotenv
PAYMOS_API_KEY="pk_test_..."
PAYMOS_API_SECRET="sk_test_..."
PAYMOS_ENVIRONMENT="sandbox"
PAYMOS_PROJECT_ID="prj_..."
PAYMOS_WEBHOOK_SECRET="whsec_..."
PAYMOS_PREVIOUS_WEBHOOK_SECRET=""
```

> **Note:** Payment keys (`pk_live_*` / `pk_test_*`) access invoice, payment-channel, and refund endpoints. Payout keys (`rk_live_*` / `rk_test_*`) access withdrawal and balance endpoints. Widget keys (`wgt_*`) are rejected for Merchant API HMAC signing.

## Usage

### 1. Create a Hosted Checkout Invoice

Inject `Paymos\ContaoBundle\Core\ApiClient` into any Contao controller or service:

```php
<?php

declare(strict_types=1);

namespace App\Controller;

use Paymos\ContaoBundle\Core\ApiClient;
use Symfony\Component\HttpFoundation\RedirectResponse;

final class CheckoutController
{
    public function __construct(
        private readonly ApiClient $paymosClient
    ) {
    }

    public function startPayment(string $orderId): RedirectResponse
    {
        $invoice = $this->paymosClient->createInvoice([
            'amount' => '49.90',
            'currency' => 'EUR',
            'external_order_id' => $orderId,
            'products' => [
                [
                    'title' => 'Annual Membership',
                    'quantity' => 1,
                    'unit_amount' => '49.90',
                ],
            ],
        ]);

        // Hosted checkout URL is validated against checkout.paymos.io / pay.paymos.io
        return new RedirectResponse((string) $invoice['payment_url']);
    }
}
```

### 2. Verify Connectivity & Balances

```php
// Dual probe: checks GET /v1/time AND a role-matched HMAC probe
// (GET /v1/invoices?limit=1 for pk_* keys, or GET /v1/balances for rk_* keys).
$diagnostic = $paymosClient->testConnection();

// With a payout key (rk_live_* / rk_test_*), GET /v1/balances returns:
// [{"currency": "USDT", "available": "125.50"}, ...]
$balances = $payoutClient->getBalances();
```

### 3. Handle Verified Webhooks with a Symfony Event Listener

Point your Paymos webhook endpoint to `https://your-contao-site.example/_paymos/webhook`.
After `PaymosWebhookController` verifies `X-Webhook-Signature` against the exact raw request body, it dispatches `Paymos\ContaoBundle\Event\PaymosWebhookReceivedEvent`:

```php
<?php

declare(strict_types=1);

namespace App\EventListener;

use Paymos\ContaoBundle\Core\ApiClient;
use Paymos\ContaoBundle\Event\PaymosWebhookReceivedEvent;
use Symfony\Component\EventDispatcher\Attribute\AsEventListener;

#[AsEventListener]
final class PaymosWebhookListener
{
    public function __construct(
        private readonly ApiClient $paymosClient
    ) {
    }

    public function __invoke(PaymosWebhookReceivedEvent $event): void
    {
        $data = $event->getData();

        if (in_array($event->eventType, ['invoice.paid', 'invoice.paid_over'], true)) {
            $invoiceId = (string) ($data['invoice_id'] ?? '');
            // Re-fetch the invoice from https://api.paymos.io before fulfilling the order
            $invoice = $this->paymosClient->getInvoice($invoiceId);
            // Update your Contao / Isotope order state idempotently using $invoice
            return;
        }

        if ($event->eventType === 'withdrawal.completed' && ($data['type'] ?? null) === 'refund') {
            // Reconcile completed invoice refund ($data['invoice_id'], $data['withdrawal_id'])
        }
    }
}
```

### 4. Optional Persistent Deduplication

By default, your listener should be idempotent on `event_id` (from the verified payload body, never from the unsigned `X-Webhook-Id` header) and on the order/invoice state. If you also want controller-level delivery deduplication across workers, register a service implementing `Paymos\ContaoBundle\Core\DeduplicationStoreInterface` (backed by Doctrine DBAL, Redis, or Symfony Cache); `PaymosWebhookController` automatically wires it if present, claims `event_id` before dispatch, and releases the claim if a listener throws so Paymos retries can succeed.

## Testing

The bundle includes a self-contained test suite covering all **20/20** canonical signing and webhook conformance vectors, zero-oracle verification, host-lock enforcement, RFC 9457 error formatting, secret redaction, webhook controller handling, and Contao Manager Plugin registration:

```bash
# Standalone zero-dependency test runner (works without vendor/)
php tests/run.php

# Full PHPUnit 10 suite (with Composer dev dependencies)
composer test
```

## Documentation & Links

- [Paymos Platform Overview](https://paymos.io/docs/overview)
- [Paymos Server SDKs & API Signing](https://paymos.io/docs/server-sdks)
- [Paymos Webhooks Guide](https://paymos.io/docs/webhooks)
- [Webhook Signature Verification](https://paymos.io/docs/webhooks/verify)
- [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies)
- [Sandbox & Testing](https://paymos.io/docs/testing)
- [RFC 9457 Error Codes](https://paymos.io/docs/errors/codes)
- [Pricing](https://paymos.io/pricing)
- [Privacy Policy](https://paymos.io/privacy)

## Security & License

Report security issues privately to **security@paymos.io** (see [SECURITY.md](SECURITY.md)).
Released under the [MIT License](LICENSE).
