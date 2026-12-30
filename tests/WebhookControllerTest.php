<?php

declare(strict_types=1);

namespace Paymos\ContaoBundle\Tests;

use Paymos\ContaoBundle\Controller\PaymosWebhookController;
use Paymos\ContaoBundle\Core\Constants;
use Paymos\ContaoBundle\Core\DeduplicationStoreInterface;
use Paymos\ContaoBundle\Core\InMemoryDeduplicationStore;
use Paymos\ContaoBundle\Core\WebhookVerifier;
use Paymos\ContaoBundle\Event\PaymosWebhookReceivedEvent;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Contracts\EventDispatcher\EventDispatcherInterface;

final class WebhookControllerTest extends TestCase
{
    public function testValidSignedPostDispatchesEventAndDeduplicates(): void
    {
        $dispatched = [];
        $dispatcher = new class ($dispatched) implements EventDispatcherInterface {
            /** @var list<object> */
            private array $events;

            /** @param list<object> $events */
            public function __construct(array &$events)
            {
                $this->events = &$events;
            }

            public function dispatch(object $event, ?string $eventName = null): object
            {
                $this->events[] = $event;

                return $event;
            }
        };

        $store = new InMemoryDeduplicationStore();
        $verifier = new WebhookVerifier('whsec_controller_secret', 300);
        $controller = new PaymosWebhookController($verifier, $dispatcher, $store, 604800, Constants::MAX_WEBHOOK_BODY_BYTES, static fn(): int => 1700000000);

        $rawBody = '{"event_id":"evt_ctrl_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_ctrl_1","status":"paid","is_test":true}}';
        $sig = WebhookVerifier::sign($rawBody, 'whsec_controller_secret', 1700000000);

        $request = Request::create('/_paymos/webhook', 'POST', [], [], [], [], $rawBody);
        $request->headers->set('X-Webhook-Signature', $sig);

        $response = $controller($request);
        self::assertSame(200, $response->getStatusCode());
        self::assertSame('application/json; charset=utf-8', $response->headers->get('Content-Type'));
        self::assertStringContainsString('no-store', (string) $response->headers->get('Cache-Control'));
        self::assertSame('nosniff', $response->headers->get('X-Content-Type-Options'));

        $decoded = json_decode((string) $response->getContent(), true, 16, JSON_THROW_ON_ERROR);
        self::assertTrue($decoded['received']);
        self::assertFalse($decoded['duplicate']);
        self::assertSame('evt_ctrl_1', $decoded['event_id']);
        self::assertSame('invoice.paid', $decoded['event_type']);

        self::assertCount(1, $dispatched);
        self::assertInstanceOf(PaymosWebhookReceivedEvent::class, $dispatched[0]);
        /** @var PaymosWebhookReceivedEvent $event */
        $event = $dispatched[0];
        self::assertSame('evt_ctrl_1', $event->eventId);
        self::assertSame('invoice.paid', $event->eventType);
        self::assertSame(1700000000, $event->timestamp);
        self::assertSame($rawBody, $event->rawBody);
        self::assertSame('inv_ctrl_1', $event->getData()['invoice_id']);
        self::assertTrue($event->isTest());

        // Duplicate delivery with same event_id returns 200 duplicate=true and skips re-dispatch
        $dupResponse = $controller($request);
        self::assertSame(200, $dupResponse->getStatusCode());
        $dupDecoded = json_decode((string) $dupResponse->getContent(), true, 16, JSON_THROW_ON_ERROR);
        self::assertTrue($dupDecoded['duplicate']);
        self::assertCount(1, $dispatched);
    }

    public function testNonPostMethodReturnsRfc9457405WithAllowPost(): void
    {
        $dispatcher = new class implements EventDispatcherInterface {
            public function dispatch(object $event, ?string $eventName = null): object
            {
                return $event;
            }
        };
        $controller = new PaymosWebhookController(new WebhookVerifier('whsec_secret'), $dispatcher);

        foreach (['GET', 'PUT', 'DELETE'] as $method) {
            $response = $controller(Request::create('/_paymos/webhook', $method));
            self::assertSame(405, $response->getStatusCode());
            self::assertSame('POST', $response->headers->get('Allow'));
            self::assertSame('application/problem+json; charset=utf-8', $response->headers->get('Content-Type'));
            self::assertStringContainsString('no-store', (string) $response->headers->get('Cache-Control'));
            self::assertSame('nosniff', $response->headers->get('X-Content-Type-Options'));

            $problem = json_decode((string) $response->getContent(), true, 16, JSON_THROW_ON_ERROR);
            self::assertSame('method_not_allowed', $problem['code']);
            self::assertSame(405, $problem['status']);
            self::assertArrayNotHasKey('error', $problem);
        }
    }

    public function testOversizedBodyReturnsRfc9457413(): void
    {
        $dispatcher = new class implements EventDispatcherInterface {
            public function dispatch(object $event, ?string $eventName = null): object
            {
                return $event;
            }
        };
        $controller = new PaymosWebhookController(new WebhookVerifier('whsec_secret'), $dispatcher);

        // Via raw body > 2 MiB
        $oversizedBody = str_repeat('a', Constants::MAX_WEBHOOK_BODY_BYTES + 1);
        $req1 = Request::create('/_paymos/webhook', 'POST', [], [], [], [], $oversizedBody);
        $res1 = $controller($req1);
        self::assertSame(413, $res1->getStatusCode());
        self::assertSame('application/problem+json; charset=utf-8', $res1->headers->get('Content-Type'));
        $p1 = json_decode((string) $res1->getContent(), true, 16, JSON_THROW_ON_ERROR);
        self::assertSame('payload_too_large', $p1['code']);

        // Via Content-Length header > 2 MiB
        $req2 = Request::create('/_paymos/webhook', 'POST', [], [], [], [], '{}');
        $req2->headers->set('Content-Length', (string) (Constants::MAX_WEBHOOK_BODY_BYTES + 10));
        $res2 = $controller($req2);
        self::assertSame(413, $res2->getStatusCode());
        $p2 = json_decode((string) $res2->getContent(), true, 16, JSON_THROW_ON_ERROR);
        self::assertSame('payload_too_large', $p2['code']);

        // Streaming > 2 MiB body via php://temp stream WITHOUT Content-Length header (chunked transfer)
        $stream = fopen('php://temp', 'r+');
        self::assertTrue(is_resource($stream));
        fwrite($stream, str_repeat('b', Constants::MAX_WEBHOOK_BODY_BYTES + 1024));
        rewind($stream);
        $req3 = Request::create('/_paymos/webhook', 'POST', [], [], [], [], $stream);
        self::assertFalse($req3->headers->has('Content-Length'));
        $res3 = $controller($req3);
        fclose($stream);
        self::assertSame(413, $res3->getStatusCode());
        $p3 = json_decode((string) $res3->getContent(), true, 16, JSON_THROW_ON_ERROR);
        self::assertSame('payload_too_large', $p3['code']);

        // Multiple Content-Length headers where one exceeds 2 MiB -> 413
        $req4 = Request::create('/_paymos/webhook', 'POST', [], [], [], [], '{}');
        $req4->headers->set('Content-Length', ['100', (string) (Constants::MAX_WEBHOOK_BODY_BYTES + 1)]);
        $res4 = $controller($req4);
        self::assertSame(413, $res4->getStatusCode());

        // Conflicting multiple Content-Length headers -> 400 invalid_content_length
        $req5 = Request::create('/_paymos/webhook', 'POST', [], [], [], [], '{}');
        $req5->headers->set('Content-Length', ['100', '200']);
        $res5 = $controller($req5);
        self::assertSame(400, $res5->getStatusCode());
        $p5 = json_decode((string) $res5->getContent(), true, 16, JSON_THROW_ON_ERROR);
        self::assertSame('invalid_content_length', $p5['code']);

        // Non-numeric Content-Length headers -> 400 invalid_content_length
        foreach (['abc', '-5', '10, 20', ''] as $badCl) {
            $badReq = Request::create('/_paymos/webhook', 'POST', [], [], [], [], '{}');
            $badReq->headers->set('Content-Length', $badCl);
            $badRes = $controller($badReq);
            self::assertSame(400, $badRes->getStatusCode(), 'Expected 400 for Content-Length: ' . $badCl);
            $badProblem = json_decode((string) $badRes->getContent(), true, 16, JSON_THROW_ON_ERROR);
            self::assertSame('invalid_content_length', $badProblem['code']);
        }
    }

    public function testDuplicateAndMissingSignatureHeadersReturnUniform401WithoutDispatch(): void
    {
        $dispatched = 0;
        $dispatcher = new class ($dispatched) implements EventDispatcherInterface {
            private int $count;

            public function __construct(int &$count)
            {
                $this->count = &$count;
            }

            public function dispatch(object $event, ?string $eventName = null): object
            {
                $this->count++;

                return $event;
            }
        };

        $rawBody = '{"event_id":"evt_dup_hdr","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}';
        $sig = WebhookVerifier::sign($rawBody, 'whsec_secret', 1700000000);
        $controller = new PaymosWebhookController(new WebhookVerifier('whsec_secret'), $dispatcher, null, 604800, Constants::MAX_WEBHOOK_BODY_BYTES, static fn(): int => 1700000000);

        $dupReq = Request::create('/_paymos/webhook', 'POST', [], [], [], [], $rawBody);
        $dupReq->headers->set('X-Webhook-Signature', [$sig, $sig]);
        $dupRes = $controller($dupReq);

        $missingReq = Request::create('/_paymos/webhook', 'POST', [], [], [], [], $rawBody);
        $missingRes = $controller($missingReq);

        $emptySecretsController = new PaymosWebhookController(new WebhookVerifier([]), $dispatcher, null, 604800, Constants::MAX_WEBHOOK_BODY_BYTES, static fn(): int => 1700000000);
        $validReq = Request::create('/_paymos/webhook', 'POST', [], [], [], [], $rawBody);
        $validReq->headers->set('X-Webhook-Signature', $sig);
        $emptyRes = $emptySecretsController($validReq);

        self::assertSame(0, $dispatched);
        self::assertSame(401, $dupRes->getStatusCode());
        self::assertSame(401, $missingRes->getStatusCode());
        self::assertSame(401, $emptyRes->getStatusCode());
        self::assertSame($dupRes->getContent(), $missingRes->getContent());
        self::assertSame($dupRes->getContent(), $emptyRes->getContent());

        $problem = json_decode((string) $dupRes->getContent(), true, 16, JSON_THROW_ON_ERROR);
        self::assertSame('invalid_webhook_signature', $problem['code']);
        self::assertSame('application/problem+json; charset=utf-8', $dupRes->headers->get('Content-Type'));
    }

    public function testListenerExceptionReleasesDedupClaimAndNeverLeaksExceptionMessage(): void
    {
        $shouldFail = true;
        $attempts = 0;
        $dispatcher = new class ($shouldFail, $attempts) implements EventDispatcherInterface {
            private bool $fail;
            private int $attempts;

            public function __construct(bool &$fail, int &$attempts)
            {
                $this->fail = &$fail;
                $this->attempts = &$attempts;
            }

            public function dispatch(object $event, ?string $eventName = null): object
            {
                $this->attempts++;
                if ($this->fail) {
                    throw new \RuntimeException('Sensitive internal SQL error with sk_live_secret_value');
                }

                return $event;
            }
        };

        $store = new InMemoryDeduplicationStore();
        $controller = new PaymosWebhookController(
            new WebhookVerifier('whsec_secret'),
            $dispatcher,
            $store,
            604800,
            Constants::MAX_WEBHOOK_BODY_BYTES,
            static fn(): int => 1700000000
        );

        $rawBody = '{"event_id":"evt_retry_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}';
        $sig = WebhookVerifier::sign($rawBody, 'whsec_secret', 1700000000);
        $request = Request::create('/_paymos/webhook', 'POST', [], [], [], [], $rawBody);
        $request->headers->set('X-Webhook-Signature', $sig);

        // First attempt throws inside listener -> 500 RFC 9457 with zero leaked message, claim released!
        $res1 = $controller($request);
        self::assertSame(500, $res1->getStatusCode());
        self::assertSame('application/problem+json; charset=utf-8', $res1->headers->get('Content-Type'));
        self::assertStringContainsString('no-store', (string) $res1->headers->get('Cache-Control'));
        self::assertSame('nosniff', $res1->headers->get('X-Content-Type-Options'));
        self::assertStringNotContainsString('Sensitive internal SQL error', (string) $res1->getContent());
        self::assertStringNotContainsString('sk_live_secret_value', (string) $res1->getContent());
        self::assertFalse($store->has('evt_retry_1', 1700000000));

        // Second attempt (Paymos webhook retry) succeeds because claim was released!
        $shouldFail = false;
        $res2 = $controller($request);
        self::assertSame(200, $res2->getStatusCode());
        self::assertSame(2, $attempts);
        self::assertTrue($store->has('evt_retry_1', 1700000000));
    }

    public function testThrowingDeduplicationStoreClaimAndReleaseReturnSafeRfc9457500(): void
    {
        $rawBody = '{"event_id":"evt_dedup_err","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}';
        $sig = WebhookVerifier::sign($rawBody, 'whsec_secret', 1700000000);

        // 1. claim() throws -> 500 RFC 9457, event NOT dispatched, zero secret/message leaked
        $dispatched = 0;
        $okDispatcher = new class ($dispatched) implements EventDispatcherInterface {
            private int $count;

            public function __construct(int &$count)
            {
                $this->count = &$count;
            }

            public function dispatch(object $event, ?string $eventName = null): object
            {
                $this->count++;

                return $event;
            }
        };

        $throwingClaimStore = new class implements DeduplicationStoreInterface {
            public function has(string $key, ?int $now = null): bool
            {
                return false;
            }

            public function claim(string $key, int $ttlSeconds = 604800, ?int $now = null): bool
            {
                throw new \RuntimeException('Redis auth failed with sk_live_redis_secret');
            }

            public function release(string $key): void
            {
            }

            public function count(): int
            {
                return 0;
            }
        };

        $controller1 = new PaymosWebhookController(
            new WebhookVerifier('whsec_secret'),
            $okDispatcher,
            $throwingClaimStore,
            604800,
            Constants::MAX_WEBHOOK_BODY_BYTES,
            static fn(): int => 1700000000
        );

        $req = Request::create('/_paymos/webhook', 'POST', [], [], [], [], $rawBody);
        $req->headers->set('X-Webhook-Signature', $sig);
        $res1 = $controller1($req);

        self::assertSame(0, $dispatched);
        self::assertSame(500, $res1->getStatusCode());
        self::assertSame('application/problem+json; charset=utf-8', $res1->headers->get('Content-Type'));
        self::assertStringNotContainsString('Redis auth failed', (string) $res1->getContent());
        self::assertStringNotContainsString('sk_live_redis_secret', (string) $res1->getContent());
        $p1 = json_decode((string) $res1->getContent(), true, 16, JSON_THROW_ON_ERROR);
        self::assertSame('webhook_processing_failed', $p1['code']);

        // 2. Listener throws AND release() also throws -> still returns safe RFC 9457 500
        $failingDispatcher = new class implements EventDispatcherInterface {
            public function dispatch(object $event, ?string $eventName = null): object
            {
                throw new \RuntimeException('Listener crash whsec_listener_leak');
            }
        };

        $throwingReleaseStore = new class implements DeduplicationStoreInterface {
            public function has(string $key, ?int $now = null): bool
            {
                return false;
            }

            public function claim(string $key, int $ttlSeconds = 604800, ?int $now = null): bool
            {
                return true;
            }

            public function release(string $key): void
            {
                throw new \RuntimeException('DB release error sk_live_release_leak');
            }

            public function count(): int
            {
                return 1;
            }
        };

        $controller2 = new PaymosWebhookController(
            new WebhookVerifier('whsec_secret'),
            $failingDispatcher,
            $throwingReleaseStore,
            604800,
            Constants::MAX_WEBHOOK_BODY_BYTES,
            static fn(): int => 1700000000
        );

        $res2 = $controller2($req);
        self::assertSame(500, $res2->getStatusCode());
        self::assertSame('application/problem+json; charset=utf-8', $res2->headers->get('Content-Type'));
        self::assertStringNotContainsString('Listener crash', (string) $res2->getContent());
        self::assertStringNotContainsString('DB release error', (string) $res2->getContent());
        self::assertStringNotContainsString('sk_live_release_leak', (string) $res2->getContent());
        self::assertStringNotContainsString('whsec_listener_leak', (string) $res2->getContent());
    }

    public function testEnvironmentParityRejectsMismatchedMissingNonBooleanAndConflictingSecretsBeforeDedup(): void
    {
        $dispatched = [];
        $dispatcher = new class ($dispatched) implements EventDispatcherInterface {
            /** @var list<object> */
            private array $events;

            /** @param list<object> $events */
            public function __construct(array &$events)
            {
                $this->events = &$events;
            }

            public function dispatch(object $event, ?string $eventName = null): object
            {
                $this->events[] = $event;

                return $event;
            }
        };

        $store = new InMemoryDeduplicationStore();
        $now = 1700000000;
        $liveVerifier = new WebhookVerifier(
            ['whsec_live_primary', 'whsec_test_stale'],
            300,
            Constants::MAX_WEBHOOK_BODY_BYTES,
            static fn(): int => $now,
            'pk_live_merchant_key',
            'live'
        );
        $controller = new PaymosWebhookController(
            $liveVerifier,
            $dispatcher,
            $store,
            604800,
            Constants::MAX_WEBHOOK_BODY_BYTES,
            static fn(): int => $now,
            'pk_live_merchant_key',
            'live'
        );

        // 1. Live controller rejects sandbox is_test=true, missing, null, string, and int is_test before dedup/dispatch
        $badPayloads = [
            'sandbox_bool' => '{"event_id":"evt_env_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","is_test":true}}',
            'missing_flag' => '{"event_id":"evt_env_2","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_2"}}',
            'null_flag' => '{"event_id":"evt_env_3","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_3","is_test":null}}',
            'string_flag' => '{"event_id":"evt_env_4","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_4","is_test":"false"}}',
            'int_flag' => '{"event_id":"evt_env_5","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_5","is_test":0}}',
        ];

        foreach ($badPayloads as $case => $rawBody) {
            $req = Request::create('/_paymos/webhook', 'POST', [], [], [], [], $rawBody);
            $req->headers->set('X-Webhook-Signature', WebhookVerifier::sign($rawBody, 'whsec_live_primary', $now));
            $res = $controller($req);

            self::assertSame(403, $res->getStatusCode(), 'Expected 403 for case: ' . $case);
            self::assertSame('application/problem+json; charset=utf-8', $res->headers->get('Content-Type'));
            self::assertSame('nosniff', $res->headers->get('X-Content-Type-Options'));
            self::assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));
            $problem = json_decode((string) $res->getContent(), true, 16, JSON_THROW_ON_ERROR);
            self::assertSame('environment_mismatch', $problem['code']);
        }

        // 2. Signed by conflicting whsec_test_stale secret even with is_test=false -> 403 before dedup/dispatch
        $liveBody = '{"event_id":"evt_env_6","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_6","is_test":false}}';
        $conflictReq = Request::create('/_paymos/webhook', 'POST', [], [], [], [], $liveBody);
        $conflictReq->headers->set('X-Webhook-Signature', WebhookVerifier::sign($liveBody, 'whsec_test_stale', $now));
        $conflictRes = $controller($conflictReq);
        self::assertSame(403, $conflictRes->getStatusCode());
        $conflictProblem = json_decode((string) $conflictRes->getContent(), true, 16, JSON_THROW_ON_ERROR);
        self::assertSame('environment_mismatch', $conflictProblem['code']);

        // None of the rejected events claimed dedup or dispatched an event!
        self::assertSame(0, $store->count());
        self::assertCount(0, $dispatched);

        // 3. Matching live delivery (whsec_live_primary + pk_live_* + is_test=false) succeeds -> 200
        $okReq = Request::create('/_paymos/webhook', 'POST', [], [], [], [], $liveBody);
        $okReq->headers->set('X-Webhook-Signature', WebhookVerifier::sign($liveBody, 'whsec_live_primary', $now));
        $okRes = $controller($okReq);
        self::assertSame(200, $okRes->getStatusCode());
        self::assertCount(1, $dispatched);
        self::assertTrue($store->has('evt_env_6', $now));

        // 4. Conflicting explicit environment ('live') vs sandbox apiKey ('pk_test_*') fails closed with 403
        $mismatchConfigController = new PaymosWebhookController(
            new WebhookVerifier('whsec_generic_secret', 300, Constants::MAX_WEBHOOK_BODY_BYTES, static fn(): int => $now, 'pk_test_key', 'live'),
            $dispatcher,
            $store,
            604800,
            Constants::MAX_WEBHOOK_BODY_BYTES,
            static fn(): int => $now,
            'pk_test_key',
            'live'
        );
        $sandboxBody = '{"event_id":"evt_env_7","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_7","is_test":true}}';
        $mismatchConfigReq = Request::create('/_paymos/webhook', 'POST', [], [], [], [], $sandboxBody);
        $mismatchConfigReq->headers->set('X-Webhook-Signature', WebhookVerifier::sign($sandboxBody, 'whsec_generic_secret', $now));
        $mismatchConfigRes = $mismatchConfigController($mismatchConfigReq);
        self::assertSame(403, $mismatchConfigRes->getStatusCode());
        self::assertFalse($store->has('evt_env_7', $now));

        // 5. Verify services.yaml wires api_key and environment into WebhookVerifier and PaymosWebhookController
        $servicesYaml = (string) file_get_contents(dirname(__DIR__) . '/config/services.yaml');
        self::assertStringContainsString("\$apiKey: '%paymos_contao.api_key%'", $servicesYaml);
        self::assertStringContainsString("\$expectedEnvironment: '%paymos_contao.environment%'", $servicesYaml);
    }
}
