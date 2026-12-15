<?php

declare(strict_types=1);

namespace Paymos\ContaoBundle;

use Paymos\ContaoBundle\Core\Constants;
use Symfony\Component\Config\Definition\Configurator\DefinitionConfigurator;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;
use Symfony\Component\HttpKernel\Bundle\AbstractBundle;

/**
 * Official Contao 5 Symfony Bundle for Paymos crypto payments.
 */
final class PaymosContaoBundle extends AbstractBundle
{
    protected string $extensionAlias = 'paymos_contao';

    public function configure(DefinitionConfigurator $definition): void
    {
        $definition->rootNode()
            ->children()
                ->scalarNode('api_key')
                    ->defaultValue('')
                    ->info('Paymos Merchant API key (pk_live_*, pk_test_*, rk_live_*, or rk_test_*). Widget keys (wgt_*) are rejected.')
                ->end()
                ->scalarNode('api_secret')
                    ->defaultValue('')
                    ->info('Paymos Merchant API secret paired with api_key for HMAC-SHA256 signing.')
                ->end()
                ->scalarNode('environment')
                    ->defaultValue('')
                    ->info('Optional explicit environment guard ("live" or "sandbox"). Both environments use https://api.paymos.io.')
                    ->validate()
                        ->ifTrue(static function (mixed $value): bool {
                            if ($value === null) {
                                return false;
                            }
                            if (!is_string($value)) {
                                return true;
                            }
                            if (in_array(strtolower(trim($value)), ['', 'live', 'sandbox'], true)) {
                                return false;
                            }
                            if (preg_match('/^%env\(.+\)%$/', $value) === 1) {
                                return false;
                            }
                            if (preg_match('/^env_[0-9a-f]{16,}_[A-Za-z0-9_]+$/i', $value) === 1) {
                                return false;
                            }

                            return preg_match('/^%[A-Za-z0-9._-]+%$/', $value) !== 1;
                        })
                        ->thenInvalid('paymos_contao.environment must be "live", "sandbox", empty, or a Symfony env/parameter placeholder.')
                    ->end()
                ->end()
                ->scalarNode('webhook_secret')
                    ->defaultValue('')
                    ->info('Primary Paymos webhook signing secret (whsec_*).')
                ->end()
                ->scalarNode('previous_webhook_secret')
                    ->defaultValue('')
                    ->info('Optional previous Paymos webhook signing secret active during 24h secret rotation.')
                ->end()
                ->integerNode('webhook_tolerance_seconds')
                    ->defaultValue(Constants::DEFAULT_WEBHOOK_TOLERANCE_SECONDS)
                    ->min(Constants::MIN_WEBHOOK_TOLERANCE_SECONDS)
                    ->max(Constants::MAX_WEBHOOK_TOLERANCE_SECONDS)
                    ->info('Webhook timestamp replay window in seconds (1-3600, default 300).')
                ->end()
                ->scalarNode('project_id')
                    ->defaultValue('')
                    ->info('Optional default Paymos project_id used when creating invoices.')
                ->end()
                ->scalarNode('webhook_path')
                    ->defaultValue(Constants::DEFAULT_WEBHOOK_PATH)
                    ->info('HTTP POST path handled by PaymosWebhookController (default /_paymos/webhook).')
                ->end()
                ->integerNode('http_timeout_seconds')
                    ->defaultValue(Constants::DEFAULT_HTTP_TIMEOUT_SECONDS)
                    ->min(Constants::MIN_HTTP_TIMEOUT_SECONDS)
                    ->max(Constants::MAX_HTTP_TIMEOUT_SECONDS)
                    ->info('Outbound HTTPS cURL timeout in seconds (5-60, default 15).')
                ->end()
            ->end();
    }

    /**
     * @param array<string, mixed> $config
     */
    public function loadExtension(array $config, ContainerConfigurator $container, ContainerBuilder $builder): void
    {
        $rawWebhookPath = $config['webhook_path'] ?? Constants::DEFAULT_WEBHOOK_PATH;
        if (!is_string($rawWebhookPath) || preg_match('/[\x00-\x1F\x7F\s\\\\]/', $rawWebhookPath) === 1) {
            throw new \InvalidArgumentException('paymos_contao.webhook_path must not contain whitespace, backslashes, or control characters.');
        }

        $webhookPath = $rawWebhookPath === '' ? Constants::DEFAULT_WEBHOOK_PATH : $rawWebhookPath;
        $isValidParameterRef = preg_match('/^%(?!env\()[A-Za-z0-9._-]+%$/', $webhookPath) === 1;
        $isValidLiteralPath = str_starts_with($webhookPath, '/');
        if (!$isValidParameterRef && !$isValidLiteralPath) {
            throw new \InvalidArgumentException('paymos_contao.webhook_path must start with "/" or be a non-env Symfony container parameter reference.');
        }

        $parameters = $container->parameters();
        $parameters->set('paymos_contao.api_key', (string) ($config['api_key'] ?? ''));
        $parameters->set('paymos_contao.api_secret', (string) ($config['api_secret'] ?? ''));
        $parameters->set('paymos_contao.environment', (string) ($config['environment'] ?? ''));
        $parameters->set('paymos_contao.webhook_secret', (string) ($config['webhook_secret'] ?? ''));
        $parameters->set('paymos_contao.previous_webhook_secret', (string) ($config['previous_webhook_secret'] ?? ''));
        $parameters->set(
            'paymos_contao.webhook_tolerance_seconds',
            (int) ($config['webhook_tolerance_seconds'] ?? Constants::DEFAULT_WEBHOOK_TOLERANCE_SECONDS)
        );
        $parameters->set('paymos_contao.project_id', (string) ($config['project_id'] ?? ''));
        $parameters->set('paymos_contao.webhook_path', $webhookPath);
        $parameters->set(
            'paymos_contao.http_timeout_seconds',
            (int) ($config['http_timeout_seconds'] ?? Constants::DEFAULT_HTTP_TIMEOUT_SECONDS)
        );

        $container->import('../config/services.yaml');
    }
}
