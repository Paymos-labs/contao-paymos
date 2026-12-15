<?php

declare(strict_types=1);

namespace Paymos\ContaoBundle\Tests;

use Contao\CoreBundle\ContaoCoreBundle;
use Contao\ManagerPlugin\Bundle\BundlePluginInterface;
use Contao\ManagerPlugin\Bundle\Config\BundleConfig;
use Contao\ManagerPlugin\Bundle\Parser\ParserInterface;
use Contao\ManagerPlugin\Routing\RoutingPluginInterface;
use Paymos\ContaoBundle\ContaoManager\Plugin;
use Paymos\ContaoBundle\Controller\PaymosWebhookController;
use Paymos\ContaoBundle\Core\ApiClient;
use Paymos\ContaoBundle\Core\Constants;
use Paymos\ContaoBundle\Core\WebhookVerifier;
use Paymos\ContaoBundle\PaymosContaoBundle;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Config\Definition\Configurator\DefinitionConfigurator;
use Symfony\Component\Config\Loader\LoaderInterface;
use Symfony\Component\Config\Loader\LoaderResolverInterface;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;
use Symfony\Component\HttpKernel\KernelInterface;
use Symfony\Component\Routing\Route;
use Symfony\Component\Routing\RouteCollection;

final class BundleAndPluginTest extends TestCase
{
    public function testContaoManagerPluginRegistersBundleAfterContaoCoreAndLoadsRoutes(): void
    {
        $plugin = new Plugin();
        self::assertInstanceOf(BundlePluginInterface::class, $plugin);
        self::assertInstanceOf(RoutingPluginInterface::class, $plugin);

        $parser = $this->createStub(ParserInterface::class);
        $bundles = $plugin->getBundles($parser);
        self::assertCount(1, $bundles);
        self::assertInstanceOf(BundleConfig::class, $bundles[0]);
        self::assertSame(PaymosContaoBundle::class, $bundles[0]->getName());
        self::assertSame([ContaoCoreBundle::class], $bundles[0]->getLoadAfter());

        $loadedFile = null;
        $loader = new class ($loadedFile) implements LoaderInterface {
            private ?string $loadedFile;
            private ?LoaderResolverInterface $resolver = null;

            public function __construct(?string &$loadedFile)
            {
                $this->loadedFile = &$loadedFile;
            }

            public function load(mixed $resource, ?string $type = null): mixed
            {
                $this->loadedFile = is_string($resource) ? $resource : null;
                $routes = new RouteCollection();
                $routes->add('paymos_contao_webhook', new Route('/_paymos/webhook'));

                return $routes;
            }

            public function supports(mixed $resource, ?string $type = null): bool
            {
                return true;
            }

            public function getResolver(): LoaderResolverInterface
            {
                if ($this->resolver === null) {
                    throw new \LogicException('Resolver not set.');
                }

                return $this->resolver;
            }

            public function setResolver(LoaderResolverInterface $resolver): void
            {
                $this->resolver = $resolver;
            }
        };

        $resolver = new class ($loader) implements LoaderResolverInterface {
            public function __construct(private LoaderInterface $loader)
            {
            }

            public function resolve(mixed $resource, ?string $type = null): LoaderInterface|false
            {
                return $this->loader;
            }
        };

        $kernel = $this->createStub(KernelInterface::class);
        $routes = $plugin->getRouteCollection($resolver, $kernel);

        self::assertInstanceOf(RouteCollection::class, $routes);
        self::assertNotNull($routes->get('paymos_contao_webhook'));
        self::assertNotNull($loadedFile);
        self::assertTrue(str_ends_with(str_replace('\\', '/', $loadedFile), '/config/routes.yaml'));
        self::assertTrue(is_file($loadedFile));

        // When resolver cannot handle the file, getRouteCollection fails cleanly with null
        $nullResolver = new class implements LoaderResolverInterface {
            public function resolve(mixed $resource, ?string $type = null): LoaderInterface|false
            {
                return false;
            }
        };
        self::assertNull($plugin->getRouteCollection($nullResolver, $kernel));
    }

    public function testBundleConfigureAndLoadExtension(): void
    {
        $bundle = new PaymosContaoBundle();
        self::assertTrue(is_file($bundle->getPath() . '/config/services.yaml'));
        self::assertTrue(is_file($bundle->getPath() . '/config/routes.yaml'));

        if (
            class_exists(\Symfony\Component\Config\Definition\Processor::class)
            && class_exists(\Symfony\Component\HttpKernel\Bundle\BundleExtension::class)
        ) {
            // Full real Symfony Config + DI compilation check when running under Composer/PHPUnit
            $extension = $bundle->getContainerExtension();
            self::assertNotNull($extension);
            self::assertSame('paymos_contao', $extension->getAlias());

            $builder = new ContainerBuilder();
            $builder->setParameter('kernel.environment', 'test');
            $builder->setParameter('kernel.build_dir', sys_get_temp_dir());
            $configuration = $extension->getConfiguration([], $builder);
            self::assertNotNull($configuration);

            $processor = new \Symfony\Component\Config\Definition\Processor();
            $defaults = $processor->processConfiguration($configuration, [[]]);
            self::assertSame('', $defaults['api_key']);
            self::assertSame('', $defaults['api_secret']);
            self::assertSame('', $defaults['environment']);
            self::assertSame('', $defaults['webhook_secret']);
            self::assertSame('', $defaults['previous_webhook_secret']);
            self::assertSame(Constants::DEFAULT_WEBHOOK_TOLERANCE_SECONDS, $defaults['webhook_tolerance_seconds']);
            self::assertSame('', $defaults['project_id']);
            self::assertSame('/_paymos/webhook', $defaults['webhook_path']);
            self::assertSame(Constants::DEFAULT_HTTP_TIMEOUT_SECONDS, $defaults['http_timeout_seconds']);

            // Compile-time env placeholders (including optional default:: env vars) must pass config validation
            $envConfig = $processor->processConfiguration($configuration, [[
                'environment' => '%env(default::PAYMOS_ENVIRONMENT)%',
                'project_id' => '%env(default::PAYMOS_PROJECT_ID)%',
            ]]);
            self::assertSame('%env(default::PAYMOS_ENVIRONMENT)%', $envConfig['environment']);
            self::assertSame('%env(default::PAYMOS_PROJECT_ID)%', $envConfig['project_id']);

            // Static invalid environment values must be rejected at compile time
            try {
                $processor->processConfiguration($configuration, [['environment' => 'invalid_env']]);
                self::fail('Expected invalid static environment rejection.');
            } catch (\Symfony\Component\Config\Definition\Exception\InvalidConfigurationException $e) {
                self::assertStringContainsString('environment', $e->getMessage());
            }

            $extension->load([
                [
                    'api_key' => '%env(PAYMOS_API_KEY)%',
                    'api_secret' => '%env(PAYMOS_API_SECRET)%',
                    'environment' => '%env(default::PAYMOS_ENVIRONMENT)%',
                    'webhook_secret' => '%env(PAYMOS_WEBHOOK_SECRET)%',
                    'previous_webhook_secret' => '%env(default::PAYMOS_PREVIOUS_WEBHOOK_SECRET)%',
                    'webhook_tolerance_seconds' => 600,
                    'project_id' => '%env(default::PAYMOS_PROJECT_ID)%',
                    'webhook_path' => '/_paymos/custom-hook',
                ],
            ], $builder);

            self::assertSame('%env(PAYMOS_API_KEY)%', $builder->getParameter('paymos_contao.api_key'));
            self::assertSame('%env(default::PAYMOS_ENVIRONMENT)%', $builder->getParameter('paymos_contao.environment'));
            self::assertSame('%env(default::PAYMOS_PROJECT_ID)%', $builder->getParameter('paymos_contao.project_id'));
            self::assertSame(600, $builder->getParameter('paymos_contao.webhook_tolerance_seconds'));
            self::assertSame('/_paymos/custom-hook', $builder->getParameter('paymos_contao.webhook_path'));
            self::assertTrue($builder->hasDefinition(ApiClient::class));
            self::assertTrue($builder->hasDefinition(WebhookVerifier::class));
            self::assertTrue($builder->hasDefinition(PaymosWebhookController::class));

            // Non-env container parameter reference is permitted for webhook_path
            $paramBuilder = new ContainerBuilder();
            $paramBuilder->setParameter('kernel.environment', 'test');
            $paramBuilder->setParameter('kernel.build_dir', sys_get_temp_dir());
            $extension->load([['webhook_path' => '%paymos.custom_path%']], $paramBuilder);
            self::assertSame('%paymos.custom_path%', $paramBuilder->getParameter('paymos_contao.webhook_path'));

            foreach (['missing-leading-slash', '%env(PAYMOS_WEBHOOK_PATH)%', "/_paymos/hook\r\n", ' /_paymos/hook', '/_paymos\\hook'] as $badPath) {
                $badBuilder = new ContainerBuilder();
                $badBuilder->setParameter('kernel.environment', 'test');
                $badBuilder->setParameter('kernel.build_dir', sys_get_temp_dir());
                try {
                    $extension->load([['webhook_path' => $badPath]], $badBuilder);
                    self::fail('Expected invalid webhook_path rejection for: ' . $badPath);
                } catch (\InvalidArgumentException $e) {
                    self::assertStringContainsString('webhook_path', $e->getMessage());
                }
            }
        } else {
            // Standalone zero-dependency Symfony stub check
            $definition = new DefinitionConfigurator('paymos_contao');
            $bundle->configure($definition);
            $children = $definition->rootNode()->children;

            self::assertArrayHasKey('api_key', $children);
            self::assertArrayHasKey('api_secret', $children);
            self::assertArrayHasKey('environment', $children);
            self::assertArrayHasKey('webhook_secret', $children);
            self::assertArrayHasKey('previous_webhook_secret', $children);
            self::assertArrayHasKey('webhook_tolerance_seconds', $children);
            self::assertArrayHasKey('project_id', $children);
            self::assertArrayHasKey('webhook_path', $children);
            self::assertArrayHasKey('http_timeout_seconds', $children);

            self::assertSame('scalar', $children['environment']->type);
            self::assertCount(1, $children['environment']->validators);
            $envInvalid = $children['environment']->validators[0]['predicate'];
            self::assertFalse($envInvalid(null));
            self::assertFalse($envInvalid(''));
            self::assertFalse($envInvalid('live'));
            self::assertFalse($envInvalid('sandbox'));
            self::assertFalse($envInvalid('%env(default::PAYMOS_ENVIRONMENT)%'));
            self::assertFalse($envInvalid('env_0123456789abcdef_PAYMOS_ENVIRONMENT_1'));
            self::assertFalse($envInvalid('%app.paymos_env%'));
            self::assertTrue($envInvalid('invalid_env'));
            self::assertTrue($envInvalid(123));

            self::assertSame(300, $children['webhook_tolerance_seconds']->defaultValue);
            self::assertSame(1, $children['webhook_tolerance_seconds']->min);
            self::assertSame(3600, $children['webhook_tolerance_seconds']->max);
            self::assertSame('/_paymos/webhook', $children['webhook_path']->defaultValue);

            $builder = new ContainerBuilder();
            $configurator = new ContainerConfigurator($builder);
            $bundle->loadExtension([
                'api_key' => '%env(PAYMOS_API_KEY)%',
                'api_secret' => '%env(PAYMOS_API_SECRET)%',
                'environment' => '%env(default::PAYMOS_ENVIRONMENT)%',
                'webhook_secret' => '%env(PAYMOS_WEBHOOK_SECRET)%',
                'webhook_tolerance_seconds' => 600,
                'project_id' => '%env(default::PAYMOS_PROJECT_ID)%',
                'webhook_path' => '/_paymos/custom-hook',
            ], $configurator, $builder);

            self::assertSame('%env(PAYMOS_API_KEY)%', $builder->getParameter('paymos_contao.api_key'));
            self::assertSame('%env(default::PAYMOS_ENVIRONMENT)%', $builder->getParameter('paymos_contao.environment'));
            self::assertSame('%env(default::PAYMOS_PROJECT_ID)%', $builder->getParameter('paymos_contao.project_id'));
            self::assertSame(600, $builder->getParameter('paymos_contao.webhook_tolerance_seconds'));
            self::assertSame('/_paymos/custom-hook', $builder->getParameter('paymos_contao.webhook_path'));
            self::assertSame(['../config/services.yaml'], $configurator->importedFiles);

            // Non-env container parameter reference is permitted
            $bundle->loadExtension(['webhook_path' => '%paymos.custom_path%'], $configurator, $builder);
            self::assertSame('%paymos.custom_path%', $builder->getParameter('paymos_contao.webhook_path'));

            foreach (['missing-leading-slash', '%env(PAYMOS_WEBHOOK_PATH)%', "/_paymos/hook\r\n", ' /_paymos/hook', '/_paymos\\hook'] as $badPath) {
                try {
                    $bundle->loadExtension(['webhook_path' => $badPath], $configurator, $builder);
                    self::fail('Expected invalid webhook_path rejection for: ' . $badPath);
                } catch (\InvalidArgumentException $e) {
                    self::assertStringContainsString('webhook_path', $e->getMessage());
                }
            }
        }
    }

    public function testComposerJsonAndConfigYamlFilesMatchContaoExtensionRegistryRequirements(): void
    {
        $root = dirname(__DIR__);
        $composerRaw = file_get_contents($root . '/composer.json');
        self::assertTrue(is_string($composerRaw) && $composerRaw !== '');
        $composer = json_decode($composerRaw, true, 32, JSON_THROW_ON_ERROR);

        self::assertSame('paymos/contao-paymos-bundle', $composer['name']);
        self::assertSame('contao-bundle', $composer['type']);
        self::assertSame('MIT', $composer['license']);
        self::assertSame('https://paymos.io/docs/overview', $composer['homepage']);
        self::assertSame('Paymos Labs', $composer['authors'][0]['name']);
        self::assertSame('support@paymos.io', $composer['authors'][0]['email']);
        self::assertSame('https://paymos.io', $composer['authors'][0]['homepage']);
        self::assertSame('https://github.com/Paymos-labs/contao-paymos/issues', $composer['support']['issues']);
        self::assertSame('https://github.com/Paymos-labs/contao-paymos', $composer['support']['source']);
        self::assertSame('https://paymos.io/docs/server-sdks', $composer['support']['docs']);
        self::assertSame('^8.1', $composer['require']['php']);
        self::assertSame('^5.3', $composer['require']['contao/core-bundle']);
        self::assertSame('^3.0', $composer['require']['symfony/event-dispatcher-contracts']);
        self::assertSame('^6.4 || ^7.0', $composer['require']['symfony/yaml']);
        self::assertSame(Plugin::class, $composer['extra']['contao-manager-plugin']);
        self::assertSame('src/', $composer['autoload']['psr-4']['Paymos\\ContaoBundle\\']);
        self::assertSame('tests/', $composer['autoload-dev']['psr-4']['Paymos\\ContaoBundle\\Tests\\']);

        $routesYaml = file_get_contents($root . '/config/routes.yaml');
        self::assertTrue(is_string($routesYaml));
        self::assertStringContainsString('%paymos_contao.webhook_path%', $routesYaml);
        self::assertStringContainsString(PaymosWebhookController::class, $routesYaml);
        self::assertStringContainsString('_token_check: false', $routesYaml);

        $servicesYaml = file_get_contents($root . '/config/services.yaml');
        self::assertTrue(is_string($servicesYaml));
        self::assertStringContainsString(ApiClient::class, $servicesYaml);
        self::assertStringContainsString(WebhookVerifier::class, $servicesYaml);
        self::assertStringContainsString(PaymosWebhookController::class, $servicesYaml);
    }
}
