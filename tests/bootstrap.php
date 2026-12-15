<?php

/**
 * Standalone PHPUnit & Zero-Dependency Test Bootstrap for paymos/contao-paymos-bundle.
 *
 * Loads Composer's vendor/autoload.php when available. When running offline via
 * `php tests/run.php` without Composer dependencies installed, registers PSR-4
 * autoloading plus guarded lightweight Symfony, Contao, and PHPUnit stubs.
 */

declare(strict_types=1);

namespace {
    $vendorAutoload = dirname(__DIR__) . DIRECTORY_SEPARATOR . 'vendor' . DIRECTORY_SEPARATOR . 'autoload.php';
    if (is_file($vendorAutoload)) {
        require_once $vendorAutoload;
    }

    spl_autoload_register(static function (string $class): void {
        $testPrefix = 'Paymos\\ContaoBundle\\Tests\\';
        if (str_starts_with($class, $testPrefix)) {
            $relative = substr($class, strlen($testPrefix));
            $path = __DIR__ . DIRECTORY_SEPARATOR . str_replace('\\', DIRECTORY_SEPARATOR, $relative) . '.php';
            if (is_file($path)) {
                require_once $path;
            }

            return;
        }

        $srcPrefix = 'Paymos\\ContaoBundle\\';
        if (!str_starts_with($class, $srcPrefix)) {
            return;
        }
        $relative = substr($class, strlen($srcPrefix));
        $path = dirname(__DIR__) . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . str_replace('\\', DIRECTORY_SEPARATOR, $relative) . '.php';
        if (is_file($path)) {
            require_once $path;
        }
    });
}

// Guarded Symfony Contracts EventDispatcher stubs
namespace Symfony\Contracts\EventDispatcher {
    if (!class_exists(Event::class)) {
        class Event
        {
            private bool $propagationStopped = false;

            public function isPropagationStopped(): bool
            {
                return $this->propagationStopped;
            }

            public function stopPropagation(): void
            {
                $this->propagationStopped = true;
            }
        }
    }

    if (!interface_exists(EventDispatcherInterface::class)) {
        interface EventDispatcherInterface
        {
            public function dispatch(object $event, ?string $eventName = null): object;
        }
    }
}

// Guarded Symfony HttpFoundation stubs
namespace Symfony\Component\HttpFoundation {
    if (!class_exists(HeaderBag::class)) {
        class HeaderBag
        {
            /** @var array<string, list<string|null>> */
            protected array $headers = [];

            /**
             * @param array<string, string|list<string|null>|null> $headers
             */
            public function __construct(array $headers = [])
            {
                foreach ($headers as $key => $values) {
                    $this->set((string) $key, $values);
                }
            }

            /**
             * @param string|list<string|null>|null $values
             */
            public function set(string $key, string|array|null $values, bool $replace = true): void
            {
                $normalizedKey = strtr(strtolower($key), '_', '-');
                if (is_array($values)) {
                    $list = array_values($values);
                    if ($replace || !isset($this->headers[$normalizedKey])) {
                        $this->headers[$normalizedKey] = $list;
                    } else {
                        $this->headers[$normalizedKey] = array_merge($this->headers[$normalizedKey], $list);
                    }
                } elseif ($replace || !isset($this->headers[$normalizedKey])) {
                    $this->headers[$normalizedKey] = [$values];
                } else {
                    $this->headers[$normalizedKey][] = $values;
                }
            }

            public function get(string $key, ?string $default = null): ?string
            {
                $normalizedKey = strtr(strtolower($key), '_', '-');
                if (!isset($this->headers[$normalizedKey]) || $this->headers[$normalizedKey] === []) {
                    return $default;
                }

                $first = $this->headers[$normalizedKey][0];

                return $first === null ? $default : (string) $first;
            }

            public function has(string $key): bool
            {
                $normalizedKey = strtr(strtolower($key), '_', '-');

                return isset($this->headers[$normalizedKey]);
            }

            /**
             * @return array<string, list<string|null>>|list<string|null>
             */
            public function all(?string $key = null): array
            {
                if ($key !== null) {
                    $normalizedKey = strtr(strtolower($key), '_', '-');

                    return $this->headers[$normalizedKey] ?? [];
                }

                return $this->headers;
            }
        }
    }

    if (!class_exists(Request::class)) {
        class Request
        {
            public HeaderBag $headers;
            private string $method;
            /** @var string|resource */
            private mixed $content;
            private string $uri;

            /**
             * @param array<string, mixed> $server
             * @param string|resource $content
             */
            public function __construct(string $uri = '/', string $method = 'GET', array $server = [], mixed $content = '')
            {
                $this->uri = $uri;
                $this->method = strtoupper($method);
                $this->content = is_resource($content) ? $content : (is_string($content) ? $content : '');
                $headers = [];
                foreach ($server as $k => $v) {
                    $upper = strtoupper((string) $k);
                    if (str_starts_with($upper, 'HTTP_')) {
                        $headers[strtolower(str_replace('_', '-', substr($upper, 5)))] = (string) $v;
                    } elseif (in_array($upper, ['CONTENT_TYPE', 'CONTENT_LENGTH'], true)) {
                        $headers[strtolower(str_replace('_', '-', $upper))] = (string) $v;
                    }
                }
                $this->headers = new HeaderBag($headers);
            }

            /**
             * @param array<string, mixed> $parameters
             * @param array<string, mixed> $cookies
             * @param array<string, mixed> $files
             * @param array<string, mixed> $server
             */
            public static function create(
                string $uri,
                string $method = 'GET',
                array $parameters = [],
                array $cookies = [],
                array $files = [],
                array $server = [],
                mixed $content = null
            ): self {
                return new self($uri, $method, $server, is_resource($content) || is_string($content) ? $content : '');
            }

            public function getMethod(): string
            {
                return $this->method;
            }

            /**
             * @return ($asResource is true ? resource : string)
             */
            public function getContent(bool $asResource = false): mixed
            {
                if ($asResource) {
                    if (is_resource($this->content)) {
                        rewind($this->content);

                        return $this->content;
                    }
                    $resource = fopen('php://temp', 'r+');
                    if ($resource === false) {
                        throw new \RuntimeException('Failed to open php://temp stream.');
                    }
                    fwrite($resource, $this->content);
                    rewind($resource);

                    return $resource;
                }

                if (is_resource($this->content)) {
                    rewind($this->content);

                    return (string) stream_get_contents($this->content);
                }

                return $this->content;
            }

            public function getRequestUri(): string
            {
                return $this->uri;
            }
        }
    }

    if (!class_exists(Response::class)) {
        class Response
        {
            public HeaderBag $headers;
            private string $content;
            private int $statusCode;

            /**
             * @param array<string, string|list<string|null>|null> $headers
             */
            public function __construct(?string $content = '', int $status = 200, array $headers = [])
            {
                $this->content = $content ?? '';
                $this->statusCode = $status;
                $this->headers = new HeaderBag($headers);
            }

            public function getContent(): string
            {
                return $this->content;
            }

            public function getStatusCode(): int
            {
                return $this->statusCode;
            }
        }
    }
}

// Guarded Symfony Config / DI / HttpKernel / Routing stubs
namespace Symfony\Component\Config\Definition\Configurator {
    if (!class_exists(DefinitionConfigurator::class)) {
        class NodeStub
        {
            public string $name;
            public string $type;
            public mixed $defaultValue = null;
            public ?int $min = null;
            public ?int $max = null;
            /** @var list<mixed>|null */
            public ?array $values = null;
            public string $info = '';
            /** @var list<array{predicate: callable(mixed): bool, message: string}> */
            public array $validators = [];
            /** @var array<string, NodeStub> */
            public array $children = [];
            private ?NodeStub $parent;
            /** @var callable(mixed): bool|null */
            private $pendingPredicate = null;

            public function __construct(string $name, string $type = 'array', ?NodeStub $parent = null)
            {
                $this->name = $name;
                $this->type = $type;
                $this->parent = $parent;
            }

            public function children(): self
            {
                return $this;
            }

            public function scalarNode(string $name): self
            {
                $child = new self($name, 'scalar', $this);
                $this->children[$name] = $child;

                return $child;
            }

            public function integerNode(string $name): self
            {
                $child = new self($name, 'integer', $this);
                $this->children[$name] = $child;

                return $child;
            }

            public function enumNode(string $name): self
            {
                $child = new self($name, 'enum', $this);
                $this->children[$name] = $child;

                return $child;
            }

            /**
             * @param list<mixed> $values
             */
            public function values(array $values): self
            {
                $this->values = $values;

                return $this;
            }

            public function defaultValue(mixed $value): self
            {
                $this->defaultValue = $value;

                return $this;
            }

            public function min(int $min): self
            {
                $this->min = $min;

                return $this;
            }

            public function max(int $max): self
            {
                $this->max = $max;

                return $this;
            }

            public function info(string $info): self
            {
                $this->info = $info;

                return $this;
            }

            public function validate(): self
            {
                return new self($this->name . '.validate', 'validate', $this);
            }

            /**
             * @param callable(mixed): bool $predicate
             */
            public function ifTrue(callable $predicate): self
            {
                $this->pendingPredicate = $predicate;

                return $this;
            }

            public function thenInvalid(string $message): self
            {
                if ($this->parent !== null && $this->pendingPredicate !== null) {
                    $this->parent->validators[] = [
                        'predicate' => $this->pendingPredicate,
                        'message' => $message,
                    ];
                }
                $this->pendingPredicate = null;

                return $this;
            }

            public function end(): self
            {
                return $this->parent ?? $this;
            }
        }

        class DefinitionConfigurator
        {
            private NodeStub $root;

            public function __construct(string $rootName = 'paymos_contao')
            {
                $this->root = new NodeStub($rootName, 'array');
            }

            public function rootNode(): NodeStub
            {
                return $this->root;
            }
        }
    }
}

namespace Symfony\Component\Config\Loader {
    if (!interface_exists(LoaderInterface::class)) {
        interface LoaderInterface
        {
            public function load(mixed $resource, ?string $type = null): mixed;

            public function supports(mixed $resource, ?string $type = null): bool;

            public function getResolver(): LoaderResolverInterface;

            public function setResolver(LoaderResolverInterface $resolver): void;
        }
    }

    if (!interface_exists(LoaderResolverInterface::class)) {
        interface LoaderResolverInterface
        {
            public function resolve(mixed $resource, ?string $type = null): LoaderInterface|false;
        }
    }
}

namespace Symfony\Component\DependencyInjection {
    if (!class_exists(ContainerBuilder::class)) {
        class ContainerBuilder
        {
            /** @var array<string, mixed> */
            private array $parameters = [];

            public function setParameter(string $name, mixed $value): void
            {
                $this->parameters[$name] = $value;
            }

            public function getParameter(string $name): mixed
            {
                if (!array_key_exists($name, $this->parameters)) {
                    throw new \InvalidArgumentException("Unknown parameter: {$name}");
                }

                return $this->parameters[$name];
            }

            public function hasParameter(string $name): bool
            {
                return array_key_exists($name, $this->parameters);
            }

            /**
             * @return array<string, mixed>
             */
            public function allParameters(): array
            {
                return $this->parameters;
            }
        }
    }
}

namespace Symfony\Component\DependencyInjection\Loader\Configurator {
    use Symfony\Component\DependencyInjection\ContainerBuilder;

    if (!class_exists(ParametersConfigurator::class)) {
        class ParametersConfigurator
        {
            public function __construct(private ContainerBuilder $builder)
            {
            }

            public function set(string $name, mixed $value): self
            {
                $this->builder->setParameter($name, $value);

                return $this;
            }
        }
    }

    if (!class_exists(ContainerConfigurator::class)) {
        class ContainerConfigurator
        {
            /** @var list<string> */
            public array $importedFiles = [];

            public function __construct(private ContainerBuilder $builder)
            {
            }

            public function parameters(): ParametersConfigurator
            {
                return new ParametersConfigurator($this->builder);
            }

            public function import(string $resource, ?string $type = null, bool|string $ignoreErrors = false): void
            {
                $this->importedFiles[] = $resource;
            }
        }
    }
}

namespace Symfony\Component\Routing {
    if (!class_exists(Route::class)) {
        class Route
        {
            /**
             * @param array<string, mixed> $defaults
             */
            public function __construct(
                private string $path,
                private array $defaults = []
            ) {
            }

            public function getPath(): string
            {
                return $this->path;
            }

            /**
             * @return array<string, mixed>
             */
            public function getDefaults(): array
            {
                return $this->defaults;
            }
        }
    }

    if (!class_exists(RouteCollection::class)) {
        class RouteCollection
        {
            /** @var array<string, Route> */
            private array $routes = [];

            public function add(string $name, Route $route): void
            {
                $this->routes[$name] = $route;
            }

            public function get(string $name): ?Route
            {
                return $this->routes[$name] ?? null;
            }

            /**
             * @return array<string, Route>
             */
            public function all(): array
            {
                return $this->routes;
            }
        }
    }
}

namespace Symfony\Component\HttpKernel {
    if (!interface_exists(KernelInterface::class)) {
        interface KernelInterface
        {
        }
    }
}

namespace Symfony\Component\HttpKernel\Bundle {
    use Symfony\Component\Config\Definition\Configurator\DefinitionConfigurator;
    use Symfony\Component\DependencyInjection\ContainerBuilder;
    use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;

    if (!class_exists(Bundle::class)) {
        abstract class Bundle
        {
            public function getName(): string
            {
                $pos = strrpos(static::class, '\\');

                return $pos === false ? static::class : substr(static::class, $pos + 1);
            }
        }
    }

    if (!class_exists(AbstractBundle::class)) {
        abstract class AbstractBundle extends Bundle
        {
            protected string $extensionAlias = '';

            public function configure(DefinitionConfigurator $definition): void
            {
            }

            /**
             * @param array<string, mixed> $config
             */
            public function loadExtension(array $config, ContainerConfigurator $container, ContainerBuilder $builder): void
            {
            }

            public function getExtensionAlias(): string
            {
                return $this->extensionAlias;
            }

            public function getPath(): string
            {
                $reflected = new \ReflectionObject($this);

                return dirname((string) $reflected->getFileName(), 2);
            }
        }
    }
}

// Guarded Contao 5 CoreBundle and Contao Manager Plugin stubs
namespace Contao\CoreBundle {
    if (!class_exists(ContaoCoreBundle::class)) {
        class ContaoCoreBundle
        {
        }
    }
}

namespace Contao\ManagerPlugin\Bundle\Config {
    if (!interface_exists(ConfigInterface::class)) {
        interface ConfigInterface
        {
            public function getName(): string;

            /** @return list<string> */
            public function getLoadAfter(): array;
        }
    }

    if (!class_exists(BundleConfig::class)) {
        class BundleConfig implements ConfigInterface
        {
            private string $name;

            /** @var list<string> */
            private array $loadAfter = [];

            public function __construct(string $name)
            {
                $this->name = $name;
            }

            public static function create(string $name): self
            {
                return new self($name);
            }

            public function getName(): string
            {
                return $this->name;
            }

            /**
             * @param list<string> $loadAfter
             */
            public function setLoadAfter(array $loadAfter): self
            {
                $this->loadAfter = $loadAfter;
                sort($this->loadAfter);

                return $this;
            }

            /**
             * @return list<string>
             */
            public function getLoadAfter(): array
            {
                return $this->loadAfter;
            }
        }
    }
}

namespace Contao\ManagerPlugin\Bundle\Parser {
    if (!interface_exists(ParserInterface::class)) {
        interface ParserInterface
        {
            public function parse(mixed $resource, ?string $type = null): array;

            public function supports(mixed $resource, ?string $type = null): bool;
        }
    }
}

namespace Contao\ManagerPlugin\Bundle {
    use Contao\ManagerPlugin\Bundle\Config\ConfigInterface;
    use Contao\ManagerPlugin\Bundle\Parser\ParserInterface;

    if (!interface_exists(BundlePluginInterface::class)) {
        interface BundlePluginInterface
        {
            /**
             * @return array<ConfigInterface>
             */
            public function getBundles(ParserInterface $parser);
        }
    }
}

namespace Contao\ManagerPlugin\Routing {
    use Symfony\Component\Config\Loader\LoaderResolverInterface;
    use Symfony\Component\HttpKernel\KernelInterface;
    use Symfony\Component\Routing\RouteCollection;

    if (!interface_exists(RoutingPluginInterface::class)) {
        interface RoutingPluginInterface
        {
            /**
             * @return RouteCollection|null
             */
            public function getRouteCollection(LoaderResolverInterface $resolver, KernelInterface $kernel);
        }
    }
}

// Lightweight PHPUnit\Framework\TestCase polyfill loaded ONLY when running
// tests/run.php offline without vendor/phpunit installed.
namespace PHPUnit\Framework {
    if (!class_exists(AssertionFailedError::class)) {
        class AssertionFailedError extends \RuntimeException
        {
        }
    }

    if (!class_exists(TestCase::class)) {
        abstract class TestCase
        {
            private ?string $expectedExceptionClass = null;

            public function __construct(string $name = '')
            {
            }

            public static function setUpBeforeClass(): void
            {
            }

            public static function tearDownAfterClass(): void
            {
            }

            protected function setUp(): void
            {
            }

            protected function tearDown(): void
            {
            }

            public function runTestMethod(string $method): void
            {
                $this->expectedExceptionClass = null;
                $this->setUp();
                try {
                    $this->{$method}();
                    if ($this->expectedExceptionClass !== null) {
                        throw new AssertionFailedError(
                            'Failed asserting that exception of type "' . $this->expectedExceptionClass . '" was thrown.'
                        );
                    }
                } catch (\Throwable $e) {
                    if ($this->expectedExceptionClass !== null && $e instanceof $this->expectedExceptionClass) {
                        return;
                    }
                    throw $e;
                } finally {
                    $this->tearDown();
                }
            }

            protected function expectException(string $exceptionClass): void
            {
                $this->expectedExceptionClass = $exceptionClass;
            }

            /**
             * @template T of object
             * @param class-string<T> $originalClassName
             * @return T
             */
            protected function createStub(string $originalClassName): object
            {
                if ($originalClassName === \Symfony\Component\HttpKernel\KernelInterface::class) {
                    return new class implements \Symfony\Component\HttpKernel\KernelInterface {
                    };
                }
                if ($originalClassName === \Contao\ManagerPlugin\Bundle\Parser\ParserInterface::class) {
                    return new class implements \Contao\ManagerPlugin\Bundle\Parser\ParserInterface {
                        public function parse(mixed $resource, ?string $type = null): array
                        {
                            return [];
                        }

                        public function supports(mixed $resource, ?string $type = null): bool
                        {
                            return false;
                        }
                    };
                }

                throw new AssertionFailedError('Unsupported standalone stub type: ' . $originalClassName);
            }

            public static function assertSame(mixed $expected, mixed $actual, string $message = ''): void
            {
                if ($expected !== $actual) {
                    throw new AssertionFailedError(
                        ($message !== '' ? $message . ': ' : '')
                        . 'Failed asserting that ' . var_export($actual, true) . ' is identical to ' . var_export($expected, true)
                    );
                }
            }

            public static function assertNotSame(mixed $expected, mixed $actual, string $message = ''): void
            {
                if ($expected === $actual) {
                    throw new AssertionFailedError(
                        ($message !== '' ? $message . ': ' : '')
                        . 'Failed asserting that two values are not identical.'
                    );
                }
            }

            public static function assertEquals(mixed $expected, mixed $actual, string $message = ''): void
            {
                if ($expected != $actual) {
                    throw new AssertionFailedError(
                        ($message !== '' ? $message . ': ' : '')
                        . 'Failed asserting that ' . var_export($actual, true) . ' equals ' . var_export($expected, true)
                    );
                }
            }

            public static function assertTrue(mixed $condition, string $message = ''): void
            {
                if ($condition !== true) {
                    throw new AssertionFailedError($message !== '' ? $message : 'Failed asserting that condition is true.');
                }
            }

            public static function assertFalse(mixed $condition, string $message = ''): void
            {
                if ($condition !== false) {
                    throw new AssertionFailedError($message !== '' ? $message : 'Failed asserting that condition is false.');
                }
            }

            public static function assertNull(mixed $actual, string $message = ''): void
            {
                if ($actual !== null) {
                    throw new AssertionFailedError($message !== '' ? $message : 'Failed asserting that value is null.');
                }
            }

            public static function assertNotNull(mixed $actual, string $message = ''): void
            {
                if ($actual === null) {
                    throw new AssertionFailedError($message !== '' ? $message : 'Failed asserting that value is not null.');
                }
            }

            public static function assertCount(int $expectedCount, array|\Countable $haystack, string $message = ''): void
            {
                $actual = count($haystack);
                if ($actual !== $expectedCount) {
                    throw new AssertionFailedError(
                        ($message !== '' ? $message . ': ' : '')
                        . "Failed asserting that actual size {$actual} matches expected size {$expectedCount}."
                    );
                }
            }

            public static function assertStringContainsString(string $needle, string $haystack, string $message = ''): void
            {
                if (!str_contains($haystack, $needle)) {
                    throw new AssertionFailedError(
                        ($message !== '' ? $message . ': ' : '')
                        . "Failed asserting that '{$haystack}' contains '{$needle}'."
                    );
                }
            }

            public static function assertStringNotContainsString(string $needle, string $haystack, string $message = ''): void
            {
                if (str_contains($haystack, $needle)) {
                    throw new AssertionFailedError(
                        ($message !== '' ? $message . ': ' : '')
                        . "Failed asserting that '{$haystack}' does not contain '{$needle}'."
                    );
                }
            }

            public static function assertArrayHasKey(int|string $key, array $array, string $message = ''): void
            {
                if (!array_key_exists($key, $array)) {
                    throw new AssertionFailedError(
                        ($message !== '' ? $message . ': ' : '')
                        . "Failed asserting that an array has the key '{$key}'."
                    );
                }
            }

            public static function assertArrayNotHasKey(int|string $key, array $array, string $message = ''): void
            {
                if (array_key_exists($key, $array)) {
                    throw new AssertionFailedError(
                        ($message !== '' ? $message . ': ' : '')
                        . "Failed asserting that an array does not have the key '{$key}'."
                    );
                }
            }

            public static function assertInstanceOf(string $expected, mixed $actual, string $message = ''): void
            {
                if (!($actual instanceof $expected)) {
                    throw new AssertionFailedError(
                        ($message !== '' ? $message . ': ' : '')
                        . 'Failed asserting that value is an instance of ' . $expected . '.'
                    );
                }
            }

            public static function assertContains(mixed $needle, iterable $haystack, string $message = ''): void
            {
                foreach ($haystack as $item) {
                    if ($item === $needle) {
                        return;
                    }
                }
                throw new AssertionFailedError(
                    ($message !== '' ? $message . ': ' : '')
                    . 'Failed asserting that iterable contains ' . var_export($needle, true) . '.'
                );
            }

            public static function assertNotContains(mixed $needle, iterable $haystack, string $message = ''): void
            {
                foreach ($haystack as $item) {
                    if ($item === $needle) {
                        throw new AssertionFailedError(
                            ($message !== '' ? $message . ': ' : '')
                            . 'Failed asserting that iterable does not contain ' . var_export($needle, true) . '.'
                        );
                    }
                }
            }

            public static function fail(string $message = ''): never
            {
                throw new AssertionFailedError($message !== '' ? $message : 'Test failed.');
            }
        }
    }
}
