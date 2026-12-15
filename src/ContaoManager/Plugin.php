<?php

declare(strict_types=1);

namespace Paymos\ContaoBundle\ContaoManager;

use Contao\CoreBundle\ContaoCoreBundle;
use Contao\ManagerPlugin\Bundle\BundlePluginInterface;
use Contao\ManagerPlugin\Bundle\Config\BundleConfig;
use Contao\ManagerPlugin\Bundle\Parser\ParserInterface;
use Contao\ManagerPlugin\Routing\RoutingPluginInterface;
use Paymos\ContaoBundle\PaymosContaoBundle;
use Symfony\Component\Config\Loader\LoaderResolverInterface;
use Symfony\Component\HttpKernel\KernelInterface;
use Symfony\Component\Routing\RouteCollection;

/**
 * Contao Manager Plugin registering PaymosContaoBundle after ContaoCoreBundle
 * and exposing the bundle's webhook routes automatically.
 */
final class Plugin implements BundlePluginInterface, RoutingPluginInterface
{
    /**
     * @return list<BundleConfig>
     */
    public function getBundles(ParserInterface $parser): array
    {
        return [
            BundleConfig::create(PaymosContaoBundle::class)
                ->setLoadAfter([ContaoCoreBundle::class]),
        ];
    }

    public function getRouteCollection(LoaderResolverInterface $resolver, KernelInterface $kernel): ?RouteCollection
    {
        $file = dirname(__DIR__, 2) . '/config/routes.yaml';
        $loader = $resolver->resolve($file);
        if ($loader === false) {
            return null;
        }

        $routes = $loader->load($file);

        return $routes instanceof RouteCollection ? $routes : null;
    }
}
