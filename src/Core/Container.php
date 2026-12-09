<?php
declare(strict_types=1);

namespace ShadowWatch\Core;

use Closure;
use RuntimeException;

/**
 * Lightweight dependency injection container supporting singletons and factories.
 */
final class Container
{
    /** @var array<string, Closure> */
    private array $bindings = [];

    /** @var array<string, mixed> */
    private array $instances = [];

    public function bind(string $abstract, Closure $factory): void
    {
        $this->bindings[$abstract] = $factory;
    }

    public function singleton(string $abstract, Closure $factory): void
    {
        $this->bindings[$abstract] = function (Container $c) use ($abstract, $factory) {
            if (!array_key_exists($abstract, $this->instances)) {
                $this->instances[$abstract] = $factory($c);
            }
            return $this->instances[$abstract];
        };
    }

    public function instance(string $abstract, mixed $instance): void
    {
        $this->instances[$abstract] = $instance;
    }

    public function make(string $abstract): mixed
    {
        if (array_key_exists($abstract, $this->instances) && !isset($this->bindings[$abstract])) {
            return $this->instances[$abstract];
        }

        if (isset($this->bindings[$abstract])) {
            return ($this->bindings[$abstract])($this);
        }

        if (class_exists($abstract)) {
            return new $abstract();
        }

        throw new RuntimeException("Unable to resolve service: {$abstract}");
    }

    public function has(string $abstract): bool
    {
        return isset($this->bindings[$abstract]) || array_key_exists($abstract, $this->instances);
    }
}
