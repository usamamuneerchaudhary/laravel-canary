<?php

declare(strict_types=1);

namespace Usamamuneerchaudhary\Canary;

use Filament\Contracts\Plugin;
use Filament\Panel;
use Usamamuneerchaudhary\Canary\Filament\Resources\CanaryTokenResource;
use Usamamuneerchaudhary\Canary\Filament\Resources\CanaryTripResource;

final class CanaryPlugin implements Plugin
{
    /**
     * Create a new Canary plugin instance.
     */
    public static function make(): static
    {
        return new self;
    }

    /**
     * Return the unique Filament plugin identifier.
     */
    public function getId(): string
    {
        return 'canary';
    }

    /**
     * Register the read-only canary trip and token resources on the panel.
     */
    public function register(Panel $panel): void
    {
        $panel->resources([
            CanaryTripResource::class,
            CanaryTokenResource::class,
        ]);
    }

    /**
     * Perform any panel boot hooks required by the plugin.
     */
    public function boot(Panel $panel): void {}
}
