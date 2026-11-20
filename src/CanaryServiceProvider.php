<?php

declare(strict_types=1);

namespace Usamamuneerchaudhary\Canary;

use Illuminate\Auth\Events\Attempting;
use Illuminate\Auth\Events\Authenticated;
use Illuminate\Auth\Events\Failed;
use Illuminate\Auth\Events\Validated;
use Illuminate\Console\Scheduling\Schedule;
use Illuminate\Contracts\Http\Kernel;
use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Routing\Router;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\ServiceProvider;
use Usamamuneerchaudhary\Canary\Console\IssueTokenCommand;
use Usamamuneerchaudhary\Canary\Console\PruneTripsCommand;
use Usamamuneerchaudhary\Canary\Http\Controllers\DecoyController;
use Usamamuneerchaudhary\Canary\Http\Middleware\CanaryMiddleware;
use Usamamuneerchaudhary\Canary\Services\AlertDispatcher;
use Usamamuneerchaudhary\Canary\Services\CredentialWatcher;
use Usamamuneerchaudhary\Canary\Services\PayloadFingerprinter;
use Usamamuneerchaudhary\Canary\Services\TripRecorder;
use Usamamuneerchaudhary\Canary\Support\Redactor;
use Usamamuneerchaudhary\Canary\Support\TokenStore;

class CanaryServiceProvider extends ServiceProvider
{
    /**
     * Merge configuration and register Canary core services as singletons.
     */
    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__.'/../config/canary.php', 'canary');

        $this->app->singleton(Redactor::class);
        $this->app->singleton(TokenStore::class);
        $this->app->singleton(AlertDispatcher::class);
        $this->app->singleton(TripRecorder::class);
        $this->app->singleton(PayloadFingerprinter::class);
        $this->app->singleton(CredentialWatcher::class);
    }

    /**
     * Boot migrations, middleware, auth and query listeners, decoy routes, and scheduled pruning.
     */
    public function boot(): void
    {
        $this->loadMigrationsFrom(__DIR__.'/../database/migrations');

        $this->registerListeners();
        $this->registerMiddleware();

        if ($this->app->runningInConsole()) {
            $this->commands([
                IssueTokenCommand::class,
                PruneTripsCommand::class,
            ]);

            $this->publishes([
                __DIR__.'/../config/canary.php' => config_path('canary.php'),
            ], 'canary-config');

            $this->publishes([
                __DIR__.'/../database/migrations/' => database_path('migrations'),
            ], 'canary-migrations');
        }

        $this->schedulePruning();

        $this->app->booted(function (): void {
            $this->registerDecoyRoutes();
        });
    }

    /**
     * Register authentication and database query listeners for credential canaries.
     */
    private function registerListeners(): void
    {
        Event::listen(Attempting::class, function (Attempting $event): void {
            $this->app->make(CredentialWatcher::class)->handleAttempting($event);
        });

        Event::listen([Failed::class, Validated::class], function (): void {
            $this->app->make(CredentialWatcher::class)->finishAuthAttempt();
        });

        Event::listen(Authenticated::class, function (Authenticated $event): void {
            $this->app->make(CredentialWatcher::class)->handleAuthenticated($event);
        });

        DB::listen(function (QueryExecuted $query): void {
            $this->app->make(CredentialWatcher::class)->inspectQuery($query);
        });
    }

    /**
     * Push Canary inspection middleware onto the HTTP kernel when available.
     */
    private function registerMiddleware(): void
    {
        if (! $this->app->bound(Kernel::class)) {
            return;
        }

        $kernel = $this->app->make(Kernel::class);

        if (method_exists($kernel, 'pushMiddleware')) {
            $kernel->pushMiddleware(CanaryMiddleware::class);
        }
    }

    /**
     * Register decoy routes after application routes, skipping any URI already owned by the app.
     */
    private function registerDecoyRoutes(): void
    {
        if ($this->app->routesAreCached()) {
            return;
        }

        if (! (bool) config('canary.decoys.enabled', true)) {
            return;
        }

        $paths = config('canary.decoys.paths', []);

        if (! is_array($paths) || $paths === []) {
            return;
        }

        $router = $this->app->make(Router::class);
        $existingUris = [];

        foreach ($router->getRoutes()->getRoutes() as $route) {
            $existingUris[ltrim($route->uri(), '/')] = true;
        }

        foreach (array_values($paths) as $index => $path) {
            if (! is_string($path)) {
                continue;
            }

            $normalized = ltrim(trim($path), '/');

            if ($normalized === '' || isset($existingUris[$normalized])) {
                continue;
            }

            $router->any($normalized, DecoyController::class)
                ->name('canary.decoy.'.$index);

            $existingUris[$normalized] = true;
        }
    }

    /**
     * Schedule daily trip pruning in console mode once the scheduler is resolved, when enabled in config.
     *
     * Hooking resolution avoids building the Schedule on every console boot.
     */
    private function schedulePruning(): void
    {
        if (! $this->app->runningInConsole()) {
            return;
        }

        $this->callAfterResolving(Schedule::class, static function (Schedule $schedule): void {
            if (! (bool) config('canary.schedule.prune', true)) {
                return;
            }

            $schedule->command('canary:prune')
                ->dailyAt((string) config('canary.schedule.prune_at', '03:30'))
                ->withoutOverlapping()
                ->name('canary:prune');
        });
    }
}
