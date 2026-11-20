<?php

declare(strict_types=1);

namespace Usamamuneerchaudhary\Canary\Tests;

use BladeUI\Heroicons\BladeHeroiconsServiceProvider;
use BladeUI\Icons\BladeIconsServiceProvider;
use Filament\Actions\ActionsServiceProvider;
use Filament\FilamentServiceProvider;
use Filament\Forms\FormsServiceProvider;
use Filament\Infolists\InfolistsServiceProvider;
use Filament\Notifications\NotificationsServiceProvider;
use Filament\Schemas\SchemasServiceProvider;
use Filament\Support\SupportServiceProvider;
use Filament\Tables\TablesServiceProvider;
use Filament\Widgets\WidgetsServiceProvider;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Foundation\Application;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Livewire\LivewireServiceProvider;
use Orchestra\Testbench\TestCase as Orchestra;
use Usamamuneerchaudhary\Canary\CanaryServiceProvider;
use Usamamuneerchaudhary\Canary\Tests\Fixtures\TestPanelProvider;
use Usamamuneerchaudhary\Canary\Tests\Fixtures\User;

abstract class TestCase extends Orchestra
{
    use RefreshDatabase;

    /**
     * Create the minimal users table needed for auth and Filament tests.
     */
    protected function setUp(): void
    {
        parent::setUp();

        Schema::dropIfExists('users');

        Schema::create('users', function (Blueprint $table): void {
            $table->id();
            $table->string('name')->nullable();
            $table->string('email')->unique();
            $table->string('password')->nullable();
            $table->string('remember_token')->nullable();
            $table->timestamps();
        });
    }

    /**
     * Package, Filament, and fixture panel service providers.
     *
     * @param  mixed  $app
     * @return list<class-string>
     */
    protected function getPackageProviders($app): array
    {
        return [
            LivewireServiceProvider::class,
            ActionsServiceProvider::class,
            SupportServiceProvider::class,
            SchemasServiceProvider::class,
            FormsServiceProvider::class,
            InfolistsServiceProvider::class,
            NotificationsServiceProvider::class,
            TablesServiceProvider::class,
            WidgetsServiceProvider::class,
            BladeIconsServiceProvider::class,
            BladeHeroiconsServiceProvider::class,
            FilamentServiceProvider::class,
            CanaryServiceProvider::class,
            TestPanelProvider::class,
        ];
    }

    /**
     * Configure in-memory SQLite, array cache/session, sync queue, and test app key.
     *
     * @param  Application  $app
     */
    protected function defineEnvironment($app): void
    {
        $app['config']->set('app.key', 'base64:'.base64_encode(str_repeat('a', 32)));
        $app['config']->set('database.default', 'testing');
        $app['config']->set('database.connections.testing', [
            'driver' => 'sqlite',
            'database' => ':memory:',
            'prefix' => '',
        ]);
        $app['config']->set('cache.default', 'array');
        $app['config']->set('session.driver', 'array');
        $app['config']->set('queue.default', 'sync');
        $app['config']->set('auth.providers.users.model', User::class);
        $app['config']->set('canary.alerts.webhook_url', null);
    }

    /**
     * Register real application endpoints including one path that overlaps a default decoy.
     */
    protected function defineRoutes($router): void
    {
        $router->get('/actuator/health', static fn () => response()->json(['status' => 'healthy']));
        $router->get('/normal', static fn () => response('ok', 200));
        $router->post('/posts', static fn (Request $request) => response()->json([
            'ok' => true,
            'body' => $request->input('body'),
        ]));
        $router->post('/excluded/comments', static fn (Request $request) => response()->json([
            'ok' => true,
            'body' => $request->input('body'),
        ]));
        $router->get('/token-lookup', static function (Request $request) {
            DB::select('select * from users where remember_token = ?', [(string) $request->bearerToken()]);

            return response('ok', 200);
        });
    }
}
