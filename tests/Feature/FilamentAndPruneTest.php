<?php

declare(strict_types=1);

use Illuminate\Console\Scheduling\Event;
use Illuminate\Console\Scheduling\Schedule;
use Filament\Facades\Filament;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Gate;
use Usamamuneerchaudhary\Canary\Enums\TripKind;
use Usamamuneerchaudhary\Canary\Enums\TripSeverity;
use Usamamuneerchaudhary\Canary\Filament\Resources\CanaryTokenResource;
use Usamamuneerchaudhary\Canary\Filament\Resources\CanaryTokenResource\Pages\ListCanaryTokens;
use Usamamuneerchaudhary\Canary\Filament\Resources\CanaryTripResource;
use Usamamuneerchaudhary\Canary\Filament\Resources\CanaryTripResource\Pages\ListCanaryTrips;
use Usamamuneerchaudhary\Canary\Filament\Resources\CanaryTripResource\Pages\ViewCanaryTrip;
use Usamamuneerchaudhary\Canary\Models\CanaryTrip;
use Usamamuneerchaudhary\Canary\Support\TokenStore;
use Usamamuneerchaudhary\Canary\Tests\Fixtures\User;

use function Pest\Livewire\livewire;

it('denies Filament trip and token resources when canary.view is undefined or false', function (): void {
    $user = User::query()->create([
        'name' => 'Operator',
        'email' => 'operator@example.com',
        'password' => bcrypt('secret'),
    ]);

    $this->actingAs($user);

    expect(CanaryTripResource::canViewAny())->toBeFalse();
    expect(CanaryTokenResource::canViewAny())->toBeFalse();

    $this->get(CanaryTripResource::getUrl('index'))->assertForbidden();
    $this->get(CanaryTokenResource::getUrl('index'))->assertForbidden();
});

it('renders read-only trip and token tables when canary.view is granted without leaking secrets', function (): void {
    $user = User::query()->create([
        'name' => 'Security Lead',
        'email' => 'sec@example.com',
        'password' => bcrypt('secret'),
    ]);

    Gate::define('canary.view', static fn (User $actor): bool => $actor->email === 'sec@example.com');

    $issued = app(TokenStore::class)->issue('panel-token');

    $trip = CanaryTrip::query()->create([
        'kind' => TripKind::Decoy,
        'severity' => TripSeverity::High,
        'signal' => '/.env',
        'method' => 'GET',
        'path' => '/.env',
        'ip' => '203.0.113.55',
        'headers' => ['user-agent' => 'Probe/1.0'],
        'excerpt' => 'probe=1',
        'meta' => ['source' => 'decoy_route'],
        'tripped_at' => now(),
    ]);

    $this->actingAs($user);

    expect(CanaryTripResource::canCreate())->toBeFalse();
    expect(CanaryTripResource::canEdit($trip))->toBeFalse();
    expect(CanaryTripResource::canDelete($trip))->toBeFalse();

    livewire(ListCanaryTrips::class)
        ->assertCanSeeTableRecords([$trip])
        ->assertSee('/.env')
        ->assertSee('203.0.113.55');

    livewire(ViewCanaryTrip::class, ['record' => $trip->getKey()])
        ->assertSee('probe=1')
        ->assertSee('Probe/1.0')
        ->assertSee('decoy_route');

    livewire(ListCanaryTokens::class)
        ->assertSee('panel-token')
        ->assertDontSee($issued['secret'])
        ->assertDontSee($issued['token']->token_hash);
});

it('prunes canary trips older than the retention window', function (): void {
    $expired = CanaryTrip::query()->create([
        'kind' => TripKind::Decoy,
        'severity' => TripSeverity::High,
        'signal' => '/.env',
        'tripped_at' => now()->subDays(45),
    ]);

    $recent = CanaryTrip::query()->create([
        'kind' => TripKind::Decoy,
        'severity' => TripSeverity::High,
        'signal' => '/wp-login.php',
        'tripped_at' => now()->subDays(5),
    ]);

    $exitCode = Artisan::call('canary:prune', ['--days' => 30]);

    expect($exitCode)->toBe(0);
    expect(CanaryTrip::query()->find($expired->id))->toBeNull();
    expect(CanaryTrip::query()->find($recent->id))->not->toBeNull();
});

it('prunes more expired trips than one batch in bounded chunks', function (): void {
    $expiredAt = now()->subDays(45);

    foreach (array_chunk(range(1, 2500), 250) as $batch) {
        CanaryTrip::query()->insert(array_map(static fn (int $i): array => [
            'kind' => TripKind::Decoy->value,
            'severity' => TripSeverity::High->value,
            'signal' => '/.env',
            'tripped_at' => $expiredAt,
            'created_at' => $expiredAt,
            'updated_at' => $expiredAt,
        ], $batch));
    }

    $recent = CanaryTrip::query()->create([
        'kind' => TripKind::Decoy,
        'severity' => TripSeverity::High,
        'signal' => '/wp-login.php',
        'tripped_at' => now()->subDay(),
    ]);

    Artisan::call('canary:prune', ['--days' => 30]);

    expect(Artisan::output())->toContain('Pruned 2500 canary trip(s)');
    expect(CanaryTrip::query()->pluck('id')->all())->toBe([$recent->id]);
});

it('registers the daily prune on the scheduler', function (): void {
    $events = collect(app(Schedule::class)->events())
        ->filter(static fn (Event $event): bool => str_contains((string) $event->command, 'canary:prune'));

    expect($events)->toHaveCount(1);
    expect($events->first()?->expression)->toBe('30 3 * * *');
});

it('authorizes Canary resources against the panel auth guard rather than the default guard', function (): void {
    config()->set('auth.guards.admin', ['driver' => 'session', 'provider' => 'users']);
    Filament::getPanel('admin')->authGuard('admin');

    $user = User::query()->create([
        'name' => 'Panel Admin',
        'email' => 'panel-admin@example.com',
        'password' => bcrypt('secret'),
    ]);

    Gate::define('canary.view', static fn (User $actor): bool => $actor->email === 'panel-admin@example.com');
    Auth::guard('admin')->setUser($user);

    expect(Auth::guard('web')->check())->toBeFalse();
    expect(CanaryTripResource::canViewAny())->toBeTrue();
    expect(CanaryTokenResource::canViewAny())->toBeTrue();
});
