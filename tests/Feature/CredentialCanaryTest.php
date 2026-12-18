<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;
use Usamamuneerchaudhary\Canary\Enums\TripKind;
use Usamamuneerchaudhary\Canary\Enums\TripSeverity;
use Usamamuneerchaudhary\Canary\Models\CanaryToken;
use Usamamuneerchaudhary\Canary\Models\CanaryTrip;
use Usamamuneerchaudhary\Canary\Support\TokenStore;
use Usamamuneerchaudhary\Canary\Tests\Fixtures\User;

it('issues a canary token once and never prints the secret when listing', function (): void {
    $exitCode = Artisan::call('canary:token', ['label' => 'deploy-doc']);
    $output = Artisan::output();

    expect($exitCode)->toBe(0);
    expect($output)->toContain('cnr_');

    $token = CanaryToken::query()->where('label', 'deploy-doc')->first();
    expect($token)->not->toBeNull();
    expect($token->toArray())->not->toHaveKeys(['secret_encrypted', 'token_hash']);

    Artisan::call('canary:token', ['--list' => true]);
    $listOutput = Artisan::output();

    expect($listOutput)->toContain('deploy-doc');
    expect($listOutput)->not->toContain('cnr_');
});

it('trips when a canary identity attempts authentication and forces logout if authenticated', function (): void {
    $user = User::query()->create([
        'name' => 'Canary Trap',
        'email' => 'canary-admin@localhost',
        'password' => bcrypt('secret-password'),
    ]);

    config()->set('canary.credentials.identities', ['canary-admin@localhost']);

    Auth::attempt([
        'email' => 'canary-admin@localhost',
        'password' => 'wrong-password',
    ]);

    $tripsAfterAttempt = CanaryTrip::query()
        ->where('kind', TripKind::Credential)
        ->get();

    expect($tripsAfterAttempt)->toHaveCount(1);
    expect($tripsAfterAttempt->first()?->meta['source'] ?? null)->toBe('auth_attempt');

    Auth::login($user);

    expect(Auth::check())->toBeFalse();

    $sourcesAfterLogin = CanaryTrip::query()
        ->where('severity', TripSeverity::Critical)
        ->pluck('meta')
        ->map(static fn (?array $meta): ?string => $meta['source'] ?? null)
        ->all();

    expect($sourcesAfterLogin)->toContain('authenticated_guard');
});

it('records an accurate excerpt when forced logout is disabled', function (): void {
    $user = User::query()->create([
        'name' => 'Canary Trap',
        'email' => 'canary-admin@localhost',
        'password' => bcrypt('secret-password'),
    ]);

    config()->set('canary.credentials.identities', ['canary-admin@localhost']);
    config()->set('canary.credentials.logout_if_authenticated', false);

    Auth::login($user);

    expect(Auth::check())->toBeTrue();

    $trip = CanaryTrip::query()->latest('id')->first();

    expect($trip?->meta['source'] ?? null)->toBe('authenticated_guard');
    expect((string) $trip?->excerpt)->toContain('forced logout disabled');
});

it('refreshes memoized token hashes after the short worker memory ttl', function (): void {
    $store = app(TokenStore::class);
    expect($store->activeHashes())->toBe([]);

    $externalSecret = 'cnr_ExternalWorkerToken123456';

    CanaryToken::query()->create([
        'label' => 'external-worker-token',
        'kind' => 'token',
        'secret_encrypted' => $externalSecret,
        'token_hash' => hash('sha256', $externalSecret),
        'trips_count' => 0,
    ]);

    cache()->forget('canary:token_hashes');

    expect($store->matchValue($externalSecret))->toBeNull();

    $this->travel(6)->seconds();

    expect($store->matchValue($externalSecret))
        ->toMatchArray(['label' => 'external-worker-token']);
});

it('trips on query bindings containing a token without triggering on canary_tokens reads', function (): void {
    $issued = app(TokenStore::class)->issue('honey-env-key');
    $secret = $issued['secret'];

    CanaryToken::query()->get();
    expect(CanaryTrip::query()->count())->toBe(0);

    DB::select('select * from users where remember_token = ?', [$secret]);

    $trip = CanaryTrip::query()->first();

    expect($trip)->not->toBeNull();
    expect($trip->kind)->toBe(TripKind::Credential);
    expect($trip->severity)->toBe(TripSeverity::Critical);
    expect($trip->signal)->toBe('honey-env-key');
    expect($trip->excerpt)->not->toContain($secret);

    $token = CanaryToken::query()->where('label', 'honey-env-key')->first();
    expect($token?->trips_count)->toBe(1);
    expect($token?->last_tripped_at)->not->toBeNull();
});

it('trips when a canary token is sent in an authorization header without leaking the token', function (): void {
    $issued = app(TokenStore::class)->issue('api-bait');
    $secret = $issued['secret'];

    $this->withHeaders([
        'Authorization' => 'Bearer '.$secret,
        'Cookie' => 'laravel_session=super-secret-cookie',
    ])->get('/normal')->assertOk();

    $trip = CanaryTrip::query()->first();

    expect($trip)->not->toBeNull();
    expect($trip->kind)->toBe(TripKind::Credential);
    expect($trip->signal)->toBe('api-bait');
    expect(json_encode($trip->headers))->not->toContain('super-secret-cookie');
    expect(json_encode($trip->headers))->not->toContain($secret);
    expect((string) $trip->excerpt)->not->toContain($secret);
});

it('records one credential trip when a request both sends and looks up a canary token', function (): void {
    $issued = app(TokenStore::class)->issue('lookup-bait');

    $this->withHeaders(['Authorization' => 'Bearer '.$issued['secret']])
        ->get('/token-lookup')
        ->assertOk();

    expect(CanaryTrip::query()->where('signal', 'lookup-bait')->count())->toBe(1);
    expect(CanaryToken::query()->where('label', 'lookup-bait')->value('trips_count'))->toBe(1);

    $this->withHeaders(['Authorization' => 'Bearer '.$issued['secret']])
        ->get('/token-lookup')
        ->assertOk();

    expect(CanaryTrip::query()->where('signal', 'lookup-bait')->count())->toBe(2);
});

it('keeps recording repeat query matches outside HTTP requests', function (): void {
    $issued = app(TokenStore::class)->issue('worker-bait');

    DB::select('select * from users where remember_token = ?', [$issued['secret']]);
    DB::select('select * from users where remember_token = ?', [$issued['secret']]);

    expect(CanaryTrip::query()->where('signal', 'worker-bait')->count())->toBe(2);
});

it('trips when a canary token is sent as a Basic auth username or password', function (string $credentials): void {
    $issued = app(TokenStore::class)->issue('basic-bait');
    $basic = str_replace('{secret}', $issued['secret'], $credentials);

    $this->withHeaders([
        'Authorization' => 'Basic '.base64_encode($basic),
    ])->get('/normal')->assertOk();

    $trip = CanaryTrip::query()->first();

    expect($trip)->not->toBeNull();
    expect($trip->signal)->toBe('basic-bait');
    expect($trip->meta['source'] ?? null)->toBe('authorization_header');
    expect(CanaryToken::query()->where('label', 'basic-bait')->value('trips_count'))->toBe(1);
})->with([
    'username' => ['{secret}:'],
    'password' => ['api:{secret}'],
]);

it('does not trip on Basic auth credentials that are not canary tokens', function (): void {
    app(TokenStore::class)->issue('basic-bait');

    $this->withHeaders([
        'Authorization' => 'Basic '.base64_encode('jane:not-a-canary'),
    ])->get('/normal')->assertOk();

    expect(CanaryTrip::query()->count())->toBe(0);
});
