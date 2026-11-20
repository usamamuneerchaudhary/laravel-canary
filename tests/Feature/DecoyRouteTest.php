<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Queue;
use Usamamuneerchaudhary\Canary\Enums\TripKind;
use Usamamuneerchaudhary\Canary\Enums\TripSeverity;
use Usamamuneerchaudhary\Canary\Events\CanaryTripped;
use Usamamuneerchaudhary\Canary\Jobs\SendCanaryWebhook;
use Usamamuneerchaudhary\Canary\Models\CanaryTrip;

it('returns 404 on a bait path, records one trip, and sets no session cookie', function (): void {
    Event::fake([CanaryTripped::class]);

    $response = $this->get('/.env');

    $response->assertNotFound();
    expect($response->headers->getCookies())->toBe([]);

    $trip = CanaryTrip::query()->first();

    expect($trip)->not->toBeNull();
    expect($trip->kind)->toBe(TripKind::Decoy);
    expect($trip->severity)->toBe(TripSeverity::High);
    expect($trip->signal)->toBe('/.env');
    expect($trip->path)->toBe('/.env');

    Event::assertDispatched(CanaryTripped::class, 1);
});

it('leaves an application route with the same URI untouched', function (): void {
    $response = $this->get('/actuator/health');

    $response->assertOk()->assertJson(['status' => 'healthy']);
    expect(CanaryTrip::query()->count())->toBe(0);
});

it('keeps decoy bursts at 404, emits one webhook per cooldown, and never slows real routes', function (): void {
    Queue::fake();
    config()->set('canary.alerts.webhook_url', 'https://hooks.example.test/canary');
    config()->set('canary.decoys.throttle.max_attempts', 3);
    config()->set('canary.alerts.cooldown_seconds', 900);

    for ($i = 0; $i < 6; $i++) {
        $this->withServerVariables(['REMOTE_ADDR' => '198.51.100.25'])
            ->get('/wp-login.php')
            ->assertNotFound();
    }

    expect(CanaryTrip::query()->count())->toBe(3);
    Queue::assertPushed(SendCanaryWebhook::class, 1);

    $normal = $this->withServerVariables(['REMOTE_ADDR' => '198.51.100.25'])
        ->get('/normal');

    $normal->assertOk()->assertSee('ok');
});

it('does not double-record a fingerprint trip when a decoy request includes a payload', function (): void {
    $this->get('/wp-login.php?file=../../etc/passwd')->assertNotFound();

    expect(CanaryTrip::query()->count())->toBe(1);
    expect(CanaryTrip::query()->first()?->kind)->toBe(TripKind::Decoy);
});
