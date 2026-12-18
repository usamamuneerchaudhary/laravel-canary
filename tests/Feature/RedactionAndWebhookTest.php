<?php

declare(strict_types=1);

use Illuminate\Http\Client\Request as HttpClientRequest;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Schema;
use Usamamuneerchaudhary\Canary\Enums\TripKind;
use Usamamuneerchaudhary\Canary\Enums\TripSeverity;
use Usamamuneerchaudhary\Canary\Events\CanaryTripped;
use Usamamuneerchaudhary\Canary\Jobs\SendCanaryWebhook;
use Usamamuneerchaudhary\Canary\Models\CanaryTrip;
use Usamamuneerchaudhary\Canary\Services\TripRecorder;
use Usamamuneerchaudhary\Canary\Support\Redactor;
use Usamamuneerchaudhary\Canary\Support\TokenStore;
use Usamamuneerchaudhary\Canary\Tests\Fixtures\User;

it('keeps truncated paths and user agents within their column lengths', function (): void {
    config()->set('canary.redaction.max_user_agent_length', 4096);

    $redactor = app(Redactor::class);

    expect(mb_strlen((string) $redactor->redactPath('/'.str_repeat('a', 5000))))->toBe(2048);
    expect(mb_strlen((string) $redactor->redactText(str_repeat('b', 1000))))->toBe(256);
    expect(mb_strlen((string) $redactor->truncateUserAgent(str_repeat('c', 4096))))->toBe(512);
});

it('still dispatches CanaryTripped when webhook delivery fails on the sync queue', function (): void {
    Event::fake([CanaryTripped::class]);
    Http::preventStrayRequests();
    Http::fake(['hooks.example.test/*' => Http::response('unavailable', 503)]);

    config()->set('canary.alerts.webhook_url', 'https://hooks.example.test/canary');

    $this->get('/.env')->assertNotFound();

    expect(CanaryTrip::query()->count())->toBe(1);
    Event::assertDispatched(CanaryTripped::class, 1);
});

it('drops forbidden headers and strips secrets from webhook payloads', function (): void {
    Http::preventStrayRequests();
    Http::fake(['hooks.example.test/*' => Http::response(['ok' => true], 200)]);

    config()->set('canary.alerts.webhook_url', 'https://hooks.example.test/canary');
    config()->set('canary.alerts.webhook_secret', 'signing-secret');

    $issued = app(TokenStore::class)->issue('webhook-redaction');
    $secret = $issued['secret'];

    $this->withHeaders([
        'User-Agent' => 'CanaryScanner/1.0',
        'Cookie' => 'session=do-not-store',
        'Authorization' => 'Bearer '.$secret,
        'X-Api-Key' => 'raw-api-key',
    ])->get('/.env?token='.$secret)->assertNotFound();

    $trip = CanaryTrip::query()->first();

    expect($trip)->not->toBeNull();
    expect($trip->headers)->toHaveKey('user-agent', 'CanaryScanner/1.0');
    expect($trip->headers)->not->toHaveKeys(['cookie', 'authorization', 'x-api-key']);
    expect((string) $trip->excerpt)->not->toContain($secret);

    Http::assertSent(function (HttpClientRequest $request) use ($secret): bool {
        $body = $request->body();

        return $request->url() === 'https://hooks.example.test/canary'
            && $request->hasHeader('X-Canary-Signature')
            && ! str_contains($body, 'do-not-store')
            && ! str_contains($body, $secret);
    });
});

it('dispatches a valid webhook payload shape with Slack-compatible text', function (): void {
    Http::preventStrayRequests();
    Http::fake(['hooks.example.test/*' => Http::response('ok', 200)]);

    config()->set('canary.alerts.webhook_url', 'https://hooks.example.test/slack');

    $job = new SendCanaryWebhook([
        'event' => 'canary.tripped',
        'text' => '[CANARY][HIGH] decoy /.env from 203.0.113.10',
        'kind' => 'decoy',
        'severity' => 'high',
        'signal' => '/.env',
    ]);

    $job->handle();

    Http::assertSent(fn (HttpClientRequest $request): bool => $request['text'] === '[CANARY][HIGH] decoy /.env from 203.0.113.10'
        && $request['signal'] === '/.env');
});

it('redacts canary tokens from stored paths and webhook payloads', function (): void {
    Http::preventStrayRequests();
    Http::fake(['hooks.example.test/*' => Http::response('ok', 200)]);

    config()->set('canary.alerts.webhook_url', 'https://hooks.example.test/canary');

    $issued = app(TokenStore::class)->issue('path-token');
    $secret = $issued['secret'];

    $this->get('/api/tokens/'.$secret.'?probe=../../etc/passwd')
        ->assertNotFound();

    $trip = CanaryTrip::query()->first();

    expect($trip)->not->toBeNull();
    expect((string) $trip->path)->toBe('/api/tokens/[REDACTED_TOKEN]');
    expect((string) $trip->path)->not->toContain($secret);

    Http::assertSent(fn (HttpClientRequest $request): bool => str_contains($request->body(), '[REDACTED_TOKEN]')
        && ! str_contains($request->body(), $secret));
});

it('ignores non-http, loopback, metadata, and obfuscated numeric webhook targets', function (): void {
    Http::preventStrayRequests();
    Http::fake();

    foreach ([
        'http://169.254.169.254/latest/meta-data',
        'http://[::1]:8080/hook',
        'http://0.0.0.0/hook',
        'file:///etc/passwd',
        'http://2130706433/hook',
        'http://0x7f000001/hook',
        'http://0177.0.0.1/hook',
        'http://127.1/hook',
        'http://[::ffff:7f00:1]/hook',
        'http://[::ffff:169.254.169.254]/hook',
        'http://[fe80::1]/hook',
    ] as $target) {
        config()->set('canary.alerts.webhook_url', $target);

        $job = new SendCanaryWebhook([
            'event' => 'canary.tripped',
            'text' => '[CANARY][HIGH] decoy /.env from 203.0.113.10',
        ]);

        $job->handle();
    }

    Http::assertNothingSent();
});

it('redacts custom-format token secrets from stored paths and headers', function (): void {
    $secret = 'AKIAFAKECANARY0001';
    app(TokenStore::class)->issue('aws-bait', $secret);

    $this->withHeaders([
        'Referer' => 'https://evil.test/?leak='.$secret,
        'User-Agent' => 'Scanner/'.$secret,
    ])
        ->get('/files/'.$secret.'?k='.$secret)
        ->assertNotFound();

    $trip = CanaryTrip::query()->first();

    expect($trip?->signal)->toBe('aws-bait');
    expect($trip?->path)->toBe('/files/[REDACTED]');
    expect($trip?->headers['referer'] ?? null)->toBe('https://evil.test');
    expect($trip?->headers['user-agent'] ?? null)->toBe('Scanner/[REDACTED]');
    expect($trip?->user_agent)->toBe('Scanner/[REDACTED]');
    expect(json_encode($trip?->toArray()))->not->toContain($secret);
});

it('masks cnr_ tokens inside allow-listed headers on decoy trips', function (): void {
    $this->withHeaders([
        'Referer' => 'https://evil.test/?leak=cnr_NotARegisteredToken123',
        'User-Agent' => 'Scanner/cnr_NotARegisteredToken123',
    ])
        ->get('/.env')
        ->assertNotFound();

    $trip = CanaryTrip::query()->first();

    expect($trip?->headers['referer'] ?? null)->toBe('https://evil.test');
    expect($trip?->headers['user-agent'] ?? null)->toBe('Scanner/[REDACTED_TOKEN]');
    expect($trip?->user_agent)->toBe('Scanner/[REDACTED_TOKEN]');
});

it('does not break the request when the canary_trips table is missing', function (): void {
    Schema::dropIfExists('canary_trips');

    $this->get('/.env')->assertNotFound();
    $this->get('/normal')->assertOk();
});

it('records a decoy trip when the user agent and body contain invalid UTF-8', function (): void {
    $this->call('POST', '/wp-login.php', [], [], [], [
        'HTTP_USER_AGENT' => "Scanner\xC0\xAF/1.0",
        'CONTENT_TYPE' => 'application/octet-stream',
    ], "log=admin\xFF\xFE&pwd=x")->assertNotFound();

    $trip = CanaryTrip::query()->first();

    expect($trip)->not->toBeNull();
    expect(mb_check_encoding((string) $trip->user_agent, 'UTF-8'))->toBeTrue();
    expect(mb_check_encoding((string) $trip->excerpt, 'UTF-8'))->toBeTrue();
    expect($trip->headers)->toHaveKey('user-agent');
    expect($trip->toWebhookPayload())->toBeArray();
    expect(json_encode($trip->toWebhookPayload()))->toBeString();
});

it('stores only the origin of the referer header', function (): void {
    $this->withHeaders([
        'Referer' => 'https://app.example.test:8443/reset-password/reset-token-value?email=jane%40example.com',
    ])->get('/.env')->assertNotFound();

    $trip = CanaryTrip::query()->first();

    expect($trip?->headers['referer'] ?? null)->toBe('https://app.example.test:8443');
    expect(json_encode($trip?->headers))->not->toContain('reset-token-value');
});

it('rolls back only its own writes when recording a trip fails inside a host transaction', function (): void {
    CanaryTrip::created(static function (): void {
        throw new RuntimeException('Simulated trip write failure.');
    });

    DB::transaction(function (): void {
        $level = DB::transactionLevel();

        User::query()->create(['name' => 'Host', 'email' => 'host-write@example.com']);

        $trip = app(TripRecorder::class)->record(TripKind::Decoy, TripSeverity::High, '/.env');

        expect($trip)->toBeNull();
        expect(DB::transactionLevel())->toBe($level);
    });

    CanaryTrip::flushEventListeners();

    expect(CanaryTrip::query()->count())->toBe(0);
    expect(User::query()->where('email', 'host-write@example.com')->exists())->toBeTrue();
});
