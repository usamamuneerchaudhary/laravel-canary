<?php

declare(strict_types=1);

use Usamamuneerchaudhary\Canary\Enums\TripKind;
use Usamamuneerchaudhary\Canary\Models\CanaryTrip;

it('records a fingerprint trip on a real POST without blocking the 200 response', function (): void {
    $response = $this->postJson('/posts', [
        'body' => "' OR 1=1 --",
    ]);

    $response->assertOk()->assertJson(['ok' => true]);

    $trip = CanaryTrip::query()->first();

    expect($trip)->not->toBeNull();
    expect($trip->kind)->toBe(TripKind::Fingerprint);
    expect($trip->signal)->toBe('sqli_tautology');
});

it('records path traversal and union select fingerprints', function (): void {
    $this->get('/normal?file=../../etc/passwd')->assertOk();
    $this->postJson('/posts', ['body' => '1 UNION ALL SELECT null, password FROM users'])->assertOk();

    expect(CanaryTrip::query()->pluck('signal')->all())
        ->toBe(['path_traversal', 'sqli_union_select']);
});

it('does not trigger on normal prose containing apostrophes or words like union and select', function (): void {
    $response = $this->postJson('/posts', [
        'body' => "O'Brien said the workers formed a union to select a new delegate for today's meeting.",
    ]);

    $response->assertOk();
    expect(CanaryTrip::query()->count())->toBe(0);
});

it('skips excluded paths during fingerprint inspection', function (): void {
    config()->set('canary.fingerprints.exclude_paths', ['excluded/*']);

    $this->postJson('/excluded/comments', [
        'body' => '../../etc/passwd',
    ])->assertOk();

    expect(CanaryTrip::query()->count())->toBe(0);
});

it('does not treat ampersand-separated id parameters as command injection', function (): void {
    $this->get('/normal?page=2&id=5&id[]=7')->assertOk();
    $this->call('POST', '/posts', [], [], [], [
        'CONTENT_TYPE' => 'application/x-www-form-urlencoded',
    ], 'name=Jane&id=42&body=hello')->assertOk();

    expect(CanaryTrip::query()->count())->toBe(0);
});

it('still records command injection in query values', function (): void {
    $this->get('/normal?host='.rawurlencode('example.com; id'))->assertOk();

    $trip = CanaryTrip::query()->first();

    expect($trip)->not->toBeNull();
    expect($trip->kind)->toBe(TripKind::Fingerprint);
    expect($trip->signal)->toBe('cmd_injection');
});

it('does not trigger on prose that only resembles command injection or a tautology', function (string $body): void {
    $this->postJson('/posts', ['body' => $body])->assertOk();

    expect(CanaryTrip::query()->count())->toBe(0);
})->with([
    'semicolon then id' => ['Thanks so much; id love to join next week'],
    'quote then and true' => ['She said "hello" and true friends stayed.'],
]);

it('still records tautologies that end in a SQL comment', function (): void {
    $this->postJson('/posts', ['body' => "' or true--"])->assertOk();

    expect(CanaryTrip::query()->value('signal'))->toBe('sqli_tautology');
});
