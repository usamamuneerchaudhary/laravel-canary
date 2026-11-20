<?php

declare(strict_types=1);

namespace Usamamuneerchaudhary\Canary\Jobs;

use Illuminate\Bus\Queueable;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Bus\Dispatchable;
use Illuminate\Queue\InteractsWithQueue;
use Illuminate\Queue\SerializesModels;
use Illuminate\Support\Facades\Http;

class SendCanaryWebhook implements ShouldQueue
{
    use Dispatchable;
    use InteractsWithQueue;
    use Queueable;
    use SerializesModels;

    public int $tries = 3;

    /**
     * Retry delays in seconds.
     *
     * @var list<int>
     */
    public array $backoff = [5, 15];

    /**
     * Create a new webhook delivery job carrying a redacted payload.
     *
     * @param  array<string, mixed>  $payload
     */
    public function __construct(public readonly array $payload) {}

    /**
     * Post the redacted payload to the configured webhook URL and return early if unset.
     */
    public function handle(): void
    {
        $url = config('canary.alerts.webhook_url');

        if (! is_string($url) || trim($url) === '') {
            return;
        }

        $timeout = max(1, (int) config('canary.alerts.webhook_timeout_seconds', 2));
        $secret = config('canary.alerts.webhook_secret');
        $json = json_encode($this->payload, JSON_THROW_ON_ERROR);

        $request = Http::connectTimeout(min(2, $timeout))
            ->timeout($timeout)
            ->acceptJson()
            ->withBody($json, 'application/json');

        if (is_string($secret) && $secret !== '') {
            $request = $request->withHeaders([
                'X-Canary-Signature' => 'sha256='.hash_hmac('sha256', $json, $secret),
            ]);
        }

        if ($this->isDisallowedWebhookTarget($url)) {
            return;
        }

        $request->post($url)->throw();
    }

    /**
     * Reject non-HTTP(S) schemes and loopback or link-local metadata targets.
     */
    private function isDisallowedWebhookTarget(string $url): bool
    {
        $parts = parse_url($url);

        if (! is_array($parts)) {
            return true;
        }

        $scheme = strtolower((string) ($parts['scheme'] ?? ''));
        $host = trim(strtolower((string) ($parts['host'] ?? '')), '[]');

        if (! in_array($scheme, ['http', 'https'], true) || $host === '') {
            return true;
        }

        if (in_array($host, ['localhost', '127.0.0.1', '0.0.0.0', '::1', '::ffff:127.0.0.1', '169.254.169.254'], true)) {
            return true;
        }

        return str_ends_with($host, '.localhost')
            || str_starts_with($host, '127.')
            || str_starts_with($host, '169.254.');
    }
}
