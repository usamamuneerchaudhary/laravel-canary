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

        if (! is_string($url) || trim($url) === '' || $this->isDisallowedWebhookTarget($url)) {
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

        $request->post($url)->throw();
    }

    /**
     * Reject non-HTTP(S) schemes and loopback, unspecified, or link-local (metadata) targets.
     *
     * Private network ranges stay allowed so internal alerting endpoints keep working.
     * Hostnames are not resolved; the URL is operator-configured and this is defense in depth.
     */
    private function isDisallowedWebhookTarget(string $url): bool
    {
        $parts = parse_url($url);

        if (! is_array($parts)) {
            return true;
        }

        $scheme = strtolower((string) ($parts['scheme'] ?? ''));
        $host = rtrim(trim(strtolower((string) ($parts['host'] ?? '')), '[]'), '.');

        if (! in_array($scheme, ['http', 'https'], true) || $host === '') {
            return true;
        }

        if ($host === 'localhost' || str_ends_with($host, '.localhost')) {
            return true;
        }

        if (filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
            return $this->isBlockedIpv4($host);
        }

        if (filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
            return $this->isBlockedIpv6($host);
        }

        // Numeric hosts that are not canonical dotted IPv4 (2130706433, 0x7f000001,
        // 0177.0.0.1, 127.1) are resolved to IPs by HTTP clients; never allow them.
        $labels = explode('.', $host);

        return $labels === array_filter(
            $labels,
            static fn (string $label): bool => preg_match('/^(?:0x[0-9a-f]*|\d+)$/', $label) === 1,
        );
    }

    /**
     * Block 0.0.0.0/8, 127.0.0.0/8, and 169.254.0.0/16.
     */
    private function isBlockedIpv4(string $ip): bool
    {
        $first = (int) explode('.', $ip)[0];

        return $first === 0 || $first === 127 || str_starts_with($ip, '169.254.');
    }

    /**
     * Block ::, ::1, fe80::/10, and IPv4-mapped or -compatible addresses that point at a blocked IPv4 range.
     */
    private function isBlockedIpv6(string $ip): bool
    {
        $binary = inet_pton($ip);

        if ($binary === false || strlen($binary) !== 16) {
            return true;
        }

        $prefix = substr($binary, 0, 10);
        $marker = substr($binary, 10, 2);

        if ($prefix === str_repeat("\0", 10) && ($marker === "\xff\xff" || $marker === "\0\0")) {
            $ipv4 = inet_ntop(substr($binary, 12));

            return $ipv4 === false || $this->isBlockedIpv4($ipv4);
        }

        return ord($binary[0]) === 0xFE && (ord($binary[1]) & 0xC0) === 0x80;
    }
}
