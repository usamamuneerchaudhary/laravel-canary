<?php

declare(strict_types=1);

namespace Usamamuneerchaudhary\Canary\Support;

use Illuminate\Http\Request;

class Redactor
{
    /**
     * Headers that are never persisted regardless of configuration.
     *
     * @var list<string>
     */
    private const FORBIDDEN_HEADERS = [
        'authorization',
        'cookie',
        'proxy-authorization',
        'set-cookie',
        'x-api-key',
        'x-csrf-token',
        'x-xsrf-token',
    ];

    /**
     * Extract only allow-listed headers from the incoming request, masking tokens and secrets in their values.
     *
     * Allow-listed headers such as Referer or Origin can still carry a token in a URL,
     * so Referer is reduced to its origin before masking.
     *
     * @param  list<string>  $secrets
     * @return array<string, string>
     */
    public function sanitizeHeaders(Request $request, array $secrets = []): array
    {
        $configured = config('canary.redaction.allowed_headers', []);

        if (! is_array($configured) || $configured === []) {
            return [];
        }

        $allowed = [];

        foreach ($configured as $name) {
            if (! is_string($name)) {
                continue;
            }

            $normalized = strtolower(trim($name));

            if ($normalized === '' || in_array($normalized, self::FORBIDDEN_HEADERS, true)) {
                continue;
            }

            $allowed[$normalized] = true;
        }

        $sanitized = [];

        foreach ($request->headers->all() as $headerName => $values) {
            $normalized = strtolower((string) $headerName);

            if (! isset($allowed[$normalized])) {
                continue;
            }

            $joined = implode(', ', array_filter($values, static fn ($value): bool => is_string($value)));

            if ($normalized === 'referer') {
                $joined = $this->toOrigin($joined);
            }

            $clean = $this->sanitize($joined, $secrets, 512);

            if ($clean === null) {
                continue;
            }

            $sanitized[$normalized] = $clean;
        }

        return $sanitized;
    }

    /**
     * Redact secrets and tokens from a request path while preserving normal path length.
     *
     * @param  list<string>  $secrets
     */
    public function redactPath(?string $path, array $secrets = []): ?string
    {
        return $this->sanitize($path, $secrets, 2048);
    }

    /**
     * Mask token patterns and explicit secrets, then truncate the excerpt.
     *
     * Returns null when the input is null or empty after trimming.
     *
     * @param  list<string>  $secrets
     */
    public function redactText(?string $value, array $secrets = []): ?string
    {
        $maxLength = max(32, (int) config('canary.redaction.max_excerpt_length', 256));

        return $this->sanitize($value, $secrets, $maxLength);
    }

    /**
     * Strip secrets, token formats, and control characters, then bound to maxLength.
     *
     * @param  list<string>  $secrets
     */
    private function sanitize(?string $value, array $secrets, int $maxLength): ?string
    {
        if (! is_string($value) || trim($value) === '') {
            return null;
        }

        $clean = $this->toValidUtf8($value);

        foreach ($secrets as $secret) {
            if ($secret !== '') {
                $clean = str_replace(
                    array_unique([$secret, rawurlencode($secret), urlencode($secret)]),
                    '[REDACTED]',
                    $clean,
                );
            }
        }

        $clean = (string) preg_replace('/\bcnr_[A-Za-z0-9]{12,128}\b/', '[REDACTED_TOKEN]', $clean);
        $clean = (string) preg_replace('/\bBearer\s+[A-Za-z0-9._\-~+\/=]+/i', 'Bearer [REDACTED]', $clean);
        $clean = (string) preg_replace('/\bBasic\s+[A-Za-z0-9+\/=]+/i', 'Basic [REDACTED]', $clean);
        $clean = (string) preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/', ' ', $clean);
        $clean = trim($clean);

        if ($clean === '') {
            return null;
        }

        if (mb_strlen($clean) > $maxLength) {
            return mb_substr($clean, 0, $maxLength - 3).'...';
        }

        return $clean;
    }

    /**
     * Mask tokens and secrets in the user agent, then truncate it to the configured maximum length.
     *
     * The length is capped at the 512-character `user_agent` column so a larger
     * configured value cannot make inserts fail on strict databases.
     * Returns null when the user agent is null or empty after trimming.
     *
     * @param  list<string>  $secrets
     */
    public function truncateUserAgent(?string $userAgent, array $secrets = []): ?string
    {
        $maxLength = min(512, max(32, (int) config('canary.redaction.max_user_agent_length', 512)));

        return $this->sanitize($userAgent, $secrets, $maxLength);
    }

    /**
     * Replace invalid UTF-8 byte sequences with "?".
     *
     * Scanners often send raw bytes. Left in place they make the JSON `headers`
     * cast throw and strict MySQL or Postgres reject the insert, losing the trip.
     */
    public function toValidUtf8(string $value): string
    {
        if (mb_check_encoding($value, 'UTF-8')) {
            return $value;
        }

        return mb_scrub($value, 'UTF-8');
    }

    /**
     * Reduce a Referer value to its scheme, host, and port.
     *
     * The path and query of a Referer can carry password reset tokens or signed
     * URL signatures. Returns an empty string, which drops the header, when the
     * value is not an absolute URL.
     */
    private function toOrigin(string $referer): string
    {
        $parts = parse_url(trim($referer));

        if (! is_array($parts) || ! isset($parts['scheme'], $parts['host'])) {
            return '';
        }

        $origin = strtolower($parts['scheme']).'://'.$parts['host'];

        return isset($parts['port']) ? $origin.':'.$parts['port'] : $origin;
    }
}
