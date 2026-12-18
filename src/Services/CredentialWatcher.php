<?php

declare(strict_types=1);

namespace Usamamuneerchaudhary\Canary\Services;

use Illuminate\Auth\Events\Attempting;
use Illuminate\Auth\Events\Authenticated;
use Illuminate\Auth\Events\Login;
use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Usamamuneerchaudhary\Canary\Enums\TripKind;
use Usamamuneerchaudhary\Canary\Enums\TripSeverity;
use Usamamuneerchaudhary\Canary\Support\TokenStore;

class CredentialWatcher
{
    /**
     * Request attribute set by CanaryMiddleware that tracks credential signals already recorded for an HTTP request.
     */
    public const RECORDED_ATTRIBUTE = 'canary.recorded_credentials';

    private bool $inspectingQuery = false;

    /**
     * Normalized hash of a matched auth-attempt credential suppressed for the current attempt's user lookup.
     */
    private ?string $suppressedAuthHash = null;

    private float $suppressedAuthUntil = 0.0;

    /**
     * Create the credential canary watcher service.
     */
    public function __construct(
        private readonly TokenStore $tokens,
        private readonly TripRecorder $recorder,
    ) {}

    /**
     * Inspect request headers and scalar inputs for registered canary tokens.
     *
     * Returns early when credential request inspection is disabled.
     */
    public function inspectRequest(Request $request): void
    {
        if (! $this->isEnabled() || ! (bool) config('canary.credentials.watch_requests', true)) {
            return;
        }

        $authorization = $request->header('Authorization');

        if (is_string($authorization) && $authorization !== '') {
            foreach ($this->authorizationCandidates($authorization) as $candidate) {
                $match = $this->tokens->matchValue($candidate);

                if ($match !== null) {
                    $this->recordTokenTrip($match, $request, '[REDACTED_TOKEN] in Authorization header', [
                        'source' => 'authorization_header',
                    ]);

                    return;
                }
            }
        }

        $inputs = [];
        $this->collectStrings($request->input(), $inputs);

        foreach ($inputs as $value) {
            $match = $this->tokens->matchValue($value);

            if ($match !== null) {
                $this->recordTokenTrip($match, $request, '[REDACTED_TOKEN] in request input', [
                    'source' => 'request_input',
                ]);

                return;
            }
        }
    }

    /**
     * Inspect authentication attempts against configured canary identities and tokens.
     *
     * Returns early when credential watching is disabled or nothing matches.
     */
    public function handleAttempting(Attempting $event): void
    {
        if (! $this->isEnabled()) {
            return;
        }

        $request = app()->bound('request') ? app('request') : null;
        $request = $request instanceof Request ? $request : null;

        foreach ($event->credentials as $key => $value) {
            if (! is_string($value) || $value === '') {
                continue;
            }

            $matchedIdentity = $this->matchIdentity($value);

            if ($matchedIdentity !== null) {
                $this->suppressAuthQueryMatch($value);

                $this->recordIdentityTrip(
                    $matchedIdentity,
                    $request,
                    sprintf('Auth attempt for canary identity (%s)', (string) $key),
                    ['guard' => $event->guard, 'source' => 'auth_attempt'],
                );

                return;
            }

            $matchedToken = $this->tokens->matchValue($value);

            if ($matchedToken !== null) {
                $this->suppressAuthQueryMatch($value);

                $this->recordTokenTrip($matchedToken, $request, '[REDACTED_TOKEN] in auth attempt', [
                    'guard' => $event->guard,
                    'source' => 'auth_attempt',
                ]);

                return;
            }
        }
    }

    /**
     * Catch any authenticated session whose identifier matches a canary identity and log it out.
     *
     * Returns early when credential watching is disabled or the user is not a canary identity.
     */
    public function handleAuthenticated(Login|Authenticated $event): void
    {
        if (! $this->isEnabled()) {
            return;
        }

        $candidates = [];

        if (isset($event->user->email) && is_string($event->user->email)) {
            $candidates[] = $event->user->email;
        }

        $identifier = $event->user->getAuthIdentifier();

        if (is_string($identifier) || is_int($identifier)) {
            $candidates[] = (string) $identifier;
        }

        $matchedIdentity = null;

        foreach ($candidates as $candidate) {
            $matchedIdentity = $this->matchIdentity($candidate);

            if ($matchedIdentity !== null) {
                break;
            }
        }

        if ($matchedIdentity === null) {
            return;
        }

        $request = app()->bound('request') ? app('request') : null;
        $request = $request instanceof Request ? $request : null;
        $forceLogout = (bool) config('canary.credentials.logout_if_authenticated', true);

        $this->recordIdentityTrip(
            $matchedIdentity,
            $request,
            $forceLogout
                ? 'Session authenticated with canary identity; forced logout executed'
                : 'Session authenticated with canary identity; forced logout disabled',
            ['guard' => $event->guard, 'source' => 'authenticated_guard'],
        );

        if (! $forceLogout) {
            return;
        }

        $guard = Auth::guard($event->guard);

        if (method_exists($guard, 'logout')) {
            $guard->logout();
        }

        if ($request !== null && $request->hasSession()) {
            $request->session()->invalidate();
            $request->session()->regenerateToken();
        }
    }

    /**
     * Inspect database query bindings for canary tokens or canary identities.
     *
     * Returns early on re-entrant calls, queries against Canary tables, or empty bindings.
     */
    public function inspectQuery(QueryExecuted $query): void
    {
        if ($this->inspectingQuery || ! $this->isEnabled() || ! (bool) config('canary.credentials.watch_queries', true)) {
            return;
        }

        if ($query->bindings === []) {
            return;
        }

        $lowerSql = strtolower($query->sql);

        if (str_contains($lowerSql, 'canary_trips') || str_contains($lowerSql, 'canary_tokens')) {
            return;
        }

        $this->inspectingQuery = true;

        try {
            $hashes = $this->tokens->activeHashes();
            $identities = $this->configuredIdentities();

            if ($hashes === [] && $identities === []) {
                return;
            }

            $request = app()->bound('request') ? app('request') : null;
            $request = $request instanceof Request ? $request : null;

            foreach ($query->bindings as $binding) {
                if (! is_string($binding) || $binding === '') {
                    continue;
                }

                if ($this->isSuppressedAuthQueryMatch($binding)) {
                    continue;
                }

                $matchedToken = $this->tokens->matchValue($binding);

                if ($matchedToken !== null) {
                    $this->recordTokenTrip($matchedToken, $request, '[REDACTED_TOKEN] matched in SQL query binding', [
                        'source' => 'query_binding',
                        'connection' => $query->connectionName,
                    ]);

                    return;
                }

                $matchedIdentity = $this->matchIdentity($binding);

                if ($matchedIdentity !== null) {
                    $this->recordIdentityTrip($matchedIdentity, $request, 'Canary identity matched in SQL query binding', [
                        'source' => 'query_binding',
                        'connection' => $query->connectionName,
                    ]);

                    return;
                }
            }
        } finally {
            $this->inspectingQuery = false;
        }
    }

    /**
     * Clear the auth-attempt query suppression once the guard finishes validating credentials.
     */
    public function finishAuthAttempt(): void
    {
        $this->suppressedAuthHash = null;
        $this->suppressedAuthUntil = 0.0;
    }

    /**
     * Return the values in an Authorization header that could be a canary token.
     *
     * Leaked API keys are often tried as a Basic username or password (`curl -u key:`),
     * so Basic credentials are decoded and each part is checked as well as the raw value.
     *
     * @return list<string>
     */
    private function authorizationCandidates(string $authorization): array
    {
        $value = trim($authorization);
        $credentials = preg_replace('/^(?:Bearer|Basic)\s+/i', '', $value) ?? $value;
        $candidates = [$credentials];

        if (preg_match('/^Basic\s+/i', $value) !== 1) {
            return $candidates;
        }

        $decoded = base64_decode($credentials, true);

        if (! is_string($decoded) || $decoded === '') {
            return $candidates;
        }

        foreach (explode(':', $decoded, 2) as $part) {
            if ($part !== '') {
                $candidates[] = $part;
            }
        }

        return $candidates;
    }

    /**
     * Suppress the user-provider lookup query fired immediately after Attempting for the same credential.
     */
    private function suppressAuthQueryMatch(string $value): void
    {
        $this->suppressedAuthHash = hash('sha256', strtolower(trim($value)));
        $this->suppressedAuthUntil = microtime(true) + 1.0;
    }

    /**
     * Determine whether a query binding matches the credential already recorded by the active auth attempt.
     */
    private function isSuppressedAuthQueryMatch(string $binding): bool
    {
        if ($this->suppressedAuthHash === null) {
            return false;
        }

        if (microtime(true) > $this->suppressedAuthUntil) {
            $this->finishAuthAttempt();

            return false;
        }

        return hash_equals($this->suppressedAuthHash, hash('sha256', strtolower(trim($binding))));
    }

    /**
     * Check whether global Canary and credential watching are enabled.
     */
    private function isEnabled(): bool
    {
        return (bool) config('canary.enabled', true) && (bool) config('canary.credentials.enabled', true);
    }

    /**
     * Match a value against configured canary identities case-insensitively.
     */
    private function matchIdentity(string $value): ?string
    {
        $normalized = strtolower(trim($value));

        if ($normalized === '') {
            return null;
        }

        foreach ($this->configuredIdentities() as $identity) {
            if (hash_equals(strtolower($identity), $normalized)) {
                return $identity;
            }
        }

        return null;
    }

    /**
     * Return configured canary identity strings.
     *
     * @return list<string>
     */
    private function configuredIdentities(): array
    {
        $configured = config('canary.credentials.identities', []);

        if (! is_array($configured)) {
            return [];
        }

        return array_values(array_filter(
            $configured,
            static fn ($identity): bool => is_string($identity) && trim($identity) !== '',
        ));
    }

    /**
     * Record a critical trip for a matched canary identity unless this HTTP request already recorded it.
     *
     * @param  array<string, mixed>  $meta
     */
    private function recordIdentityTrip(string $identity, ?Request $request, string $excerpt, array $meta): void
    {
        if (! $this->claimRequestSlot($request, 'identity:'.strtolower($identity), $meta)) {
            return;
        }

        $this->recorder->record(
            kind: TripKind::Credential,
            severity: TripSeverity::Critical,
            signal: $identity,
            request: $request,
            excerpt: $excerpt,
            meta: $meta,
        );
    }

    /**
     * Allow one credential trip per signal per HTTP request.
     *
     * A token in a header that the app also looks up in SQL would otherwise record
     * two critical trips for one request. Only requests marked by CanaryMiddleware
     * are deduplicated, so queue workers and console commands that share a long-lived
     * request object keep recording every hit. A successful login with a canary
     * identity is always recorded because it escalates an earlier attempt.
     *
     * @param  array<string, mixed>  $meta
     */
    private function claimRequestSlot(?Request $request, string $key, array $meta): bool
    {
        if ($request === null || ! $request->attributes->has(self::RECORDED_ATTRIBUTE)) {
            return true;
        }

        $recorded = $request->attributes->get(self::RECORDED_ATTRIBUTE);
        $recorded = is_array($recorded) ? $recorded : [];
        $alwaysRecord = ($meta['source'] ?? null) === 'authenticated_guard';

        if (isset($recorded[$key]) && ! $alwaysRecord) {
            return false;
        }

        $recorded[$key] = true;
        $request->attributes->set(self::RECORDED_ATTRIBUTE, $recorded);

        return true;
    }

    /**
     * Record a trip for a matched canary token, redacting the matched secret, and increment its hit counter.
     *
     * @param  array{id: int, label: string, kind: string, value: string}  $match
     * @param  array<string, mixed>  $meta
     */
    private function recordTokenTrip(array $match, ?Request $request, string $excerpt, array $meta): void
    {
        if (! $this->claimRequestSlot($request, 'token:'.$match['label'], $meta)) {
            return;
        }

        $token = $this->tokens->findModel($match['id']);

        $this->recorder->record(
            kind: TripKind::Credential,
            severity: TripSeverity::Critical,
            signal: $match['label'],
            request: $request,
            excerpt: $excerpt,
            meta: $meta,
            token: $token,
            secrets: [$match['value']],
        );
    }

    /**
     * Recursively collect non-empty string values from request inputs.
     *
     * @param  array<mixed>  $values
     * @param  list<string>  $out
     */
    private function collectStrings(array $values, array &$out): void
    {
        foreach ($values as $value) {
            if (is_string($value) && $value !== '') {
                $out[] = mb_substr($value, 0, 2048);
            } elseif (is_array($value)) {
                $this->collectStrings($value, $out);
            }
        }
    }
}
