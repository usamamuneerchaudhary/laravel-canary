<?php

declare(strict_types=1);

namespace Usamamuneerchaudhary\Canary\Support;

use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use Throwable;
use Usamamuneerchaudhary\Canary\Models\CanaryToken;

class TokenStore
{
    private const CACHE_KEY = 'canary:token_hashes';

    private const MEMORY_TTL_SECONDS = 5;

    /**
     * In-memory token hash index for the current lifecycle.
     *
     * @var list<array{id: int, label: string, kind: string, token_hash: string}>|null
     */
    private ?array $memoized = null;

    private ?int $memoizedAt = null;

    private bool $loading = false;

    /**
     * Issue a new canary token and return the model with the one-time plaintext secret.
     *
     * @return array{token: CanaryToken, secret: string}
     */
    public function issue(string $label, ?string $secret = null, string $kind = 'token'): array
    {
        $plaintext = $secret !== null && $secret !== '' ? $secret : 'cnr_'.Str::random(36);
        $hash = hash('sha256', $plaintext);

        $token = CanaryToken::query()->create([
            'label' => $label,
            'kind' => $kind,
            'secret_encrypted' => $plaintext,
            'token_hash' => $hash,
            'trips_count' => 0,
        ]);

        $this->forgetCache();

        return [
            'token' => $token,
            'secret' => $plaintext,
        ];
    }

    /**
     * Revoke a canary token by label and clear the hash cache.
     */
    public function revoke(string $label): bool
    {
        $deleted = CanaryToken::query()->where('label', $label)->delete() > 0;
        $this->forgetCache();

        return $deleted;
    }

    /**
     * Clear both the in-memory index and cached token hashes.
     */
    public function forgetCache(): void
    {
        $this->memoized = null;
        $this->memoizedAt = null;

        try {
            Cache::forget(self::CACHE_KEY);
        } catch (Throwable) {
            return;
        }
    }

    /**
     * Return active token hashes without exposing encrypted secrets.
     *
     * Returns an empty list if called re-entrantly or before migrations run.
     *
     * @return list<array{id: int, label: string, kind: string, token_hash: string}>
     */
    public function activeHashes(): array
    {
        $now = now()->getTimestamp();

        if ($this->memoized !== null && $this->memoizedAt !== null && ($now - $this->memoizedAt) < self::MEMORY_TTL_SECONDS) {
            return $this->memoized;
        }

        $this->memoized = null;
        $this->memoizedAt = null;

        if ($this->loading) {
            return [];
        }

        $this->loading = true;

        try {
            $cached = null;

            try {
                $cached = Cache::get(self::CACHE_KEY);
            } catch (Throwable) {
                $cached = null;
            }

            if (is_array($cached)) {
                $this->memoized = $cached;
                $this->memoizedAt = $now;

                return $this->memoized;
            }

            $connection = config('canary.storage.connection');
            $schema = Schema::connection(is_string($connection) && $connection !== '' ? $connection : null);

            if (! $schema->hasTable('canary_tokens')) {
                return [];
            }

            $rows = CanaryToken::query()
                ->select(['id', 'label', 'kind', 'token_hash'])
                ->get()
                ->map(static fn (CanaryToken $token): array => [
                    'id' => (int) $token->id,
                    'label' => $token->label,
                    'kind' => $token->kind,
                    'token_hash' => $token->token_hash,
                ])
                ->values()
                ->all();

            $this->memoized = $rows;
            $this->memoizedAt = $now;

            try {
                Cache::put(self::CACHE_KEY, $rows, 60);
            } catch (Throwable) {
                return $this->memoized;
            }

            return $this->memoized;
        } catch (Throwable) {
            return [];
        } finally {
            $this->loading = false;
        }
    }

    /**
     * Match a string value against registered token hashes without decrypting secrets.
     *
     * The returned `value` is the exact matched secret, so callers can redact it from
     * stored paths and headers even when it does not use the `cnr_` format.
     *
     * @return array{id: int, label: string, kind: string, value: string}|null
     */
    public function matchValue(string $value): ?array
    {
        $hashes = $this->activeHashes();

        if ($hashes === [] || $value === '') {
            return null;
        }

        $candidates = [$value];

        if (str_contains($value, 'cnr_') && preg_match_all('/\bcnr_[A-Za-z0-9]{12,128}\b/', $value, $matches) > 0) {
            foreach ($matches[0] as $candidate) {
                $candidates[] = $candidate;
            }
        }

        foreach ($candidates as $candidate) {
            $candidateHash = hash('sha256', $candidate);

            foreach ($hashes as $entry) {
                if (hash_equals($entry['token_hash'], $candidateHash)) {
                    return [
                        'id' => $entry['id'],
                        'label' => $entry['label'],
                        'kind' => $entry['kind'],
                        'value' => $candidate,
                    ];
                }
            }
        }

        return null;
    }

    /**
     * Fetch a token model by primary key when updating trip statistics.
     */
    public function findModel(int $id): ?CanaryToken
    {
        try {
            return CanaryToken::query()->find($id);
        } catch (Throwable) {
            return null;
        }
    }
}
