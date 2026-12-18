<?php

declare(strict_types=1);

namespace Usamamuneerchaudhary\Canary\Services;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Throwable;
use Usamamuneerchaudhary\Canary\Enums\TripKind;
use Usamamuneerchaudhary\Canary\Enums\TripSeverity;
use Usamamuneerchaudhary\Canary\Events\CanaryTripped;
use Usamamuneerchaudhary\Canary\Models\CanaryToken;
use Usamamuneerchaudhary\Canary\Models\CanaryTrip;
use Usamamuneerchaudhary\Canary\Support\Redactor;

class TripRecorder
{
    /**
     * Create the trip recorder service.
     */
    public function __construct(
        private readonly Redactor $redactor,
        private readonly AlertDispatcher $alerts,
    ) {}

    /**
     * Persist a redacted canary trip, increment token statistics, and trigger alerts.
     *
     * Invalid UTF-8 in the signal, path, headers, and excerpt is scrubbed first.
     * Returns null early when Canary is disabled or when persistence fails.
     *
     * @param  array<string, mixed>  $meta
     * @param  list<string>  $secrets
     */
    public function record(
        TripKind $kind,
        TripSeverity $severity,
        string $signal,
        ?Request $request = null,
        ?string $excerpt = null,
        array $meta = [],
        ?CanaryToken $token = null,
        array $secrets = [],
    ): ?CanaryTrip {
        if (! (bool) config('canary.enabled', true)) {
            return null;
        }

        try {
            $now = now();
            $userId = $request?->user()?->getAuthIdentifier();

            $trip = CanaryTrip::query()->create([
                'kind' => $kind,
                'severity' => $severity,
                'signal' => mb_substr($this->redactor->toValidUtf8($signal), 0, 255),
                'method' => $request !== null ? mb_substr($request->method(), 0, 16) : null,
                'path' => $request !== null ? $this->redactor->redactPath('/'.ltrim($request->path(), '/'), $secrets) : null,
                'ip' => $request?->ip(),
                'user_agent' => $this->redactor->truncateUserAgent($request?->userAgent()),
                'user_id' => $userId !== null ? (string) $userId : null,
                'headers' => $request !== null ? $this->redactor->sanitizeHeaders($request, $secrets) : [],
                'excerpt' => $this->redactor->redactText($excerpt, $secrets),
                'meta' => $meta !== [] ? $meta : null,
                'tripped_at' => $now,
            ]);

            if ($token !== null) {
                CanaryToken::query()
                    ->whereKey($token->getKey())
                    ->update([
                        'trips_count' => DB::raw('trips_count + 1'),
                        'last_tripped_at' => $now,
                    ]);
            }

        } catch (Throwable $exception) {
            Log::warning('Canary failed to record trip.', [
                'kind' => $kind->value,
                'signal' => $signal,
                'exception' => $exception->getMessage(),
            ]);

            return null;
        }

        $this->notify($trip);

        return $trip;
    }

    /**
     * Send alerts and dispatch the CanaryTripped event for a persisted trip.
     *
     * Each step is isolated so a failing webhook (for example on the sync queue)
     * or a throwing listener never suppresses the other.
     */
    private function notify(CanaryTrip $trip): void
    {
        try {
            $this->alerts->dispatch($trip);
        } catch (Throwable $exception) {
            Log::warning('Canary failed to dispatch trip alerts.', [
                'trip_id' => $trip->id,
                'exception' => $exception->getMessage(),
            ]);
        }

        try {
            CanaryTripped::dispatch($trip);
        } catch (Throwable $exception) {
            Log::warning('Canary failed to dispatch the CanaryTripped event.', [
                'trip_id' => $trip->id,
                'exception' => $exception->getMessage(),
            ]);
        }
    }
}
