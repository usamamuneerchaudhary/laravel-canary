<?php

declare(strict_types=1);

namespace Usamamuneerchaudhary\Canary\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\RateLimiter;
use Throwable;
use Usamamuneerchaudhary\Canary\Enums\TripKind;
use Usamamuneerchaudhary\Canary\Enums\TripSeverity;
use Usamamuneerchaudhary\Canary\Services\TripRecorder;

class DecoyController
{
    /**
     * Record a decoy probe unless throttled for this IP, then abort with a standard 404.
     */
    public function __invoke(Request $request, TripRecorder $recorder): never
    {
        if (! (bool) config('canary.enabled', true) || ! (bool) config('canary.decoys.enabled', true)) {
            abort(404);
        }

        if ($this->shouldRecord($request)) {
            $excerpt = $this->extractExcerpt($request);
            $signal = '/'.ltrim($request->path(), '/');

            $recorder->record(
                kind: TripKind::Decoy,
                severity: TripSeverity::High,
                signal: $signal,
                request: $request,
                excerpt: $excerpt,
                meta: ['route' => $request->route()?->getName()],
            );
        }

        abort(404);
    }

    /**
     * Check and increment the decoy-only IP limiter so noisy scanners stop recording past the threshold.
     */
    private function shouldRecord(Request $request): bool
    {
        if (! (bool) config('canary.decoys.throttle.enabled', true)) {
            return true;
        }

        $maxAttempts = max(1, (int) config('canary.decoys.throttle.max_attempts', 5));
        $decaySeconds = max(1, (int) config('canary.decoys.throttle.decay_seconds', 900));
        $key = 'canary:decoy:'.($request->ip() ?? 'unknown');

        try {
            if (RateLimiter::tooManyAttempts($key, $maxAttempts)) {
                return false;
            }

            RateLimiter::hit($key, $decaySeconds);

            return true;
        } catch (Throwable) {
            return true;
        }
    }

    /**
     * Capture a bounded query string or body snippet without reading any files from disk.
     */
    private function extractExcerpt(Request $request): ?string
    {
        $query = $request->getQueryString();

        if (is_string($query) && $query !== '') {
            return mb_substr($query, 0, 512);
        }

        $content = $request->getContent();

        if (is_string($content) && trim($content) !== '') {
            return mb_substr($content, 0, 512);
        }

        return null;
    }
}
