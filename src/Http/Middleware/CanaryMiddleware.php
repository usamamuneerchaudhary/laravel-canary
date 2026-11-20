<?php

declare(strict_types=1);

namespace Usamamuneerchaudhary\Canary\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Log;
use Symfony\Component\HttpFoundation\Response;
use Throwable;
use Usamamuneerchaudhary\Canary\Services\CredentialWatcher;
use Usamamuneerchaudhary\Canary\Services\PayloadFingerprinter;

class CanaryMiddleware
{
    /**
     * Create the global Canary inspection middleware.
     */
    public function __construct(
        private readonly CredentialWatcher $credentials,
        private readonly PayloadFingerprinter $fingerprinter,
    ) {}

    /**
     * Inspect credentials and payload fingerprints after the application handles the request.
     *
     * Never alters the application response or throws on inspection failure.
     */
    public function handle(Request $request, Closure $next): Response
    {
        $request->attributes->set(CredentialWatcher::RECORDED_ATTRIBUTE, []);

        try {
            return $next($request);
        } finally {
            $this->inspectSafely($request);
        }
    }

    /**
     * Run request-level credential checks everywhere and fingerprint checks off decoy routes, isolating any errors.
     */
    private function inspectSafely(Request $request): void
    {
        if (! (bool) config('canary.enabled', true)) {
            return;
        }

        try {
            $this->credentials->inspectRequest($request);

            // Decoys already record the probe, so payload fingerprints would only duplicate it.
            // Credential canaries still run there: a leaked token sent to /.env is a critical signal.
            if ($request->route()?->named('canary.decoy.*')) {
                return;
            }

            $this->fingerprinter->inspect($request);
        } catch (Throwable $exception) {
            Log::warning('Canary request inspection failed.', [
                'exception' => $exception->getMessage(),
            ]);
        }
    }
}
