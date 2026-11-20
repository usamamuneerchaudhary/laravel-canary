<?php

declare(strict_types=1);

namespace Usamamuneerchaudhary\Canary\Services;

use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Log;
use Throwable;
use Usamamuneerchaudhary\Canary\Enums\TripSeverity;
use Usamamuneerchaudhary\Canary\Jobs\SendCanaryWebhook;
use Usamamuneerchaudhary\Canary\Models\CanaryTrip;

class AlertDispatcher
{
    /**
     * Emit log and webhook alerts for a recorded trip while honoring the cooldown window.
     */
    public function dispatch(CanaryTrip $trip): void
    {
        if (! $this->acquireCooldownSlot($trip)) {
            return;
        }

        if ((bool) config('canary.alerts.log', true)) {
            $this->writeLog($trip);
        }

        $webhookUrl = config('canary.alerts.webhook_url');

        if (is_string($webhookUrl) && trim($webhookUrl) !== '') {
            SendCanaryWebhook::dispatch($trip->toWebhookPayload())->afterCommit();
        }
    }

    /**
     * Reserve a cooldown key for this IP, kind, and signal.
     *
     * Falls back to allowing the alert when the cache backend is unavailable.
     */
    private function acquireCooldownSlot(CanaryTrip $trip): bool
    {
        $cooldown = (int) config('canary.alerts.cooldown_seconds', 900);

        if ($cooldown <= 0) {
            return true;
        }

        $key = 'canary:alert-cooldown:'.sha1(implode('|', [
            $trip->ip ?? 'unknown',
            $trip->kind->value,
            $trip->signal,
        ]));

        try {
            return Cache::add($key, 1, $cooldown);
        } catch (Throwable $exception) {
            Log::warning('Canary alert cooldown check failed.', [
                'exception' => $exception->getMessage(),
            ]);

            return true;
        }
    }

    /**
     * Write a structured log entry using the configured channel.
     */
    private function writeLog(CanaryTrip $trip): void
    {
        $channel = config('canary.alerts.log_channel');
        $logger = is_string($channel) && $channel !== '' ? Log::channel($channel) : Log::getFacadeRoot();

        $context = [
            'trip_id' => $trip->id,
            'kind' => $trip->kind->value,
            'severity' => $trip->severity->value,
            'signal' => $trip->signal,
            'ip' => $trip->ip,
            'method' => $trip->method,
            'path' => $trip->path,
        ];

        $message = sprintf('Canary tripped [%s]: %s (%s)', $trip->kind->value, $trip->signal, $trip->ip ?? 'unknown');

        if ($trip->severity === TripSeverity::Critical) {
            $logger->critical($message, $context);

            return;
        }

        $logger->warning($message, $context);
    }
}
