<?php

declare(strict_types=1);

namespace Usamamuneerchaudhary\Canary\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Carbon;
use Usamamuneerchaudhary\Canary\Enums\TripKind;
use Usamamuneerchaudhary\Canary\Enums\TripSeverity;

/**
 * @property int $id
 * @property TripKind $kind
 * @property TripSeverity $severity
 * @property string $signal
 * @property string|null $method
 * @property string|null $path
 * @property string|null $ip
 * @property string|null $user_agent
 * @property string|null $user_id
 * @property array<string, string>|null $headers
 * @property string|null $excerpt
 * @property array<string, mixed>|null $meta
 * @property Carbon $tripped_at
 */
class CanaryTrip extends Model
{
    protected $table = 'canary_trips';

    protected $fillable = [
        'kind',
        'severity',
        'signal',
        'method',
        'path',
        'ip',
        'user_agent',
        'user_id',
        'headers',
        'excerpt',
        'meta',
        'tripped_at',
    ];

    /**
     * Use the configured storage connection when one is set.
     */
    public function getConnectionName(): ?string
    {
        $connection = config('canary.storage.connection');

        if (is_string($connection) && $connection !== '') {
            return $connection;
        }

        return parent::getConnectionName();
    }

    /**
     * Build the redacted payload dispatched to webhooks.
     *
     * @return array<string, mixed>
     */
    public function toWebhookPayload(): array
    {
        $summary = sprintf(
            '[CANARY][%s] %s %s from %s',
            strtoupper($this->severity->value),
            $this->kind->value,
            $this->signal,
            $this->ip ?? 'unknown',
        );

        return [
            'event' => 'canary.tripped',
            'text' => $summary,
            'trip_id' => $this->id,
            'kind' => $this->kind->value,
            'severity' => $this->severity->value,
            'signal' => $this->signal,
            'method' => $this->method,
            'path' => $this->path,
            'ip' => $this->ip,
            'user_agent' => $this->user_agent,
            'user_id' => $this->user_id,
            'headers' => $this->headers ?? [],
            'excerpt' => $this->excerpt,
            'meta' => $this->meta ?? [],
            'tripped_at' => $this->tripped_at->toIso8601String(),
        ];
    }

    /**
     * Attribute casts for enums, arrays, and timestamps.
     *
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return [
            'kind' => TripKind::class,
            'severity' => TripSeverity::class,
            'headers' => 'array',
            'meta' => 'array',
            'tripped_at' => 'datetime',
        ];
    }
}
