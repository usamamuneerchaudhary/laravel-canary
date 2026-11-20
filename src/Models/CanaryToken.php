<?php

declare(strict_types=1);

namespace Usamamuneerchaudhary\Canary\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Carbon;

/**
 * @property int $id
 * @property string $label
 * @property string $kind
 * @property string $secret_encrypted
 * @property string $token_hash
 * @property int $trips_count
 * @property Carbon|null $last_tripped_at
 */
class CanaryToken extends Model
{
    protected $table = 'canary_tokens';

    protected $fillable = [
        'label',
        'kind',
        'secret_encrypted',
        'token_hash',
        'trips_count',
        'last_tripped_at',
    ];

    protected $hidden = [
        'secret_encrypted',
        'token_hash',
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
     * Attribute casts for encrypted secret storage and trip counters.
     *
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return [
            'secret_encrypted' => 'encrypted',
            'trips_count' => 'integer',
            'last_tripped_at' => 'datetime',
        ];
    }
}
