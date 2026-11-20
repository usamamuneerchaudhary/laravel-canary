<?php

declare(strict_types=1);

namespace Usamamuneerchaudhary\Canary\Enums;

enum TripKind: string
{
    case Decoy = 'decoy';
    case Credential = 'credential';
    case Fingerprint = 'fingerprint';

    /**
     * Human-readable label for tables and logs.
     */
    public function label(): string
    {
        return match ($this) {
            self::Decoy => 'Decoy route',
            self::Credential => 'Credential canary',
            self::Fingerprint => 'Payload fingerprint',
        };
    }

    /**
     * Badge color name for Filament tables.
     */
    public function color(): string
    {
        return match ($this) {
            self::Decoy => 'warning',
            self::Credential => 'danger',
            self::Fingerprint => 'info',
        };
    }
}
