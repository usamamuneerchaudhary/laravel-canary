<?php

declare(strict_types=1);

namespace Usamamuneerchaudhary\Canary\Enums;

enum TripSeverity: string
{
    case Medium = 'medium';
    case High = 'high';
    case Critical = 'critical';

    /**
     * Human-readable severity label.
     */
    public function label(): string
    {
        return match ($this) {
            self::Medium => 'Medium',
            self::High => 'High',
            self::Critical => 'Critical',
        };
    }

    /**
     * Badge color name for Filament tables.
     */
    public function color(): string
    {
        return match ($this) {
            self::Medium => 'gray',
            self::High => 'warning',
            self::Critical => 'danger',
        };
    }
}
