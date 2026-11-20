<?php

declare(strict_types=1);

namespace Usamamuneerchaudhary\Canary\Events;

use Illuminate\Foundation\Events\Dispatchable;
use Illuminate\Queue\SerializesModels;
use Usamamuneerchaudhary\Canary\Models\CanaryTrip;

class CanaryTripped
{
    use Dispatchable;
    use SerializesModels;

    /**
     * Create a new event instance for a recorded canary trip.
     */
    public function __construct(public readonly CanaryTrip $trip) {}
}
