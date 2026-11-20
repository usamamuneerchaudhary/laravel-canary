<?php

declare(strict_types=1);

namespace Usamamuneerchaudhary\Canary\Console;

use Illuminate\Console\Command;
use Usamamuneerchaudhary\Canary\Models\CanaryTrip;

class PruneTripsCommand extends Command
{
    protected $signature = 'canary:prune
        {--days= : Override the configured retention period in days}';

    protected $description = 'Delete recorded canary trips older than the retention window';

    /**
     * Delete canary trips older than the configured or passed retention period.
     */
    public function handle(): int
    {
        $daysOption = $this->option('days');
        $days = is_numeric($daysOption)
            ? max(1, (int) $daysOption)
            : max(1, (int) config('canary.storage.retention_days', 30));

        $cutoff = now()->subDays($days);

        $deleted = CanaryTrip::query()
            ->where('tripped_at', '<', $cutoff)
            ->delete();

        $this->components->info(sprintf('Pruned %d canary trip(s) older than %d day(s).', $deleted, $days));

        return self::SUCCESS;
    }
}
