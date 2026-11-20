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
     * Rows deleted per statement, keeping locks short on large trip tables.
     */
    private const CHUNK_SIZE = 1000;

    /**
     * Delete canary trips older than the configured or passed retention period in bounded batches.
     */
    public function handle(): int
    {
        $daysOption = $this->option('days');
        $days = is_numeric($daysOption)
            ? max(1, (int) $daysOption)
            : max(1, (int) config('canary.storage.retention_days', 30));

        $cutoff = now()->subDays($days);
        $deleted = 0;

        do {
            $ids = CanaryTrip::query()
                ->where('tripped_at', '<', $cutoff)
                ->orderBy('id')
                ->limit(self::CHUNK_SIZE)
                ->pluck('id')
                ->all();

            if ($ids === []) {
                break;
            }

            $deleted += CanaryTrip::query()->whereKey($ids)->delete();
        } while (count($ids) === self::CHUNK_SIZE);

        $this->components->info(sprintf('Pruned %d canary trip(s) older than %d day(s).', $deleted, $days));

        return self::SUCCESS;
    }
}
