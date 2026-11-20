<?php

declare(strict_types=1);

namespace Usamamuneerchaudhary\Canary\Console;

use Illuminate\Console\Command;
use Usamamuneerchaudhary\Canary\Models\CanaryToken;
use Usamamuneerchaudhary\Canary\Support\TokenStore;

class IssueTokenCommand extends Command
{
    protected $signature = 'canary:token
        {label? : Unique label for this canary token}
        {--list : List active canary tokens without exposing secrets}
        {--revoke= : Revoke an active canary token by label}';

    protected $description = 'Issue, list, or revoke a canary credential token';

    /**
     * Execute the canary token management command.
     */
    public function handle(TokenStore $tokens): int
    {
        if ((bool) $this->option('list')) {
            return $this->listTokens();
        }

        $revokeLabel = $this->option('revoke');

        if (is_string($revokeLabel) && $revokeLabel !== '') {
            if ($tokens->revoke($revokeLabel)) {
                $this->components->info(sprintf('Revoked canary token [%s].', $revokeLabel));

                return self::SUCCESS;
            }

            $this->components->warn(sprintf('No canary token found with label [%s].', $revokeLabel));

            return self::FAILURE;
        }

        $labelArgument = $this->argument('label');
        $label = is_string($labelArgument) && trim($labelArgument) !== ''
            ? trim($labelArgument)
            : 'token-'.now()->format('Ymd-His');

        if (CanaryToken::query()->where('label', $label)->exists()) {
            $this->components->error(sprintf('A canary token with label [%s] already exists.', $label));

            return self::FAILURE;
        }

        $issued = $tokens->issue($label);

        $this->components->info(sprintf('Canary token [%s] created.', $issued['token']->label));
        $this->line('Secret (shown once, store it in your decoy config or honey document):');
        $this->newLine();
        $this->line('  '.$issued['secret']);
        $this->newLine();

        return self::SUCCESS;
    }

    /**
     * Render a table of registered tokens without printing any encrypted secrets.
     */
    private function listTokens(): int
    {
        $rows = CanaryToken::query()
            ->orderBy('label')
            ->get(['label', 'kind', 'trips_count', 'last_tripped_at', 'created_at'])
            ->map(static fn (CanaryToken $token): array => [
                $token->label,
                $token->kind,
                (string) $token->trips_count,
                $token->last_tripped_at?->toDateTimeString() ?? 'never',
                $token->created_at?->toDateTimeString() ?? '-',
            ])
            ->all();

        if ($rows === []) {
            $this->components->info('No canary tokens have been issued.');

            return self::SUCCESS;
        }

        $this->table(['Label', 'Kind', 'Trips', 'Last tripped', 'Created'], $rows);

        return self::SUCCESS;
    }
}
