<?php

declare(strict_types=1);

namespace Usamamuneerchaudhary\Canary\Filament\Resources;

use BackedEnum;
use Filament\Facades\Filament;
use Filament\Resources\Pages\PageRegistration;
use Filament\Resources\Resource;
use Filament\Support\Icons\Heroicon;
use Filament\Tables\Columns\TextColumn;
use Filament\Tables\Table;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Facades\Gate;
use UnitEnum;
use Usamamuneerchaudhary\Canary\Filament\Resources\CanaryTokenResource\Pages\ListCanaryTokens;
use Usamamuneerchaudhary\Canary\Models\CanaryToken;

class CanaryTokenResource extends Resource
{
    protected static ?string $model = CanaryToken::class;

    protected static string|BackedEnum|null $navigationIcon = Heroicon::OutlinedKey;

    protected static ?string $navigationLabel = 'Canary Tokens';

    protected static ?string $modelLabel = 'Canary Token';

    /**
     * Match the configured navigation group for Canary resources.
     */
    public static function getNavigationGroup(): string|UnitEnum|null
    {
        $group = config('canary.filament.navigation_group', 'Security');

        return is_string($group) && $group !== '' ? $group : null;
    }

    /**
     * Place tokens directly after the trips table.
     */
    public static function getNavigationSort(): ?int
    {
        return (int) config('canary.filament.navigation_sort', 20) + 1;
    }

    /**
     * Gate token listing fail-closed through canary.view and any host policy.
     *
     * Uses the current panel's auth guard, so panels on a non-default guard work.
     */
    public static function canViewAny(): bool
    {
        $user = Filament::auth()->user();
        $ability = (string) config('canary.filament.gate', 'canary.view');

        return $user !== null
            && Gate::forUser($user)->check($ability)
            && parent::canViewAny();
    }

    /**
     * Individual token detail pages are disabled so secrets never surface in the panel.
     */
    public static function canView(Model $record): bool
    {
        return false;
    }

    /**
     * Tokens are issued through the CLI so the plaintext secret is printed once only.
     */
    public static function canCreate(): bool
    {
        return false;
    }

    /**
     * Canary tokens cannot be edited from the admin panel.
     */
    public static function canEdit(Model $record): bool
    {
        return false;
    }

    /**
     * Canary tokens are revoked via CLI rather than from the admin panel.
     */
    public static function canDelete(Model $record): bool
    {
        return false;
    }

    /**
     * Bulk deletion is disabled on the token inventory.
     */
    public static function canDeleteAny(): bool
    {
        return false;
    }

    /**
     * List token labels and trip telemetry while never exposing secrets or hashes.
     */
    public static function table(Table $table): Table
    {
        return $table
            ->columns([
                TextColumn::make('label')->searchable()->sortable(),
                TextColumn::make('kind')->badge(),
                TextColumn::make('trips_count')->label('Trips')->numeric()->sortable(),
                TextColumn::make('last_tripped_at')->dateTime()->placeholder('Never')->sortable(),
                TextColumn::make('created_at')->dateTime()->sortable(),
            ])
            ->defaultSort('created_at', 'desc');
    }

    /**
     * Register only the index page for token metadata.
     *
     * @return array<string, PageRegistration>
     */
    public static function getPages(): array
    {
        return [
            'index' => ListCanaryTokens::route('/'),
        ];
    }
}
