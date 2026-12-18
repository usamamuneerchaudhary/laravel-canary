<?php

declare(strict_types=1);

namespace Usamamuneerchaudhary\Canary\Filament\Resources;

use BackedEnum;
use Filament\Facades\Filament;
use Filament\Infolists\Components\TextEntry;
use Filament\Resources\Pages\PageRegistration;
use Filament\Resources\Resource;
use Filament\Schemas\Components\Section;
use Filament\Schemas\Schema;
use Filament\Support\Icons\Heroicon;
use Filament\Tables\Columns\TextColumn;
use Filament\Tables\Filters\SelectFilter;
use Filament\Tables\Table;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Facades\Gate;
use UnitEnum;
use Usamamuneerchaudhary\Canary\Enums\TripKind;
use Usamamuneerchaudhary\Canary\Enums\TripSeverity;
use Usamamuneerchaudhary\Canary\Filament\Resources\CanaryTripResource\Pages\ListCanaryTrips;
use Usamamuneerchaudhary\Canary\Filament\Resources\CanaryTripResource\Pages\ViewCanaryTrip;
use Usamamuneerchaudhary\Canary\Models\CanaryTrip;

class CanaryTripResource extends Resource
{
    protected static ?string $model = CanaryTrip::class;

    protected static string|BackedEnum|null $navigationIcon = Heroicon::OutlinedShieldExclamation;

    protected static ?string $modelLabel = 'Canary Trip';

    /**
     * Read the configured navigation group for Canary resources.
     */
    public static function getNavigationGroup(): string|UnitEnum|null
    {
        $group = config('canary.filament.navigation_group', 'Security');

        return is_string($group) && $group !== '' ? $group : null;
    }

    /**
     * Read the configured navigation label for the trips table.
     */
    public static function getNavigationLabel(): string
    {
        $label = config('canary.filament.navigation_label', 'Canary Trips');

        return is_string($label) && $label !== '' ? $label : 'Canary Trips';
    }

    /**
     * Read the configured navigation sort order.
     */
    public static function getNavigationSort(): ?int
    {
        return (int) config('canary.filament.navigation_sort', 20);
    }

    /**
     * Gate trip access fail-closed through canary.view and any host policy.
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
     * Gate individual trip views through the same ability check.
     */
    public static function canView(Model $record): bool
    {
        return static::canViewAny() && parent::canView($record);
    }

    /**
     * Trips are recorded by runtime sensors, not created manually.
     */
    public static function canCreate(): bool
    {
        return false;
    }

    /**
     * Trips are immutable audit records and cannot be edited.
     */
    public static function canEdit(Model $record): bool
    {
        return false;
    }

    /**
     * Trips are retained until pruned and cannot be deleted individually from the panel.
     */
    public static function canDelete(Model $record): bool
    {
        return false;
    }

    /**
     * Bulk deletion is disabled on the read-only trip log.
     */
    public static function canDeleteAny(): bool
    {
        return false;
    }

    /**
     * Define the read-only detail view for a single canary trip.
     */
    public static function infolist(Schema $schema): Schema
    {
        return $schema->components([
            Section::make('Signal')
                ->schema([
                    TextEntry::make('kind')
                        ->badge()
                        ->formatStateUsing(fn (TripKind $state): string => $state->label())
                        ->color(fn (TripKind $state): string => $state->color()),
                    TextEntry::make('severity')
                        ->badge()
                        ->formatStateUsing(fn (TripSeverity $state): string => $state->label())
                        ->color(fn (TripSeverity $state): string => $state->color()),
                    TextEntry::make('signal'),
                    TextEntry::make('tripped_at')->dateTime(),
                ])
                ->columns(2),
            Section::make('Request Context')
                ->schema([
                    TextEntry::make('method')->placeholder('-'),
                    TextEntry::make('path')->placeholder('-'),
                    TextEntry::make('ip')->label('IP')->placeholder('-'),
                    TextEntry::make('user_id')->label('User ID')->placeholder('-'),
                    TextEntry::make('user_agent')->label('User Agent')->placeholder('-')->columnSpanFull(),
                    TextEntry::make('excerpt')->placeholder('-')->columnSpanFull(),
                    TextEntry::make('headers')
                        ->label('Sanitized Headers')
                        ->state(static function (CanaryTrip $record): string {
                            if (! is_array($record->headers) || $record->headers === []) {
                                return '-';
                            }

                            return json_encode($record->headers, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) ?: '-';
                        })
                        ->columnSpanFull(),
                    TextEntry::make('meta')
                        ->label('Metadata')
                        ->state(static function (CanaryTrip $record): string {
                            if (! is_array($record->meta) || $record->meta === []) {
                                return '-';
                            }

                            return json_encode($record->meta, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) ?: '-';
                        })
                        ->columnSpanFull(),
                ])
                ->columns(2),
        ]);
    }

    /**
     * Define the trips table with kind and severity filters.
     */
    public static function table(Table $table): Table
    {
        return $table
            ->columns([
                TextColumn::make('kind')
                    ->badge()
                    ->formatStateUsing(fn (TripKind $state): string => $state->label())
                    ->color(fn (TripKind $state): string => $state->color())
                    ->sortable(),
                TextColumn::make('severity')
                    ->badge()
                    ->formatStateUsing(fn (TripSeverity $state): string => $state->label())
                    ->color(fn (TripSeverity $state): string => $state->color())
                    ->sortable(),
                TextColumn::make('signal')->searchable()->sortable(),
                TextColumn::make('method')->badge()->toggleable(),
                TextColumn::make('path')->searchable()->limit(48),
                TextColumn::make('ip')->label('IP')->searchable(),
                TextColumn::make('tripped_at')->dateTime()->sortable(),
            ])
            ->filters([
                SelectFilter::make('kind')
                    ->options([
                        TripKind::Decoy->value => TripKind::Decoy->label(),
                        TripKind::Credential->value => TripKind::Credential->label(),
                        TripKind::Fingerprint->value => TripKind::Fingerprint->label(),
                    ]),
                SelectFilter::make('severity')
                    ->options([
                        TripSeverity::Medium->value => TripSeverity::Medium->label(),
                        TripSeverity::High->value => TripSeverity::High->label(),
                        TripSeverity::Critical->value => TripSeverity::Critical->label(),
                    ]),
            ])
            ->defaultSort('tripped_at', 'desc');
    }

    /**
     * Register list and view pages for the read-only trip log.
     *
     * @return array<string, PageRegistration>
     */
    public static function getPages(): array
    {
        return [
            'index' => ListCanaryTrips::route('/'),
            'view' => ViewCanaryTrip::route('/{record}'),
        ];
    }
}
