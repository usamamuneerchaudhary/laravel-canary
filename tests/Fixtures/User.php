<?php

declare(strict_types=1);

namespace Usamamuneerchaudhary\Canary\Tests\Fixtures;

use Filament\Models\Contracts\FilamentUser;
use Filament\Panel;
use Illuminate\Foundation\Auth\User as Authenticatable;
use Illuminate\Notifications\Notifiable;

class User extends Authenticatable implements FilamentUser
{
    use Notifiable;

    protected $table = 'users';

    protected $fillable = [
        'name',
        'email',
        'password',
        'remember_token',
    ];

    /**
     * Allow fixture users to access the test panel; resource gates control visibility.
     */
    public function canAccessPanel(Panel $panel): bool
    {
        return true;
    }
}
