<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    /**
     * Create the canary trips and canary tokens tables.
     */
    public function up(): void
    {
        $connection = config('canary.storage.connection');

        Schema::connection(is_string($connection) && $connection !== '' ? $connection : null)
            ->create('canary_trips', function (Blueprint $table): void {
                $table->id();
                $table->string('kind')->index();
                $table->string('severity')->index();
                $table->string('signal')->index();
                $table->string('method', 16)->nullable();
                $table->string('path', 2048)->nullable();
                $table->string('ip', 45)->nullable()->index();
                $table->string('user_agent', 512)->nullable();
                $table->string('user_id', 64)->nullable()->index();
                $table->json('headers')->nullable();
                $table->text('excerpt')->nullable();
                $table->json('meta')->nullable();
                $table->timestamp('tripped_at')->index();
                $table->timestamps();

                $table->index(['ip', 'kind', 'signal', 'tripped_at'], 'canary_trips_cooldown_lookup_idx');
            });

        Schema::connection(is_string($connection) && $connection !== '' ? $connection : null)
            ->create('canary_tokens', function (Blueprint $table): void {
                $table->id();
                $table->string('label')->unique();
                $table->string('kind')->default('token');
                $table->text('secret_encrypted');
                $table->string('token_hash', 64)->unique();
                $table->unsignedInteger('trips_count')->default(0);
                $table->timestamp('last_tripped_at')->nullable();
                $table->timestamps();
            });
    }

    /**
     * Drop the canary trips and canary tokens tables.
     */
    public function down(): void
    {
        $connection = config('canary.storage.connection');
        $schema = Schema::connection(is_string($connection) && $connection !== '' ? $connection : null);

        $schema->dropIfExists('canary_tokens');
        $schema->dropIfExists('canary_trips');
    }
};
