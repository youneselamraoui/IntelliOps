<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;
use Modules\Sources\Enums\ModeCollecte;
use Modules\Sources\Enums\TypeSource;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('sources', function (Blueprint $table) {
            $table->id();
            $table->foreignId('projet_id')->constrained('projets')->cascadeOnDelete();
            $table->string('nom');
            $table->enum('type', array_column(TypeSource::cases(), 'value'));
            $table->enum('mode', array_column(ModeCollecte::cases(), 'value'));
            $table->string('url')->nullable();
            $table->unsignedInteger('intervalle_polling_s')->nullable();
            $table->boolean('actif')->default(true);
            $table->timestamp('derniere_collecte')->nullable();
            $table->timestamps();

            $table->unique(['projet_id', 'nom']);
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('sources');
    }
};