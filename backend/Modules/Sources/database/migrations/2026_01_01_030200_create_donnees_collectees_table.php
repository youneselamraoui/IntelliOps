<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;
use Modules\Sources\Enums\StatutCollecte;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('donnees_collectees', function (Blueprint $table) {
            $table->id();
            $table->foreignId('source_id')->constrained('sources')->cascadeOnDelete();
            $table->timestamp('date_debut');
            $table->timestamp('date_fin')->nullable();
            $table->enum('statut', array_column(StatutCollecte::cases(), 'value'))
                ->default(StatutCollecte::EN_COURS->value);
            $table->unsignedInteger('nb_evenements')->default(0);
            $table->string('checkpoint')->nullable();
            $table->text('contenu_masque');
            $table->string('hash', 64);
            $table->timestamp('date_purge')->nullable();
            $table->timestamps();

            $table->index(['source_id', 'date_debut']);
            $table->index('date_purge');
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('donnees_collectees');
    }
};