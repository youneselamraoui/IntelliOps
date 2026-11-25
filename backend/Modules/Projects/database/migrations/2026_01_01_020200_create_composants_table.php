<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;
use Modules\Projects\Enums\EtatComposant;
use Modules\Projects\Enums\TypeComposant;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('composants', function (Blueprint $table) {
            $table->id();
            $table->foreignId('environnement_id')->constrained('environnements')->cascadeOnDelete();
            $table->string('nom');
            $table->enum('type', array_column(TypeComposant::cases(), 'value'));
            $table->enum('etat', array_column(EtatComposant::cases(), 'value'))
                ->default(EtatComposant::INCONNU->value);
            $table->timestamp('derniere_maj')->nullable();
            $table->timestamps();

            $table->unique(['environnement_id', 'nom']);
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('composants');
    }
};