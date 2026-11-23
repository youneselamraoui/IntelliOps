<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('composants', function (Blueprint $table) {
            $table->id();
            $table->foreignId('environnement_id')->constrained('environnements')->cascadeOnDelete();
            $table->string('nom');
            $table->enum('type', ['BACKEND', 'FRONTEND', 'BASE_DONNEES', 'PIPELINE', 'CONTENEUR', 'AUTRE']);
            $table->enum('etat', ['UP', 'DEGRADE', 'DOWN', 'INCONNU'])->default('INCONNU');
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