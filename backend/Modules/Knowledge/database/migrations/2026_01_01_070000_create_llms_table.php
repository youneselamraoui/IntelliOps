<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;
use Modules\Knowledge\Enums\Fournisseur;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('llms', function (Blueprint $table) {
            $table->id();
            $table->string('nom_modele');
            $table->string('version')->nullable();
            $table->enum('fournisseur', array_column(Fournisseur::cases(), 'value'));
            $table->string('endpoint');
            $table->float('temperature')->default(0.2);
            $table->float('seuil_confiance')->default(0.7);
            $table->boolean('actif')->default(true);
            $table->timestamps();
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('llms');
    }
};