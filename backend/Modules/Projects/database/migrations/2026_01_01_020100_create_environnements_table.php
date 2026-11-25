<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;
use Modules\Projects\Enums\TypeEnvironnement;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('environnements', function (Blueprint $table) {
            $table->id();
            $table->foreignId('projet_id')->constrained('projets')->cascadeOnDelete();
            $table->enum('nom', array_column(TypeEnvironnement::cases(), 'value'));
            $table->string('cluster')->nullable();
            $table->string('namespace')->nullable();
            $table->timestamps();

            $table->unique(['projet_id', 'nom']);
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('environnements');
    }
};