<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;
use Modules\Identity\Enums\RoleUtilisateur;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('membres_projet', function (Blueprint $table) {
            $table->foreignId('projet_id')->constrained('projets')->cascadeOnDelete();
            $table->foreignId('utilisateur_id')->constrained('utilisateurs')->cascadeOnDelete();
            $table->enum('role', array_column(RoleUtilisateur::cases(), 'value'));
            $table->boolean('peut_approuver')->default(false);
            $table->timestamps();

            $table->primary(['projet_id', 'utilisateur_id']);
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('membres_projet');
    }
};