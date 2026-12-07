<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;
use Modules\Identity\Enums\RoleUtilisateur;
use Modules\Shared\Enums\Severite;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('criteres', function (Blueprint $table) {
            $table->id();
            $table->string('type_action');
            $table->enum('risque_min', array_column(Severite::cases(), 'value'));
            $table->boolean('validation_requise')->default(true);
            $table->enum('role_approbateur', array_column(RoleUtilisateur::cases(), 'value'));
            $table->timestamps();

            $table->unique(['type_action', 'risque_min']);
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('criteres');
    }
};