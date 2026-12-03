<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;
use Modules\Rules\Enums\TypeRegle;
use Modules\Shared\Enums\Severite;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('regles', function (Blueprint $table) {
            $table->id();
            $table->string('nom');
            $table->enum('type', array_column(TypeRegle::cases(), 'value'));
            $table->text('condition');
            $table->enum('severite_resultat', array_column(Severite::cases(), 'value'))->nullable();
            $table->unsignedInteger('priorite')->default(100);
            $table->unsignedInteger('version')->default(1);
            $table->boolean('active')->default(true);
            $table->timestamps();

            $table->unique(['nom', 'version']);
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('regles');
    }
};