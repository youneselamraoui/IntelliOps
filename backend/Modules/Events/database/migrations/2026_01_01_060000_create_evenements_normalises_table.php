<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;
use Modules\Events\Enums\StatutEvenement;
use Modules\Events\Enums\TypeEvenement;
use Modules\Shared\Enums\Severite;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('evenements_normalises', function (Blueprint $table) {
            $table->id();
            $table->string('reference')->unique();
            $table->foreignId('donnees_collectees_id')->nullable()
                ->constrained('donnees_collectees')->nullOnDelete();
            $table->foreignId('composant_id')->nullable()
                ->constrained('composants')->nullOnDelete();
            $table->foreignId('regle_id')->nullable()
                ->constrained('regles')->nullOnDelete();
            $table->foreignId('incident_id')->nullable()
                ->constrained('incidents')->nullOnDelete();

            $table->timestamp('timestamp');
            $table->enum('event_type', array_column(TypeEvenement::cases(), 'value'));
            $table->enum('severity', array_column(Severite::cases(), 'value'));
            $table->enum('status', array_column(StatutEvenement::cases(), 'value'))
                ->default(StatutEvenement::NEW->value);
            $table->text('message');
            $table->string('log_level')->nullable();
            $table->string('empreinte', 64);
            $table->unsignedInteger('nb_occurrences')->default(1);
            $table->timestamp('premiere_occurrence');
            $table->timestamp('derniere_occurrence');
            $table->timestamps();

            $table->index('empreinte');
            $table->index('status');
            $table->index('incident_id');
            $table->index('timestamp');
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('evenements_normalises');
    }
};