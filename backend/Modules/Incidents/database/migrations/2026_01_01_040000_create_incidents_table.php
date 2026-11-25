<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;
use Modules\Incidents\Enums\StatutIncident;
use Modules\Shared\Enums\Severite;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('incidents', function (Blueprint $table) {
            $table->id();
            $table->string('titre');
            $table->enum('criticite', array_column(Severite::cases(), 'value'));
            $table->enum('statut', array_column(StatutIncident::cases(), 'value'))
                ->default(StatutIncident::OUVERT->value);
            $table->timestamp('date_ouverture')->useCurrent();
            $table->timestamp('date_cloture')->nullable();
            $table->text('resume')->nullable();
            $table->foreignId('assigne_a')->nullable()
                ->constrained('utilisateurs')->nullOnDelete();
            $table->timestamps();

            $table->index('statut');
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('incidents');
    }
};