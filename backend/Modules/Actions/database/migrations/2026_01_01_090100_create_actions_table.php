<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;
use Modules\Actions\Enums\NiveauAction;
use Modules\Actions\Enums\StatutAction;
use Modules\Shared\Enums\Severite;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('actions', function (Blueprint $table) {
            $table->id();
            $table->foreignId('incident_id')->constrained('incidents')->cascadeOnDelete();
            $table->foreignId('critere_id')->nullable()->constrained('criteres')->nullOnDelete();

            $table->text('description');
            $table->string('type_action');
            $table->string('cible');
            $table->text('parametres')->nullable();
            $table->enum('niveau', array_column(NiveauAction::cases(), 'value'));
            $table->enum('risque', array_column(Severite::cases(), 'value'));
            $table->boolean('mode_simulation')->default(true);
            $table->enum('statut', array_column(StatutAction::cases(), 'value'))
                ->default(StatutAction::PROPOSEE->value);
            $table->text('resultat')->nullable();
            $table->timestamp('date_execution')->nullable();
            $table->timestamps();

            $table->index('incident_id');
            $table->index('statut');
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('actions');
    }
};