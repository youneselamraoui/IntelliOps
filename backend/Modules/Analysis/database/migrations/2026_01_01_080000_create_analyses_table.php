<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;
use Modules\Analysis\Enums\MethodeAnalyse;
use Modules\Shared\Enums\Severite;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('analyses', function (Blueprint $table) {
            $table->id();
            $table->foreignId('incident_id')->constrained('incidents')->cascadeOnDelete();
            $table->foreignId('regle_id')->nullable()->constrained('regles')->nullOnDelete();
            $table->foreignId('llm_id')->nullable()->constrained('llms')->nullOnDelete();

            $table->timestamp('date')->useCurrent();
            $table->enum('methode', array_column(MethodeAnalyse::cases(), 'value'));
            $table->text('cause_probable');
            $table->text('recommandation')->nullable();
            $table->enum('criticite', array_column(Severite::cases(), 'value'));
            $table->float('confiance')->nullable();
            $table->string('prompt_version')->nullable();
            $table->boolean('json_valide')->nullable();
            $table->unsignedInteger('duree_ms')->nullable();
            $table->timestamps();

            $table->index('incident_id');
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('analyses');
    }
};