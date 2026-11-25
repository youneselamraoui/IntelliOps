<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;
use Modules\Actions\Enums\EtatWorkflow;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('execution_workflows', function (Blueprint $table) {
            $table->id();
            $table->string('thread_id')->unique();
            $table->foreignId('validation_id')->nullable()
                ->constrained('validations')->nullOnDelete();
            $table->enum('etat', array_column(EtatWorkflow::cases(), 'value'))
                ->default(EtatWorkflow::EN_COURS->value);
            $table->text('erreur')->nullable();
            $table->timestamp('date_debut')->useCurrent();
            $table->timestamp('date_fin')->nullable();
            $table->timestamps();
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('execution_workflows');
    }
};