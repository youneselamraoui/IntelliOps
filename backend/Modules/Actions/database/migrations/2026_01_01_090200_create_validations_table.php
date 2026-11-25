<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;
use Modules\Actions\Enums\Decision;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('validations', function (Blueprint $table) {
            $table->id();
            $table->foreignId('action_id')->constrained('actions')->cascadeOnDelete();
            $table->foreignId('utilisateur_id')->nullable()
                ->constrained('utilisateurs')->nullOnDelete();

            $table->enum('decision', array_column(Decision::cases(), 'value'))
                ->default(Decision::EN_ATTENTE->value);
            $table->timestamp('date_demande')->useCurrent();
            $table->timestamp('date_expiration');
            $table->timestamp('date_decision')->nullable();
            $table->text('commentaire')->nullable();
            $table->timestamps();

            $table->index('action_id');
            $table->index(['decision', 'date_expiration']);
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('validations');
    }
};