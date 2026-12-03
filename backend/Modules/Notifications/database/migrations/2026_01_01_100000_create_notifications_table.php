<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Modules\Notifications\Enums\Canal;
use Modules\Notifications\Enums\StatutNotification;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('notifications', function (Blueprint $table) {
            $table->id();
            $table->foreignId('incident_id')->constrained('incidents')->cascadeOnDelete();
            $table->foreignId('action_id')->nullable()->constrained('actions')->nullOnDelete();
            $table->foreignId('validation_id')->nullable()->constrained('validations')->nullOnDelete();
            $table->foreignId('utilisateur_id')->nullable()->constrained('utilisateurs')->nullOnDelete();

            $table->enum('canal', array_column(Canal::cases(), 'value'));
            $table->string('sujet');
            $table->text('message');
            $table->timestamp('date_envoi')->nullable();
            $table->enum('statut', array_column(StatutNotification::cases(), 'value'))
                ->default(StatutNotification::EN_ATTENTE->value);
            $table->unsignedInteger('tentatives')->default(0);
            $table->text('erreur')->nullable();
            $table->string('destinataire_externe')->nullable();
            $table->timestamps();

            $table->index('incident_id');
            $table->index('statut');
        });

        // Contrainte {XOR} : une notification est déclenchée par une action OU une validation, pas les deux.
        DB::statement(
            'ALTER TABLE notifications ADD CONSTRAINT notifications_un_seul_declencheur '
            . 'CHECK (action_id IS NULL OR validation_id IS NULL)'
        );
    }

    public function down(): void
    {
        Schema::dropIfExists('notifications');
    }
};