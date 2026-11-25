<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;
use Modules\Knowledge\Enums\TypeDocument;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('documents_rag', function (Blueprint $table) {
            $table->id();
            $table->string('titre');
            $table->enum('type', array_column(TypeDocument::cases(), 'value'));
            $table->text('contenu');
            $table->string('source_url')->nullable();
            $table->string('version');
            $table->string('hash', 64);
            $table->timestamp('date_indexation')->nullable();
            $table->timestamps();

            $table->unique(['titre', 'version']);
            $table->index('hash');
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('documents_rag');
    }
};