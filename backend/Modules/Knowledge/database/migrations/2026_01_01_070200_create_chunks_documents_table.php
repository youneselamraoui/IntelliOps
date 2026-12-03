<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('chunks_documents', function (Blueprint $table) {
            $table->id();
            $table->foreignId('document_rag_id')->constrained('documents_rag')->cascadeOnDelete();
            $table->text('contenu');
            $table->unsignedInteger('ordre');
            // La colonne "embedding" (Vector) est ajoutée par une migration séparée (étape 6).
            $table->timestamps();

            $table->unique(['document_rag_id', 'ordre']);
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('chunks_documents');
    }
};