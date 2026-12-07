<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('extraits_rag', function (Blueprint $table) {
            $table->foreignId('analyse_id')->constrained('analyses')->cascadeOnDelete();
            $table->foreignId('chunk_document_id')->constrained('chunks_documents')->cascadeOnDelete();
            $table->float('score');
            $table->unsignedInteger('rang');

            $table->primary(['analyse_id', 'chunk_document_id']);
            $table->unique(['analyse_id', 'rang']);
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('extraits_rag');
    }
};