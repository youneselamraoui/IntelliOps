<?php

namespace Modules\Knowledge\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Modules\Knowledge\Enums\TypeDocument;

class DocumentRAG extends Model
{
    protected $table = 'documents_rag';

    protected $fillable = [
        'titre', 'type', 'contenu', 'source_url',
        'version', 'hash', 'date_indexation',
    ];

    protected $casts = [
        'type' => TypeDocument::class,
        'date_indexation' => 'datetime',
    ];

    public function chunks(): HasMany
    {
        return $this->hasMany(ChunkDocument::class, 'document_rag_id');
    }
}