<?php

namespace Modules\Knowledge\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;

class ChunkDocument extends Model
{
    protected $table = 'chunks_documents';

    protected $fillable = ['document_rag_id', 'contenu', 'ordre'];

    protected $casts = ['ordre' => 'integer'];

    public function document(): BelongsTo
    {
        return $this->belongsTo(DocumentRAG::class, 'document_rag_id');
    }
}