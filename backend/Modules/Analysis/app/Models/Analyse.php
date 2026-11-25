<?php

namespace Modules\Analysis\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Relations\BelongsToMany;
use Modules\Analysis\Enums\MethodeAnalyse;
use Modules\Incidents\Models\Incident;
use Modules\Knowledge\Models\ChunkDocument;
use Modules\Knowledge\Models\LLM;
use Modules\Rules\Models\Regle;
use Modules\Shared\Enums\Severite;

class Analyse extends Model
{
    protected $table = 'analyses';

    protected $fillable = [
        'incident_id', 'regle_id', 'llm_id', 'date', 'methode',
        'cause_probable', 'recommandation', 'criticite', 'confiance',
        'prompt_version', 'json_valide', 'duree_ms',
    ];

    protected $casts = [
        'date' => 'datetime',
        'methode' => MethodeAnalyse::class,
        'criticite' => Severite::class,
        'confiance' => 'float',
        'json_valide' => 'boolean',
        'duree_ms' => 'integer',
    ];

    public function incident(): BelongsTo
    {
        return $this->belongsTo(Incident::class);
    }

    public function regle(): BelongsTo
    {
        return $this->belongsTo(Regle::class);
    }

    public function llm(): BelongsTo
    {
        return $this->belongsTo(LLM::class, 'llm_id');
    }

    public function chunks(): BelongsToMany
    {
        return $this->belongsToMany(
            ChunkDocument::class, 'extraits_rag', 'analyse_id', 'chunk_document_id'
        )
            ->using(ExtraitRAG::class)
            ->withPivot('score', 'rang')
            ->orderByPivot('rang');
    }

    public function estFiable(float $seuil): bool
    {
        return $this->confiance !== null && $this->confiance >= $seuil;
    }
}