<?php

namespace Modules\Actions\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Modules\Actions\Enums\EtatWorkflow;

class ExecutionWorkflow extends Model
{
    protected $table = 'execution_workflows';

    protected $fillable = [
        'thread_id', 'validation_id', 'etat', 'erreur', 'date_debut', 'date_fin',
    ];

    protected $casts = [
        'etat' => EtatWorkflow::class,
        'date_debut' => 'datetime',
        'date_fin' => 'datetime',
    ];

    public function validation(): BelongsTo
    {
        return $this->belongsTo(Validation::class);
    }
}