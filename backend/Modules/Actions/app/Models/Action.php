<?php

namespace Modules\Actions\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Modules\Actions\Enums\NiveauAction;
use Modules\Actions\Enums\StatutAction;
use Modules\Incidents\Models\Incident;
use Modules\Shared\Enums\Severite;

class Action extends Model
{
    protected $table = 'actions';

    protected $fillable = [
        'incident_id', 'critere_id', 'description', 'type_action', 'cible',
        'parametres', 'niveau', 'risque', 'mode_simulation', 'statut',
        'resultat', 'date_execution',
    ];

    protected $casts = [
        'niveau' => NiveauAction::class,
        'risque' => Severite::class,
        'statut' => StatutAction::class,
        'mode_simulation' => 'boolean',
        'date_execution' => 'datetime',
    ];

    public function incident(): BelongsTo
    {
        return $this->belongsTo(Incident::class);
    }

    public function critere(): BelongsTo
    {
        return $this->belongsTo(Critere::class);
    }

    public function validations(): HasMany
    {
        return $this->hasMany(Validation::class);
    }

    public function estSensible(): bool
    {
        // Sans critère, on considère l'action sensible par prudence.
        return $this->critere?->exigeValidation($this) ?? true;
    }
}