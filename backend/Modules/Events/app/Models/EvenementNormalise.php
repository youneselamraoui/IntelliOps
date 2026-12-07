<?php

namespace Modules\Events\Models;

use Illuminate\Database\Eloquent\Casts\Attribute;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Modules\Events\Enums\StatutEvenement;
use Modules\Events\Enums\TypeEvenement;
use Modules\Incidents\Models\Incident;
use Modules\Projects\Models\Composant;
use Modules\Rules\Models\Regle;
use Modules\Shared\Enums\Severite;
use Modules\Sources\Models\DonneesCollectees;

class EvenementNormalise extends Model
{
    protected $table = 'evenements_normalises';

    protected $fillable = [
        'reference', 'donnees_collectees_id', 'composant_id', 'regle_id', 'incident_id',
        'timestamp', 'event_type', 'severity', 'status', 'message', 'log_level',
        'empreinte', 'nb_occurrences', 'premiere_occurrence', 'derniere_occurrence',
    ];

    protected $casts = [
        'timestamp' => 'datetime',
        'event_type' => TypeEvenement::class,
        'severity' => Severite::class,
        'status' => StatutEvenement::class,
        'nb_occurrences' => 'integer',
        'premiere_occurrence' => 'datetime',
        'derniere_occurrence' => 'datetime',
    ];

    public function donneesCollectees(): BelongsTo
    {
        return $this->belongsTo(DonneesCollectees::class);
    }

    public function composant(): BelongsTo
    {
        return $this->belongsTo(Composant::class);
    }

    public function regle(): BelongsTo
    {
        return $this->belongsTo(Regle::class);
    }

    public function incident(): BelongsTo
    {
        return $this->belongsTo(Incident::class);
    }

    // Attributs dérivés (non stockés)
    protected function source(): Attribute
    {
        return Attribute::get(fn () => $this->donneesCollectees?->source?->type);
    }

    protected function component(): Attribute
    {
        return Attribute::get(fn () => $this->composant?->nom);
    }

    protected function environment(): Attribute
    {
        return Attribute::get(fn () => $this->composant?->environnement?->nom);
    }

    public function estDoublon(): bool
    {
        return static::where('empreinte', $this->empreinte)
            ->where('id', '!=', $this->id)
            ->exists();
    }
}