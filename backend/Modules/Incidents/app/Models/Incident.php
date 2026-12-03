<?php

namespace Modules\Incidents\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Modules\Identity\Models\Utilisateur;
use Modules\Incidents\Enums\StatutIncident;
use Modules\Shared\Enums\Severite;

class Incident extends Model
{
    protected $table = 'incidents';

    protected $fillable = [
        'titre', 'criticite', 'statut', 'date_ouverture',
        'date_cloture', 'resume', 'assigne_a',
    ];

    protected $casts = [
        'criticite' => Severite::class,
        'statut' => StatutIncident::class,
        'date_ouverture' => 'datetime',
        'date_cloture' => 'datetime',
    ];

    public function assigneA(): BelongsTo
    {
        return $this->belongsTo(Utilisateur::class, 'assigne_a');
    }

    public function changerStatut(StatutIncident $statut): void
    {
        $this->statut = $statut;

        if ($statut === StatutIncident::CLOS) {
            $this->date_cloture = now();
        }

        $this->save();
    }
}