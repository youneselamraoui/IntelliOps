<?php

namespace Modules\Projects\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Modules\Projects\Enums\EtatComposant;
use Modules\Projects\Enums\TypeComposant;

class Composant extends Model
{
    protected $table = 'composants';

    protected $fillable = ['environnement_id', 'nom', 'type', 'etat', 'derniere_maj'];

    protected $casts = [
        'type' => TypeComposant::class,
        'etat' => EtatComposant::class,
        'derniere_maj' => 'datetime',
    ];

    public function environnement(): BelongsTo
    {
        return $this->belongsTo(Environnement::class);
    }

    public function mettreAJourEtat(EtatComposant $etat): void
    {
        $this->update(['etat' => $etat, 'derniere_maj' => now()]);
    }

    public function estDisponible(): bool
    {
        return $this->etat === EtatComposant::UP;
    }
}