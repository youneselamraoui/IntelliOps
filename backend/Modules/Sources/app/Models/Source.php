<?php

namespace Modules\Sources\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Modules\Projects\Models\Projet;
use Modules\Sources\Enums\ModeCollecte;
use Modules\Sources\Enums\TypeSource;

class Source extends Model
{
    protected $table = 'sources';

    protected $fillable = [
        'projet_id', 'nom', 'type', 'mode', 'url',
        'intervalle_polling_s', 'actif', 'derniere_collecte',
    ];

    protected $casts = [
        'type' => TypeSource::class,
        'mode' => ModeCollecte::class,
        'actif' => 'boolean',
        'derniere_collecte' => 'datetime',
    ];

    public function projet(): BelongsTo
    {
        return $this->belongsTo(Projet::class);
    }

    public function credentials(): HasMany
    {
        return $this->hasMany(Credential::class);
    }

    public function donneesCollectees(): HasMany
    {
        return $this->hasMany(DonneesCollectees::class);
    }
}