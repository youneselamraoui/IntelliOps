<?php

namespace Modules\Sources\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Modules\Sources\Enums\StatutCollecte;

class DonneesCollectees extends Model
{
    protected $table = 'donnees_collectees';

    protected $fillable = [
        'source_id', 'date_debut', 'date_fin', 'statut', 'nb_evenements',
        'checkpoint', 'contenu_masque', 'hash', 'date_purge',
    ];

    protected $casts = [
        'statut' => StatutCollecte::class,
        'date_debut' => 'datetime',
        'date_fin' => 'datetime',
        'date_purge' => 'datetime',
        'nb_evenements' => 'integer',
    ];

    public function source(): BelongsTo
    {
        return $this->belongsTo(Source::class);
    }
}