<?php

namespace Modules\Knowledge\Models;

use Illuminate\Database\Eloquent\Model;
use Modules\Knowledge\Enums\Fournisseur;

class LLM extends Model
{
    protected $table = 'llms';

    protected $fillable = [
        'nom_modele', 'version', 'fournisseur', 'endpoint',
        'temperature', 'seuil_confiance', 'actif',
    ];

    protected $casts = [
        'fournisseur' => Fournisseur::class,
        'temperature' => 'float',
        'seuil_confiance' => 'float',
        'actif' => 'boolean',
    ];
}