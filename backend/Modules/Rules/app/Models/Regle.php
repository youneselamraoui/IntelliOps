<?php

namespace Modules\Rules\Models;

use Illuminate\Database\Eloquent\Model;
use Modules\Rules\Enums\TypeRegle;
use Modules\Shared\Enums\Severite;

class Regle extends Model
{
    protected $table = 'regles';

    protected $fillable = [
        'nom', 'type', 'condition', 'severite_resultat',
        'priorite', 'version', 'active',
    ];

    protected $casts = [
        'type' => TypeRegle::class,
        'severite_resultat' => Severite::class,
        'priorite' => 'integer',
        'version' => 'integer',
        'active' => 'boolean',
    ];
}