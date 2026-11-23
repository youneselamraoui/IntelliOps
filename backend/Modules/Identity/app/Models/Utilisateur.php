<?php

namespace Modules\Identity\Models;

use Illuminate\Database\Eloquent\Model;

class Utilisateur extends Model
{
    protected $table = 'utilisateurs';

    protected $fillable = [
        'keycloak_id',
        'nom',
        'email',
        'admin_global',
        'actif',
        'derniere_connexion',
    ];

    protected $casts = [
        'admin_global' => 'boolean',
        'actif' => 'boolean',
        'derniere_connexion' => 'datetime',
    ];
}