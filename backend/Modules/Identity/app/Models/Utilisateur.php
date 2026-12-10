<?php

namespace Modules\Identity\Models;

use Illuminate\Foundation\Auth\User as Authenticatable;

class Utilisateur extends Authenticatable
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

    public function estAdminGlobal(): bool
{
    return $this->actif && $this->admin_global;
}

public function estActif(): bool
{
    return $this->actif;
}
}
