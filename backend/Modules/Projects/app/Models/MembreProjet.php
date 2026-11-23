<?php

namespace Modules\Projects\Models;

use Illuminate\Database\Eloquent\Relations\Pivot;
use Modules\Identity\Enums\RoleUtilisateur;

class MembreProjet extends Pivot
{
    protected $table = 'membres_projet';

    public $incrementing = false;

    protected $casts = [
        'role' => RoleUtilisateur::class,
        'peut_approuver' => 'boolean',
    ];
}