<?php

namespace Modules\Actions\Models;

use Illuminate\Database\Eloquent\Model;
use Modules\Identity\Enums\RoleUtilisateur;
use Modules\Shared\Enums\Severite;

class Critere extends Model
{
    protected $table = 'criteres';

    protected $fillable = [
        'type_action', 'risque_min', 'validation_requise', 'role_approbateur',
    ];

    protected $casts = [
        'risque_min' => Severite::class,
        'validation_requise' => 'boolean',
        'role_approbateur' => RoleUtilisateur::class,
    ];

    public function exigeValidation(Action $action): bool
    {
        return $this->validation_requise
            && $action->risque->rang() >= $this->risque_min->rang();
    }
}