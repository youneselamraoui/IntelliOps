<?php

namespace Modules\Projects\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsToMany;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Modules\Identity\Models\Utilisateur;

class Projet extends Model
{
    protected $table = 'projets';

    protected $fillable = ['nom', 'url_depot', 'description', 'application'];

    public function environnements(): HasMany
    {
        return $this->hasMany(Environnement::class);
    }

    public function membres(): BelongsToMany
    {
        return $this->belongsToMany(Utilisateur::class, 'membres_projet', 'projet_id', 'utilisateur_id')
            ->using(MembreProjet::class)
            ->withPivot('role', 'peut_approuver')
            ->withTimestamps();
    }
}