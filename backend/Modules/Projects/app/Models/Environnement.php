<?php

namespace Modules\Projects\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Modules\Projects\Enums\TypeEnvironnement;

class Environnement extends Model
{
    protected $table = 'environnements';

    protected $fillable = ['projet_id', 'nom', 'cluster', 'namespace'];

    protected $casts = ['nom' => TypeEnvironnement::class];

    public function projet(): BelongsTo
    {
        return $this->belongsTo(Projet::class);
    }

    public function composants(): HasMany
    {
        return $this->hasMany(Composant::class);
    }

    public function estProduction(): bool
    {
        return $this->nom === TypeEnvironnement::PRODUCTION;
    }
}