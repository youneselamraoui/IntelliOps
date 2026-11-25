<?php

namespace Modules\Actions\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Modules\Actions\Enums\Decision;
use Modules\Identity\Models\Utilisateur;

class Validation extends Model
{
    protected $table = 'validations';

    protected $fillable = [
        'action_id', 'utilisateur_id', 'decision',
        'date_demande', 'date_expiration', 'date_decision', 'commentaire',
    ];

    protected $casts = [
        'decision' => Decision::class,
        'date_demande' => 'datetime',
        'date_expiration' => 'datetime',
        'date_decision' => 'datetime',
    ];

    public function action(): BelongsTo
    {
        return $this->belongsTo(Action::class);
    }

    public function decideur(): BelongsTo
    {
        return $this->belongsTo(Utilisateur::class, 'utilisateur_id');
    }
}