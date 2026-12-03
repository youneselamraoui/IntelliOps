<?php

namespace Modules\Notifications\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Modules\Actions\Models\Action;
use Modules\Actions\Models\Validation;
use Modules\Identity\Models\Utilisateur;
use Modules\Incidents\Models\Incident;
use Modules\Notifications\Enums\Canal;
use Modules\Notifications\Enums\StatutNotification;

class Notification extends Model
{
    protected $table = 'notifications';

    protected $fillable = [
        'incident_id', 'action_id', 'validation_id', 'utilisateur_id',
        'canal', 'sujet', 'message', 'date_envoi', 'statut',
        'tentatives', 'erreur', 'destinataire_externe',
    ];

    protected $casts = [
        'canal' => Canal::class,
        'statut' => StatutNotification::class,
        'date_envoi' => 'datetime',
        'tentatives' => 'integer',
    ];

    public function incident(): BelongsTo
    {
        return $this->belongsTo(Incident::class);
    }

    public function action(): BelongsTo
    {
        return $this->belongsTo(Action::class);
    }

    public function validation(): BelongsTo
    {
        return $this->belongsTo(Validation::class);
    }

    public function destinataire(): BelongsTo
    {
        return $this->belongsTo(Utilisateur::class, 'utilisateur_id');
    }
}