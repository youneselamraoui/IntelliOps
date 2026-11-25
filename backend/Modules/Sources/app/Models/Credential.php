<?php

namespace Modules\Sources\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Modules\Sources\Enums\TypeCredential;

class Credential extends Model
{
    protected $table = 'credentials';

    protected $fillable = [
        'source_id', 'type', 'secret_ref', 'date_creation', 'date_expiration', 'actif',
    ];

    protected $hidden = ['secret_ref'];

    protected $casts = [
        'type' => TypeCredential::class,
        'date_creation' => 'datetime',
        'date_expiration' => 'datetime',
        'actif' => 'boolean',
    ];

    public function source(): BelongsTo
    {
        return $this->belongsTo(Source::class);
    }

    public function estExpire(): bool
    {
        return $this->date_expiration !== null && $this->date_expiration->isPast();
    }
}