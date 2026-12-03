<?php

namespace Modules\Analysis\Models;

use Illuminate\Database\Eloquent\Relations\Pivot;

class ExtraitRAG extends Pivot
{
    protected $table = 'extraits_rag';

    public $incrementing = false;

    public $timestamps = false;

    protected $casts = [
        'score' => 'float',
        'rang' => 'integer',
    ];
}