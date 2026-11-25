<?php

namespace Modules\Actions\Enums;

enum Decision: string
{
    case EN_ATTENTE = 'EN_ATTENTE';
    case APPROUVE = 'APPROUVE';
    case REFUSE = 'REFUSE';
    case EXPIRE = 'EXPIRE';
}
