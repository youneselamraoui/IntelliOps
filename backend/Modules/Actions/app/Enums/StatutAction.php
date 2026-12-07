<?php

namespace Modules\Actions\Enums;

enum StatutAction: string
{
    case PROPOSEE = 'PROPOSEE';
    case EN_ATTENTE = 'EN_ATTENTE';
    case APPROUVEE = 'APPROUVEE';
    case REFUSEE = 'REFUSEE';
    case EXECUTEE = 'EXECUTEE';
    case ECHEC = 'ECHEC';
    case EXPIREE = 'EXPIREE';
}