<?php

namespace Modules\Notifications\Enums;

enum StatutNotification: string
{
    case EN_ATTENTE = 'EN_ATTENTE';
    case ENVOYEE = 'ENVOYEE';
    case ECHEC = 'ECHEC';
}