<?php

namespace Modules\Sources\Enums;

enum StatutCollecte: string
{
    case EN_COURS = 'EN_COURS';
    case TERMINEE = 'TERMINEE';
    case PARTIELLE = 'PARTIELLE';
    case ECHEC = 'ECHEC';
}