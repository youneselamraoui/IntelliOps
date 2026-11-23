<?php

namespace Modules\Projects\Enums;

enum EtatComposant: string
{
    case UP = 'UP';
    case DEGRADE = 'DEGRADE';
    case DOWN = 'DOWN';
    case INCONNU = 'INCONNU';
}