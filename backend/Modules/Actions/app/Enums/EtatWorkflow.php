<?php

namespace Modules\Actions\Enums;

enum EtatWorkflow: string
{
    case EN_COURS = 'EN_COURS';
    case EN_PAUSE = 'EN_PAUSE';
    case TERMINE = 'TERMINE';
    case ERREUR = 'ERREUR';
}