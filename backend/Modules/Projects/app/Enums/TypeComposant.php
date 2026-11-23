<?php

namespace Modules\Projects\Enums;

enum TypeComposant: string
{
    case BACKEND = 'BACKEND';
    case FRONTEND = 'FRONTEND';
    case BASE_DONNEES = 'BASE_DONNEES';
    case PIPELINE = 'PIPELINE';
    case CONTENEUR = 'CONTENEUR';
    case AUTRE = 'AUTRE';
}