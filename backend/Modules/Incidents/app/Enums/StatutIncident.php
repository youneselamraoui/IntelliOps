<?php

namespace Modules\Incidents\Enums;

enum StatutIncident: string
{
    case OUVERT = 'OUVERT';
    case EN_ANALYSE = 'EN_ANALYSE';
    case EN_COURS = 'EN_COURS';
    case RESOLU = 'RESOLU';
    case CLOS = 'CLOS';
    case FAUX_POSITIF = 'FAUX_POSITIF';
}