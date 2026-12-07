<?php

namespace Modules\Knowledge\Enums;

enum TypeDocument: string
{
    case RUNBOOK = 'RUNBOOK';
    case FAQ = 'FAQ';
    case DOC = 'DOC';
    case INCIDENT_PASSE = 'INCIDENT_PASSE';
}