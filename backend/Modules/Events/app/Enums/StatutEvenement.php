<?php

namespace Modules\Events\Enums;

enum StatutEvenement: string
{
    case NEW = 'NEW';
    case ANALYZED = 'ANALYZED';
    case NOTIFIED = 'NOTIFIED';
    case IGNORED = 'IGNORED';
    case DUPLICATE = 'DUPLICATE';
}