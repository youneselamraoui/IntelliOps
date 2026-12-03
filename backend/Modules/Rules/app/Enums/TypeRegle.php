<?php

namespace Modules\Rules\Enums;

enum TypeRegle: string
{
    case FILTRAGE = 'FILTRAGE';
    case CLASSIFICATION = 'CLASSIFICATION';
    case CORRELATION = 'CORRELATION';
}