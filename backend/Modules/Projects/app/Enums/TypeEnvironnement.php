<?php

namespace Modules\Projects\Enums;

enum TypeEnvironnement: string
{
    case DEV = 'DEV';
    case TEST = 'TEST';
    case PRODUCTION = 'PRODUCTION';
}