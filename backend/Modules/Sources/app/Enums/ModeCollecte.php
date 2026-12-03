<?php

namespace Modules\Sources\Enums;

enum ModeCollecte: string
{
    case PUSH = 'PUSH';
    case PULL = 'PULL';
    case STREAM = 'STREAM';
    case RAPPORT = 'RAPPORT';
}