<?php

namespace Modules\Notifications\Enums;

enum Canal: string
{
    case DASHBOARD = 'DASHBOARD';
    case EMAIL = 'EMAIL';
    case TEAMS = 'TEAMS';
    case SLACK = 'SLACK';
}