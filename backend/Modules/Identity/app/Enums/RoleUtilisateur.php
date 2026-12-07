<?php

namespace Modules\Identity\Enums;

enum RoleUtilisateur: string
{
    case ADMIN = 'ADMIN';
    case DEVOPS = 'DEVOPS';
    case SECURITE = 'SECURITE';
    case DEVELOPPEUR = 'DEVELOPPEUR';
    case OBSERVATEUR = 'OBSERVATEUR';
}