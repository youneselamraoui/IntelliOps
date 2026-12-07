<?php

namespace Modules\Sources\Enums;

enum TypeCredential: string
{
    case TOKEN = 'TOKEN';
    case HMAC_SECRET = 'HMAC_SECRET';
    case API_KEY = 'API_KEY';
}