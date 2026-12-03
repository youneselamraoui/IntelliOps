<?php

namespace Modules\Events\Enums;

enum TypeEvenement: string
{
    case PIPELINE_FAILURE = 'PIPELINE_FAILURE';
    case VULNERABILITY = 'VULNERABILITY';
    case CODE_QUALITY = 'CODE_QUALITY';
    case CONTAINER_EVENT = 'CONTAINER_EVENT';
    case K8S_EVENT = 'K8S_EVENT';
    case METRIC_ALERT = 'METRIC_ALERT';
    case LOG = 'LOG';
}