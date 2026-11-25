<?php

namespace Modules\Sources\Enums;

enum TypeSource: string
{
    case GITLAB = 'GITLAB';
    case JENKINS = 'JENKINS';
    case SONARQUBE = 'SONARQUBE';
    case TRIVY = 'TRIVY';
    case OWASP_ZAP = 'OWASP_ZAP';
    case DOCKER = 'DOCKER';
    case KUBERNETES = 'KUBERNETES';
    case PROMETHEUS = 'PROMETHEUS';
    case LOGS_LINUX = 'LOGS_LINUX';
}