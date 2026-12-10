<?php

use Illuminate\Foundation\Application;
use Illuminate\Foundation\Configuration\Exceptions;
use Illuminate\Foundation\Configuration\Middleware;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(
        web: __DIR__.'/../routes/web.php',
        api: __DIR__.'/../routes/api.php',
        commands: __DIR__.'/../routes/console.php',
        health: '/up',
    )
    ->withMiddleware(function (Middleware $middleware): void {
$middleware->alias([
    'keycloak' =>
        \Modules\Identity\Http\Middleware\AuthentifierKeycloak::class,

    'identity.session' =>
        \Modules\Identity\Http\Middleware\AuthentifierSession::class,

    'identity.admin' =>
        \Modules\Identity\Http\Middleware\AdministrateurGlobal::class,
]);
})
    ->withExceptions(function (Exceptions $exceptions): void {
        //
    })->create();
