<?php

use Illuminate\Support\Facades\Route;
use Modules\Identity\Http\Controllers\IdentityController;
use Modules\Identity\Http\Controllers\KeycloakAuthController;

Route::prefix('auth/keycloak')
    ->name('keycloak.')
    ->group(function () {

        Route::get('/redirect', [
            KeycloakAuthController::class,
            'redirect'
        ])->name('redirect');

        Route::get('/callback', [
            KeycloakAuthController::class,
            'callback'
        ])->name('callback');
    });

Route::get('/auth/moi', [
    KeycloakAuthController::class,
    'moi'
])
    ->middleware('identity.session')
    ->block(30, 30)
    ->name('identity.moi');

Route::middleware(['auth', 'verified'])->group(function () {
    Route::resource('identities', IdentityController::class)
        ->names('identity');
});

Route::get('/auth/tokens/status', [
    KeycloakAuthController::class,
    'statutTokens'
])->name('identity.tokens.status');

Route::post('/auth/logout', [
    KeycloakAuthController::class,
    'logout'
])
    ->block(30, 30)
    ->name('identity.logout');

Route::get('/auth/keycloak/logout/callback', [
    KeycloakAuthController::class,
    'logoutCallback'
])
    ->block(30, 30)
    ->name('keycloak.logout.callback');



    if (app()->environment('local')) {
    Route::get('/auth/test-logout', function () {
        return view('identity::test-logout');
    })
        ->middleware('identity.session')
        ->block(30, 30);
}

if (app()->environment('local')) {
    Route::get('/auth/admin/test', function () {
        return response()->json([
            'message' => 'Bienvenue administrateur.',
        ]);
    })
        ->middleware([
            'identity.session',
            'identity.admin',
        ])
        ->block(30, 30);
}