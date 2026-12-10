
<?php

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Route;

Route::middleware('keycloak')->prefix('v1')->group(function () {
    Route::get('/moi', function (Request $request) {
        $utilisateur = $request->user();

        return response()->json([
            'id' => $utilisateur->id,
            'nom' => $utilisateur->nom,
            'email' => $utilisateur->email,
            'keycloak_id' => $utilisateur->keycloak_id,
            'actif' => $utilisateur->actif,
        ]);
    });
});
