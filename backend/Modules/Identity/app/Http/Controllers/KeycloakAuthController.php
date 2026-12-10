<?php

namespace Modules\Identity\Http\Controllers;

use App\Http\Controllers\Controller;
use Illuminate\Http\Request;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\JsonResponse;
use Illuminate\Support\Facades\Auth;
use Modules\Identity\Services\KeycloakService;
use Modules\Identity\Services\UtilisateurService;
use Modules\Identity\Services\KeycloakTokenService;

class KeycloakAuthController extends Controller
{
    public function __construct(
        private KeycloakService $keycloakService,
        private UtilisateurService $utilisateurService,
        private KeycloakTokenService $tokenService
    ) {}

    public function redirect(Request $request): RedirectResponse
    {
        return $this->keycloakService->redirect(
            $request->boolean('force')
        );
    }
    public function callback(Request $request): JsonResponse
    {
        // 1. Récupérer l'identité Keycloak
        $keycloakUser = $this->keycloakService->getUser();

        // 2. Synchroniser avec PostgreSQL
        $utilisateur = $this->utilisateurService
            ->synchroniser($keycloakUser);

        // 3. Stocker les tokens côté serveur
        $this->tokenService->stocker(
            $request,
            $keycloakUser
        );

        // 4. Authentifier l'utilisateur dans Laravel
        Auth::guard('identity')->login($utilisateur, false);

        // 5. Régénérer la session
        $request->session()->regenerate();

        $keycloakUser = $this->keycloakService->getUser();
        

        // 6. Retourner uniquement les informations utilisateur
        return response()->json([
            'message' => 'Authentification réussie',
            'utilisateur' => [
                'id' => $utilisateur->id,
                'keycloak_id' => $utilisateur->keycloak_id,
                'nom' => $utilisateur->nom,
                'email' => $utilisateur->email,
                'admin_global' => $utilisateur->admin_global,
                'actif' => $utilisateur->actif,
            ],
        ]);
    }

    public function moi(): JsonResponse
    {
        $utilisateur = Auth::guard('identity')->user();

        if (! $utilisateur) {
            return response()->json([
                'message' => 'Non authentifié.',
            ], 401);
        }

        if (! $utilisateur->actif) {
            return response()->json([
                'message' => 'Compte désactivé.',
            ], 403);
        }

        return response()->json([
            'id' => $utilisateur->id,
            'keycloak_id' => $utilisateur->keycloak_id,
            'nom' => $utilisateur->nom,
            'email' => $utilisateur->email,
            'admin_global' => $utilisateur->admin_global,
            'actif' => $utilisateur->actif,
        ]);
    }

    public function statutTokens(Request $request): JsonResponse
    {
        if (! app()->environment('local')) {
            abort(404);
        }

        $utilisateur = Auth::guard('identity')->user();

        if (! $utilisateur) {
            abort(401);
        }

        if (! $utilisateur->actif) {
            abort(403);
        }

        $tokens = $this->tokenService->recuperer($request);

        return response()->json([
            'access_token_present' =>
                ! empty($tokens['access_token']),

            'refresh_token_present' =>
                ! empty($tokens['refresh_token']),

            'id_token_present' =>
                ! empty($tokens['id_token']),

            'expires_at' =>
                $tokens['expires_at'] ?? null,

            'access_token_expire' =>
                $this->tokenService->estExpire($request),
        ]);
    }

    public function logout(Request $request): RedirectResponse {
    // 1. Récupérer l'ID Token avant de supprimer la session
    $tokens = $this->tokenService->recuperer($request);

    $idToken = $tokens['id_token'] ?? null;

    // 2. Supprimer les tokens
    $this->tokenService->supprimer($request);

    // 3. Déconnecter l'utilisateur Laravel
    Auth::guard('identity')->logout();

    // 4. Invalider la session
    $request->session()->invalidate();

    // 5. Régénérer le token CSRF
    $request->session()->regenerateToken();

    // 6. Rediriger vers Keycloak
    return $this->keycloakService->logout($idToken);
}

public function logoutCallback(
    Request $request
): JsonResponse {

    if (! $this->keycloakService->validerLogout($request)) {
        return response()->json([
            'message' => 'State de déconnexion invalide.',
        ], 400);
    }

    $request->session()->invalidate();

    $request->session()->regenerateToken();

    return response()->json([
        'message' => 'Déconnexion réussie.',
    ]);
}


}
