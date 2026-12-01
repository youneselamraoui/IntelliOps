<?php

namespace Modules\Identity\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Log;
use Modules\Identity\Models\Utilisateur;
use Modules\Identity\Services\KeycloakTokenVerifier;
use Throwable;

class AuthentifierKeycloak
{
    public function __construct(private KeycloakTokenVerifier $verifier)
    {
    }

    public function handle(Request $request, Closure $next)
    {
        // 1. Lire le jeton dans l'en-tête "Authorization: Bearer ..."
        $jeton = $request->bearerToken();

        if (! $jeton) {
            return response()->json(['message' => 'Jeton manquant.'], 401);
        }

        // 2. Vérifier le jeton
        try {
            $contenu = $this->verifier->verifier($jeton);
        } catch (Throwable $e) {
            Log::warning('Jeton refusé : ' . $e->getMessage());

            return response()->json(['message' => 'Jeton invalide.'], 401);
        }

        // 3. Le jeton doit contenir un email (la colonne est obligatoire)
        if (empty($contenu->email)) {
            return response()->json(['message' => "Le jeton ne contient pas d'email."], 403);
        }

        // 4. Retrouver l'utilisateur grâce au sub, ou le créer
        $utilisateur = Utilisateur::firstOrCreate(
            ['keycloak_id' => $contenu->sub],
            [
                'nom' => $contenu->name ?? $contenu->preferred_username ?? $contenu->email,
                'email' => $contenu->email,
            ]
        );

        // 5. Refuser un compte désactivé
        if (! $utilisateur->actif) {
            return response()->json(['message' => 'Compte désactivé.'], 403);
        }

        // 6. Rendre l'utilisateur disponible avec $request->user()
        $request->setUserResolver(fn () => $utilisateur);

        // 7. Laisser passer la requête
        return $next($request);
    }
}