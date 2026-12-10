<?php

namespace Modules\Identity\Services;

use Firebase\JWT\JWK;
use Firebase\JWT\JWT;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;
use UnexpectedValueException;

class KeycloakTokenVerifier
{
    public function verifier(string $jeton): object
    {
        // 1. Construire l'adresse de base du realm
        $base = config('services.keycloak.url') . '/realms/' . config('services.keycloak.realm');

        // 2. Récupérer les clés publiques, en passant par le cache
        $jwks = Cache::remember('keycloak.jwks', 3600, function () use ($base) {
            return Http::get($base . '/protocol/openid-connect/certs')->throw()->json();
        });

        $cles = JWK::parseKeySet($jwks, 'RS256');

        // 3. Vérifier la signature et la date d'expiration
        $contenu = JWT::decode($jeton, $cles);

        // 4. Vérifier que le jeton vient du bon realm
        if ($contenu->iss !== $base) {
            throw new UnexpectedValueException('Realm du jeton incorrect.');
        }

        // 5. Vérifier que le jeton a été demandé par le bon client
        if ($contenu->azp !== config('services.keycloak.client_id')) {
            throw new UnexpectedValueException('Client du jeton incorrect.');
        }

        // 6. Tout est bon : renvoyer le contenu du jeton
        return $contenu;
    }
}