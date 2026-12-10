<?php

namespace Modules\Identity\Services;

use Illuminate\Http\Request;
use SocialiteProviders\Manager\OAuth2\User;
use RuntimeException;

class KeycloakTokenService
{
    private const SESSION_KEY = 'keycloak_tokens';

    private const MARGE_EXPIRATION = 30;

    public function __construct(
        private KeycloakService $keycloakService
    ) {}

    public function stocker(
        Request $request,
        User $keycloakUser
    ): void {
        $response = $keycloakUser->accessTokenResponseBody;

        $accessToken = $keycloakUser->token;
        $refreshToken = $keycloakUser->refreshToken;
        $idToken = $response['id_token'] ?? null;
        $expiresIn = (int) $keycloakUser->expiresIn;

        if (
            empty($accessToken) ||
            empty($refreshToken) ||
            empty($idToken) ||
            $expiresIn <= 0
        ) {
            abort(502, 'Réponse Keycloak incomplète.');
        }

        $request->session()->put(self::SESSION_KEY, [
            'access_token' => $accessToken,
            'refresh_token' => $refreshToken,
            'id_token' => $idToken,
            'expires_at' => now()->timestamp + $expiresIn,
        ]);
    }

    public function recuperer(Request $request): ?array
    {
        return $request->session()->get(self::SESSION_KEY);
    }

    public function estExpire(Request $request): bool
    {
        $tokens = $this->recuperer($request);

        if (! $tokens) {
            return true;
        }

        return now()->timestamp >= $tokens['expires_at'];
    }

    public function doitRenouveler(Request $request): bool
    {
        $tokens = $this->recuperer($request);

        if (! $tokens) {
            return true;
        }

        return now()->timestamp + self::MARGE_EXPIRATION
            >= $tokens['expires_at'];
    }

    public function renouveler(Request $request): array
    {
        $anciensTokens = $this->recuperer($request);

        if (empty($anciensTokens['refresh_token'])) {
            throw new RuntimeException(
                'Refresh Token introuvable.'
            );
        }

        $response = $this->keycloakService
            ->renouvelerTokens(
                $anciensTokens['refresh_token']
            );

        if (
            isset($response['error']) ||
            empty($response['access_token']) ||
            (int) ($response['expires_in'] ?? 0) <= 0
        ) {
            throw new RuntimeException(
                'Réponse de renouvellement invalide.'
            );
        }

        $nouveauxTokens = [
            'access_token' => $response['access_token'],

            'refresh_token' => $response['refresh_token']
                ?? $anciensTokens['refresh_token'],

            'id_token' => $anciensTokens['id_token'],

            'expires_at' => now()->timestamp
                + (int) $response['expires_in'],
        ];

        $request->session()->put(
            self::SESSION_KEY,
            $nouveauxTokens
        );

        return $nouveauxTokens;
    }

    public function supprimer(Request $request): void
    {
        $request->session()->forget(self::SESSION_KEY);
    }
}
