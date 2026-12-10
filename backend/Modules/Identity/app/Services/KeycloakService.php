<?php

namespace Modules\Identity\Services;

use Illuminate\Http\Request;
use Illuminate\Http\RedirectResponse;
use Laravel\Socialite\Facades\Socialite;
use SocialiteProviders\Manager\OAuth2\User;

class KeycloakService
{
    public function redirect(bool $forcerConnexion = false): RedirectResponse
    {
        $driver = Socialite::driver('oidc_keycloak');

        if ($forcerConnexion) {
            $driver->with([
                'prompt' => 'login',
            ]);
        }

        return $driver->redirect();
    }

    public function getUser(): User
    {
        return Socialite::driver('oidc_keycloak')
            ->user();
    }

    public function renouvelerTokens(
        string $refreshToken
    ): array {
        return Socialite::driver('oidc_keycloak')
            ->refreshToken($refreshToken);
    }

    public function logout(
        ?string $idToken
    ): RedirectResponse {
        return Socialite::driver('oidc_keycloak')
            ->logout(
                $idToken,
                config(
                    'oidc.connections.keycloak.post_logout_redirect_uri'
                )
            );
    }

    public function validerLogout(
        Request $request
    ): bool {
        return Socialite::driver('oidc_keycloak')
            ->validateLogoutState($request);
    }
}
