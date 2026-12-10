<?php

namespace Modules\Identity\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Log;
use Modules\Identity\Services\KeycloakTokenService;
use Symfony\Component\HttpFoundation\Response;
use GuzzleHttp\Exception\RequestException;
use Throwable;

class AuthentifierSession
{
    public function __construct(
        private KeycloakTokenService $tokenService
    ) {}

    public function handle(
        Request $request,
        Closure $next
    ): Response {

        $guard = Auth::guard('identity');

        // 1. Vérifier l'authentification
        if (! $guard->check()) {
            return response()->json([
                'message' => 'Non authentifié.',
            ], 401);
        }

        $utilisateur = $guard->user();

        // 2. Vérifier que le compte est actif
        if (! $utilisateur->actif) {
            $this->fermerSession($request);

            return response()->json([
                'message' => 'Compte désactivé.',
            ], 403);
        }

        // 3. Vérifier la présence des tokens
        $tokens = $this->tokenService
            ->recuperer($request);

        if (empty($tokens['refresh_token'])) {
            $this->fermerSession($request);

            return response()->json([
                'message' => 'Session invalide.',
            ], 401);
        }

        // 4. Renouveler les tokens si nécessaire
        if ($this->tokenService->doitRenouveler($request)) {

            try {
                $this->tokenService->renouveler($request);

            } catch (RequestException $e) {

                $response = $e->getResponse();

                $body = $response
                    ? json_decode(
                        (string) $response->getBody(),
                        true
                    )
                    : [];

                if (($body['error'] ?? null) === 'invalid_grant') {
                    $this->fermerSession($request);

                    return response()->json([
                        'message' => 'Session expirée.',
                    ], 401);
                }

                Log::warning(
                    'Renouvellement Keycloak indisponible.'
                );

                return response()->json([
                    'message' => 'Service authentification indisponible.',
                ], 503);

            } catch (Throwable $e) {

                Log::warning(
                    'Echec du renouvellement Keycloak.',
                    ['type' => get_class($e)]
                );

                return response()->json([
                    'message' => 'Service authentification indisponible.',
                ], 503);
            }
        }

        // 5. Utiliser le guard Identity pour cette requête
        Auth::shouldUse('identity');

        // 6. Continuer vers le contrôleur
        return $next($request);
    }

    private function fermerSession(Request $request): void
    {
        $this->tokenService->supprimer($request);

        Auth::guard('identity')->logout();

        $request->session()->invalidate();

        $request->session()->regenerateToken();
    }
}
