<?php

namespace Modules\Identity\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Symfony\Component\HttpFoundation\Response;

class AdministrateurGlobal
{
    public function handle(
        Request $request,
        Closure $next
    ): Response {

        $utilisateur = Auth::guard('identity')->user();

        if (! $utilisateur) {
            return response()->json([
                'message' => 'Non authentifié.',
            ], 401);
        }

        if (! $utilisateur->estAdminGlobal()) {
            return response()->json([
                'message' => 'Accès réservé aux administrateurs.',
            ], 403);
        }

        return $next($request);
    }
}
