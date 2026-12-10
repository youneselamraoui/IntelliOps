<?php

namespace Modules\Identity\Services;

use Modules\Identity\Models\Utilisateur;
use Laravel\Socialite\Contracts\User;
use Illuminate\Support\Str;

class UtilisateurService
{
    public function synchroniser(User $keycloakUser): Utilisateur
    {
        $keycloakId = $keycloakUser->getId();
        $email = $keycloakUser->getEmail();

        if (! Str::isUuid($keycloakId)) {
            abort(403, 'Identifiant Keycloak invalide.');
        }

        if (! filter_var($email, FILTER_VALIDATE_EMAIL)) {
            abort(403, 'Adresse email invalide.');
        }

        // Récupérer les rôles globaux Keycloak
        $roles = $keycloakUser->getRaw()['roles_globaux'] ?? [];

        if (! is_array($roles)) {
            abort(403, 'Format des rôles invalide.');
        }

        // Déterminer si l'utilisateur est administrateur
        $estAdmin = in_array('ADMIN', $roles, true);

        $utilisateur = Utilisateur::firstOrNew([
            'keycloak_id' => $keycloakId,
        ]);

        if ($utilisateur->exists && ! $utilisateur->actif) {
            abort(403, 'Compte désactivé.');
        }

        $emailExiste = Utilisateur::where('email', $email)
            ->where('keycloak_id', '!=', $keycloakId)
            ->exists();

        if ($emailExiste) {
            abort(409, 'Adresse email déjà associée à un autre compte.');
        }

        $utilisateur->nom = $keycloakUser->getName()
            ?: $keycloakUser->getNickname()
            ?: $email;

        $utilisateur->email = $email;

        // Synchroniser le privilège global
        $utilisateur->admin_global = $estAdmin;

        if (! $utilisateur->exists) {
            $utilisateur->actif = true;
        }

        $utilisateur->derniere_connexion = now();

        $utilisateur->save();

        return $utilisateur;
    }
}
