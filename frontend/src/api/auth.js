// Adresse du backend Laravel (ex. http://localhost:8000)
const BACKEND_URL = import.meta.env.VITE_BACKEND_URL;

// Demande à Laravel : "qui est connecté ?"
// Renvoie l'utilisateur, ou null si personne n'est connecté.
export async function getCurrentUser() {
  const response = await fetch(`${BACKEND_URL}/auth/moi`, {
    credentials: "include", // envoie le cookie de session
    headers: { Accept: "application/json" },
  });

  if (response.status === 401) {
    return null;
  }

  if (!response.ok) {
    throw new Error(`Erreur ${response.status}`);
  }

  return response.json();
}

// Envoie l'utilisateur vers Laravel, qui l'envoie vers Keycloak
export function login() {
  window.location.href = `${BACKEND_URL}/auth/keycloak/redirect`;
}

// Adresse de déconnexion (formulaire POST vers Laravel)
export const LOGOUT_URL = `${BACKEND_URL}/auth/logout`;
