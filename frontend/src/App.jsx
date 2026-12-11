import { useEffect, useState } from "react";
import { getCurrentUser, login, LOGOUT_URL } from "./api/auth";
import Incidents from "./pages/Incidents/Incidents";
import Button from "./components/ui/Button/Button";

function App() {
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    getCurrentUser()
      .then((currentUser) => {
        if (currentUser === null) {
          login(); // personne n'est connecté → on part vers Keycloak
          return;
        }
        setUser(currentUser);
        setLoading(false);
      })
      .catch((err) => {
        setError(`Impossible de contacter le backend : ${err.message}`);
        setLoading(false);
      });
  }, []);

  if (error) {
    return <p style={{ padding: 40 }}>{error}</p>;
  }

  if (loading) {
    return <p style={{ padding: 40 }}>Chargement…</p>;
  }

  return (
    <>
      <div style={{ display: "flex", justifyContent: "flex-end", alignItems: "center", gap: 12, padding: "16px 48px 0" }}>
        <span>
          Bonjour <b>{user.nom}</b> {user.admin_global && "(admin)"}
        </span>
        <form method="post" action={LOGOUT_URL}>
          <Button type="submit" variant="secondary">
            Se déconnecter
          </Button>
        </form>
      </div>

      <Incidents />
    </>
  );
}

export default App;