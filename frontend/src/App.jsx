import keycloak from "./keycloak";
import Incidents from "./pages/Incidents/Incidents";
import Button from "./components/ui/Button/Button";

function App() {
  const username = keycloak.tokenParsed?.preferred_username;
  const isAdmin = keycloak.hasRealmRole("admin");

  function handleLogout() {
    keycloak.logout({ redirectUri: window.location.origin });
  }

  return (
    <>
      <div style={{ display: "flex", justifyContent: "flex-end", alignItems: "center", gap: 12, padding: "16px 48px 0" }}>
        <span>
          Bonjour <b>{username}</b> {isAdmin && "(admin)"}
        </span>
        <Button variant="secondary" onClick={handleLogout}>
          Se déconnecter
        </Button>
      </div>

      <Incidents />
    </>
  );
}

export default App;