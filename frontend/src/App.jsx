import Accueil from "./pages/Accueil/Accueil";
import Incidents from "./pages/Incidents/Incidents";
import "./App.css";

function App() {
  if (window.location.pathname === "/accueil") {
    return <Accueil />;
  }

  return (
    <>
      <div className="app-page-nav">
        <a href="/accueil" aria-label="Retour à l’accueil IntelliOps">
          <img src="/favicon.svg" alt="" aria-hidden="true" />
          <span>← Accueil IntelliOps</span>
        </a>
      </div>
      <Incidents />
    </>
  );
}

export default App;