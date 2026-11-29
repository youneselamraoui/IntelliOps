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
        <a href="/accueil">← Accueil IntelliOps</a>
      </div>
      <Incidents />
    </>
  );
}

export default App;