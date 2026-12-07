import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "./index.css";
import App from "./App.jsx";
import keycloak from "./keycloak";

keycloak
  .init({ onLoad: "login-required" })
  .then(() => {
    createRoot(document.getElementById("root")).render(
      <StrictMode>
        <App />
      </StrictMode>,
    );
  })
  .catch(() => {
    document.getElementById("root").innerHTML =
      "<p style='padding:40px'>Impossible de contacter Keycloak. Vérifiez qu'il est bien lancé.</p>";
  });