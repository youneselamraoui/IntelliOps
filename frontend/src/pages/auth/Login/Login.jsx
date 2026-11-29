import { useState } from "react";
import { Activity, Mail, Lock, Eye, EyeOff, ShieldCheck, Database, Server, Box } from "lucide-react";
import Button from "../../../components/ui/Button/Button";
import SeverityBadge from "../../../components/ui/SeverityBadge/SeverityBadge";
import "./Login.css";

const PREVIEW = [
  { icon: Database, title: "Redémarrer PostgreSQL", sub: "Backend en boucle, il y a 4 min", level: "CRITICAL" },
  { icon: Server, title: "Scaler le backend", sub: "CPU à 94 % sur api-02", level: "HIGH" },
  { icon: Box, title: "Mettre à jour lib 1.2.3", sub: "Faille signalée par Trivy", level: "MEDIUM" },
];

function Login() {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [remember, setRemember] = useState(true);
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState(false);

  function handleSubmit(event) {
    event.preventDefault();
    setSuccess(false);

    if (email === "" || password === "") {
      setError("Veuillez remplir tous les champs.");
      return;
    }

    if (!email.includes("@")) {
      setError("Adresse e-mail invalide.");
      return;
    }

    setError("");
    setSuccess(true);
    // Plus tard : ici on appellera l'API Laravel (api/auth.js)
  }

  return (
    <div className="login-page">
      <div className="login-left">
        <div className="brand">
          <span className="brand-logo">
            <Activity size={22} />
          </span>
          <span className="brand-name">IntelliOps</span>
        </div>

        <form className="login-form" onSubmit={handleSubmit} noValidate>
          <h1>Bon retour</h1>
          <p className="login-subtitle">
            Connectez-vous pour voir ce qui attend votre décision.
          </p>

          <label className="field-label" htmlFor="email">Adresse e-mail</label>
          <div className="field">
            <Mail size={18} />
            <input
              id="email"
              type="email"
              placeholder="vous@entreprise.ma"
              value={email}
              onChange={(event) => setEmail(event.target.value)}
            />
          </div>

          <div className="label-row">
            <label className="field-label" htmlFor="password">Mot de passe</label>
            <a href="#" className="link">Mot de passe oublié ?</a>
          </div>
          <div className="field">
            <Lock size={18} />
            <input
              id="password"
              type={showPassword ? "text" : "password"}
              placeholder="••••••••"
              value={password}
              onChange={(event) => setPassword(event.target.value)}
            />
            <button
              type="button"
              className="eye-btn"
              aria-label={showPassword ? "Masquer le mot de passe" : "Afficher le mot de passe"}
              onClick={() => setShowPassword(!showPassword)}
            >
              {showPassword ? <EyeOff size={18} /> : <Eye size={18} />}
            </button>
          </div>

          <label className="remember">
            <input
              type="checkbox"
              checked={remember}
              onChange={(event) => setRemember(event.target.checked)}
            />
            Rester connecté
          </label>

          {error && <p className="form-error">{error}</p>}
          {success && (
            <p className="form-success">Connexion réussie (simulation) : bienvenue {email} !</p>
          )}

          <Button type="submit">Se connecter</Button>

          <p className="signup">
            Pas encore de compte ? <a href="#" className="link">Créer un compte</a>
          </p>
        </form>
      </div>

      <div className="login-right">
        <h2>Chaque incident,<br />à sa place.</h2>

        <div className="preview-list">
          {PREVIEW.map((item) => {
            const Icon = item.icon;
            return (
              <div key={item.title} className="preview-card">
                <span className="preview-icon">
                  <Icon size={18} />
                </span>
                <div className="preview-text">
                  <div className="preview-title">{item.title}</div>
                  <div className="preview-sub">{item.sub}</div>
                </div>
                <SeverityBadge level={item.level} />
              </div>
            );
          })}
        </div>

        <p className="login-note">
          <ShieldCheck size={18} />
          IntelliOps trie les alertes de votre chaîne DevSecOps et vous demande votre accord avant toute action sensible.
        </p>
      </div>
    </div>
  );
}

export default Login;