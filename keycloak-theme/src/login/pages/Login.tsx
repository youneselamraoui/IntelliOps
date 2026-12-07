import { Activity, Mail, Lock, ShieldCheck, Database, Server, Box } from "lucide-react";
import type { KcContext } from "../KcContext";
import "./Login.css";

// Les données que Keycloak donne à la page de connexion
type LoginProps = {
  kcContext: Extract<KcContext, { pageId: "login.ftl" }>;
};

const PREVIEW = [
  { icon: Database, title: "Redémarrer PostgreSQL", sub: "Backend en boucle, il y a 4 min", level: "critical", label: "Critique" },
  { icon: Server, title: "Scaler le backend", sub: "CPU à 94 % sur api-02", level: "high", label: "Élevé" },
  { icon: Box, title: "Mettre à jour lib 1.2.3", sub: "Faille signalée par Trivy", level: "medium", label: "Moyen" },
];

function GoogleIcon() {
  return (
    <svg width="18" height="18" viewBox="0 0 48 48" aria-hidden="true">
      <path fill="#EA4335" d="M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.62 0 6.51 5.38 2.56 13.22l7.98 6.19C12.43 13.72 17.74 9.5 24 9.5z" />
      <path fill="#4285F4" d="M46.98 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h12.94c-.58 2.96-2.26 5.48-4.78 7.18l7.73 6c4.51-4.18 7.09-10.36 7.09-17.65z" />
      <path fill="#FBBC05" d="M10.53 28.59c-.48-1.45-.76-2.99-.76-4.59s.27-3.14.76-4.59l-7.98-6.19C.92 16.46 0 20.12 0 24c0 3.88.92 7.54 2.56 10.78l7.97-6.19z" />
      <path fill="#34A853" d="M24 48c6.48 0 11.93-2.13 15.89-5.81l-7.73-6c-2.15 1.45-4.92 2.3-8.16 2.3-6.26 0-11.57-4.22-13.47-9.91l-7.98 6.19C6.51 42.62 14.62 48 24 48z" />
    </svg>
  );
}

function GitHubIcon() {
  return (
    <svg width="18" height="18" viewBox="0 0 16 16" fill="currentColor" aria-hidden="true">
      <path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27.68 0 1.36.09 2 .27 1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.01 8.01 0 0016 8c0-4.42-3.58-8-8-8z" />
    </svg>
  );
}

function Login({ kcContext }: LoginProps) {
  const { url, realm, login, social, messagesPerField, message } = kcContext;

  const hasFieldError = messagesPerField.existsError("username", "password");
  const providers = social?.providers ?? [];

  return (
    <div className="login-page">
      <div className="login-left">
        <div className="brand">
          <span className="brand-logo">
            <Activity size={22} />
          </span>
          <span className="brand-name">IntelliOps</span>
        </div>

        <form className="login-form" action={url.loginAction} method="post">
          <h1>Bon retour</h1>
          <p className="login-subtitle">Connectez-vous pour voir ce qui attend votre décision.</p>

          {hasFieldError && (
            <p className="form-error">{messagesPerField.getFirstError("username", "password")}</p>
          )}
          {!hasFieldError && message && message.type === "error" && (
            <p className="form-error">{message.summary}</p>
          )}

          <label className="field-label" htmlFor="username">Nom d'utilisateur ou e-mail</label>
          <div className="field">
            <Mail size={18} />
            <input
              id="username"
              name="username"
              type="text"
              placeholder="vous@entreprise.ma"
              defaultValue={login.username ?? ""}
              autoComplete="username"
              autoFocus
            />
          </div>

          <div className="label-row">
            <label className="field-label" htmlFor="password">Mot de passe</label>
            {realm.resetPasswordAllowed && (
              <a href={url.loginResetCredentialsUrl} className="link">Mot de passe oublié ?</a>
            )}
          </div>
          <div className="field">
            <Lock size={18} />
            <input
              id="password"
              name="password"
              type="password"
              placeholder="••••••••"
              autoComplete="current-password"
            />
          </div>

          {realm.rememberMe && (
            <label className="remember">
              <input type="checkbox" name="rememberMe" defaultChecked={!!login.rememberMe} />
              Rester connecté
            </label>
          )}

          <button type="submit" className="btn-primary">Se connecter</button>

          {providers.length > 0 && (
            <>
              <div className="divider">
                <span>ou continuer avec</span>
              </div>
              <div className="social">
                {providers.map((provider) => (
                  <a key={provider.alias} href={provider.loginUrl} className="social-btn">
                    {provider.alias === "google" && <GoogleIcon />}
                    {provider.alias === "github" && <GitHubIcon />}
                    {provider.displayName}
                  </a>
                ))}
              </div>
            </>
          )}

          {realm.registrationAllowed && (
            <p className="signup">
              Pas encore de compte ? <a href={url.registrationUrl} className="link">Créer un compte</a>
            </p>
          )}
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
                <span className={`badge badge-${item.level}`}>{item.label}</span>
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