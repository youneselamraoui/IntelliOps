import { Activity, Mail, KeyRound, ArrowRight, ArrowLeft } from "lucide-react";
import type { KcContext } from "../KcContext";
import "./Login.css";
import "./AuthCard.css";

// Les données que Keycloak donne à la page "Mot de passe oublié"
type LoginResetPasswordProps = {
  kcContext: Extract<KcContext, { pageId: "login-reset-password.ftl" }>;
};

function LoginResetPassword({ kcContext }: LoginResetPasswordProps) {
  const { url, auth, messagesPerField, message } = kcContext;

  const hasFieldError = messagesPerField.existsError("username");

  return (
    <div className="auth-page">
      <div className="brand auth-brand">
        <span className="brand-logo">
          <Activity size={22} />
        </span>
        <span className="brand-name">IntelliOps</span>
      </div>

      <form className="auth-card" action={url.loginAction} method="post">
        <span className="auth-icon">
          <KeyRound size={30} />
        </span>

        <h1>Mot de passe oublié</h1>
        <p className="auth-subtitle">
          Entrez l'adresse de votre compte. Nous vous enverrons un lien pour choisir un nouveau mot de passe.
        </p>

        {hasFieldError && (
          <p className="form-error">{messagesPerField.get("username")}</p>
        )}
        {!hasFieldError && message && message.type === "error" && (
          <p className="form-error">{message.summary}</p>
        )}

        <label className="field-label" htmlFor="username">Adresse e-mail</label>
        <div className="field">
          <Mail size={18} />
          <input
            id="username"
            name="username"
            type="text"
            placeholder="vous@entreprise.ma"
            defaultValue={auth.attemptedUsername ?? ""}
            autoComplete="email"
            autoFocus
          />
        </div>

        <button type="submit" className="btn-primary btn-icon">
          Envoyer le lien
          <ArrowRight size={18} />
        </button>

        <a href={url.loginUrl} className="link auth-back">
          <ArrowLeft size={16} />
          Retour à la connexion
        </a>
      </form>

      <p className="auth-footer">
        Vous vous connectez avec Google ou GitHub ? Utilisez directement ce bouton sur la page de connexion.
      </p>
    </div>
  );
}

export default LoginResetPassword;
