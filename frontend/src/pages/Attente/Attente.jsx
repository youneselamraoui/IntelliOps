import { Activity, Clock, Users, Check } from "lucide-react";
import { LOGOUT_URL } from "../../api/auth";
import { demande } from "../../mocks/demande";
import "./Attente.css";

function Attente() {
  return (
    <div className="attente-page">
      <div className="attente-brand">
        <span className="attente-logo">
          <Activity size={22} />
        </span>
        <span className="attente-brand-name">IntelliOps</span>
      </div>

      <div className="attente-card">
        <span className="attente-icon">
          <Clock size={30} />
        </span>

        <h1>Demande envoyée</h1>
        <p className="attente-subtitle">
          Votre administrateur va examiner votre demande.
          <br />
          Vous recevrez un e-mail dès qu'elle sera acceptée.
        </p>

        <div className="equipe-box">
          <span className="equipe-avatar">
            <Users size={22} />
          </span>
          <div className="equipe-text">
            <div className="equipe-name">{demande.equipe}</div>
            <div className="equipe-admin">Administrée par {demande.admin}</div>
          </div>
          <span className="equipe-badge">{demande.statut}</span>
        </div>

        <ul className="etapes">
          {demande.etapes.map((etape) => (
            <li key={etape.titre} className="etape">
              {etape.fait ? (
                <span className="etape-dot etape-done">
                  <Check size={16} strokeWidth={3} />
                </span>
              ) : (
                <span className="etape-dot etape-current">
                  <span />
                </span>
              )}
              <div>
                <div className="etape-title">{etape.titre}</div>
                <div className="etape-detail">{etape.detail}</div>
              </div>
            </li>
          ))}
        </ul>

        <form method="post" action={LOGOUT_URL}>
          <button type="submit" className="attente-logout">
            Se déconnecter
          </button>
        </form>
      </div>
    </div>
  );
}

export default Attente;
