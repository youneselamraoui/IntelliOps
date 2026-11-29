import { useEffect, useRef, useState } from "react";
import {
  Activity,
  ArrowDown,
  ArrowUpRight,
  Check,
  ClipboardCheck,
  Eye,
  LogIn,
  Network,
  Search,
  ShieldCheck,
  UserPlus,
  X,
} from "lucide-react";
import "./Accueil.css";

const tools = [
  "Docker",
  "Kubernetes",
  "Prometheus",
  "Jenkins",
  "Trivy",
  "OWASP ZAP",
  "Teams",
];

const steps = [
  {
    number: "ÉTAPE 01 — RASSEMBLER",
    title: "Centraliser les signaux",
    description:
      "Les événements sont regroupés et enrichis. Les équipes voient l’essentiel plutôt qu’une succession d’alertes déconnectées.",
    icon: Network,
  },
  {
    number: "ÉTAPE 02 — ÉCLAIRER",
    title: "Comprendre avant d’agir",
    description:
      "Une piste de cause, une proposition et les éléments qui la justifient. L’information reste compréhensible et vérifiable.",
    icon: Search,
  },
  {
    number: "ÉTAPE 03 — DÉCIDER",
    title: "Décider en toute maîtrise",
    description:
      "Les actions sensibles attendent une validation. Les règles de l’équipe déterminent les permissions et les escalades.",
    icon: ShieldCheck,
  },
];

const risks = [
  ["Critique", "Admin uniquement", "15 minutes", "Teams · SMS · e-mail"],
  ["Élevé", "Ingénieur Ops ou plus", "30 minutes", "Teams · e-mail"],
  ["Moyen", "Membre habilité", "2 heures", "E-mail"],
  ["Faible", "Selon règle d’équipe", "—", "Dashboard"],
];

const permissions = [
  {
    id: "logs",
    title: "Lire logs et métriques",
    detail: "Lecture seule",
    enabled: true,
  },
  {
    id: "tests",
    title: "Relancer un test connu",
    detail: "Environnement de développement",
    enabled: true,
  },
  {
    id: "pods",
    title: "Redémarrer un pod",
    detail: "Test uniquement · validation requise",
    enabled: false,
  },
];

function Accueil() {
  const authDialogRef = useRef(null);
  const [isAuthDialogOpen, setIsAuthDialogOpen] = useState(false);
  const [selectedAuthChoice, setSelectedAuthChoice] = useState("");
  const [enabledPermissions, setEnabledPermissions] = useState(
    () => Object.fromEntries(permissions.map(({ id, enabled }) => [id, enabled])),
  );

  useEffect(() => {
    const dialog = authDialogRef.current;
    if (!dialog) return;

    if (isAuthDialogOpen && !dialog.open) {
      dialog.showModal();
    } else if (!isAuthDialogOpen && dialog.open) {
      dialog.close();
    }
  }, [isAuthDialogOpen]);

  function togglePermission(id) {
    setEnabledPermissions((current) => ({
      ...current,
      [id]: !current[id],
    }));
  }

  function openAuthDialog() {
    setSelectedAuthChoice("");
    setIsAuthDialogOpen(true);
  }

  function selectAuthChoice(choice) {
    setSelectedAuthChoice(choice);
  }

  return (
    <div className="home-page">
      <div className="home-shell">
        <header className="home-header">
          <a className="home-brand" href="#accueil" aria-label="IntelliOps, accueil">
            <span className="home-symbol" aria-hidden="true">
              <Activity size={21} strokeWidth={2.5} />
            </span>
            IntelliOps
          </a>
          <nav className="home-nav" aria-label="Navigation principale">
            <a href="#approche">Comment ça fonctionne</a>
            <a href="#risques">Gestion des risques</a>
            <a href="#controle">Gouvernance</a>
            <a href="/incidents">Incidents</a>
          </nav>
          <button className="home-header-cta" type="button" onClick={openAuthDialog}>
            Découvrir la plateforme <ArrowUpRight size={16} />
          </button>
        </header>

        <main id="accueil">
          <section className="home-hero">
            <div className="home-hero-copy">
              <div className="home-overline">
                <span aria-hidden="true" />
                Pilotez vos opérations avec clarté
              </div>
              <h1>
                Vos incidents.
                <br />
                Une <span className="home-accent">vue claire.</span>
              </h1>
              <p className="home-intro">
                Vos outils détectent les anomalies. IntelliOps rassemble les
                signaux, met les incidents en contexte et vous aide à décider quoi
                faire — sans retirer le contrôle à votre équipe.
              </p>
              <div className="home-actions">
                <button
                  className="home-button home-button-primary"
                  type="button"
                  onClick={openAuthDialog}
                >
                  Découvrir IntelliOps <ArrowUpRight size={17} />
                </button>
                <a className="home-button home-button-link" href="#approche">
                  Voir comment ça marche <ArrowDown size={16} />
                </a>
              </div>
              <p className="home-note">
                Contexte partagé · Décisions maîtrisées · Actions traçables
              </p>
            </div>

            <div
              className="home-hero-art"
              role="img"
              aria-label="Illustration de signaux opérationnels corrélés"
            >
              <div className="home-art-label">Une vue, tous les signaux</div>
              <div className="home-orbit" aria-hidden="true">
                <div className="home-core">
                  <Activity size={52} strokeWidth={2.4} />
                </div>
              </div>
              <div className="home-node home-node-one">
                <b><i />Prometheus</b>
                <small>Signal · métriques</small>
              </div>
              <div className="home-node home-node-two">
                <b><i />Trivy</b>
                <small>Signal · sécurité</small>
              </div>
              <div className="home-node home-node-three">
                <b><i />Docker</b>
                <small>Signal · conteneurs</small>
              </div>
              <div className="home-node home-node-four">
                <b><i />Jenkins</b>
                <small>Signal · pipeline</small>
              </div>
              <div className="home-art-foot">
                <span>Collecte &amp; corrélation</span>
                <span><i /> Système illustratif</span>
              </div>
            </div>
          </section>

          <div className="home-tools-band">
            <span className="home-tools-label">Connectez votre environnement</span>
            <div className="home-tool-list">
              {tools.map((tool) => <span key={tool}>{tool}</span>)}
            </div>
          </div>

          <section className="home-story" id="approche">
            <div className="home-story-intro">
              <div>
                <span className="home-kicker">L’approche IntelliOps</span>
                <h2>De l’incident à la décision.</h2>
              </div>
              <p>
                IntelliOps transforme les alertes dispersées en une vue cohérente :
                comprendre le contexte, évaluer la priorité et décider de la réponse,
                dans un flux de travail maîtrisé.
              </p>
            </div>
            <div className="home-steps">
              {steps.map(({ number, title, description, icon: Icon }) => (
                <article className="home-step" key={number}>
                  <span className="home-step-number">{number}</span>
                  <h3>{title}</h3>
                  <p>{description}</p>
                  <span className="home-step-mark" aria-hidden="true">
                    <Icon size={21} />
                  </span>
                </article>
              ))}
            </div>
          </section>

          <section className="home-context">
            <div className="home-visual">
              <div className="home-terminal">
                <div className="home-terminal-top">
                  <span>INCIDENT · #OPS-284</span>
                  <span>CONTEXTE</span>
                </div>
                <div className="home-terminal-line home-terminal-warn">
                  <span className="home-bullet" />
                  <div><b>Service API instable</b><small>Production · 5 signaux corrélés</small></div>
                </div>
                <div className="home-terminal-line">
                  <span className="home-bullet" />
                  <div><b>Cause probable identifiée</b><small>Hausse de latence sur la dépendance DB</small></div>
                </div>
                <div className="home-terminal-line">
                  <span className="home-bullet" />
                  <div><b>Action proposée</b><small>Diagnostic complémentaire · sans exécution</small></div>
                </div>
              </div>
              <span className="home-big-number" aria-hidden="true">01</span>
            </div>
            <div className="home-context-copy">
              <div className="home-overline"><span />Le contexte avant l’action</div>
              <h2>Comprendre ce qui se cache derrière l’alerte.</h2>
              <p>
                Un incident ne devrait pas vous obliger à ouvrir cinq outils et à
                reconstituer l’histoire à la main. IntelliOps rapproche les
                informations pour donner à votre équipe un point de départ plus utile.
              </p>
              <div className="home-quote">
                L’assistant propose. Votre équipe décide. Le système trace.
              </div>
            </div>
          </section>

          <section className="home-risk-section" id="risques">
            <div className="home-risk-head">
              <h2>Un contrôle proportionné à la criticité.</h2>
              <p>
                Des règles d’approbation configurables, adaptées à la sensibilité des
                actions et aux responsabilités de votre équipe.
              </p>
            </div>
            <div className="home-risk-labels" aria-hidden="true">
              <span>Niveau</span><span>Autorisation</span><span>Escalade</span><span>Notification</span>
            </div>
            <div className="home-risk-rows">
              {risks.map(([level, authorization, escalation, notification]) => (
                <div className="home-risk-row" key={level}>
                  <span className={`home-level home-level-${level.toLowerCase()}`}>
                    <i />{level}
                  </span>
                  <span>{authorization}</span>
                  <span>{escalation}</span>
                  <span>{notification}</span>
                </div>
              ))}
            </div>
          </section>

          <section className="home-control-section" id="controle">
            <div className="home-control-header">
              <div>
                <div className="home-overline"><span />Gouvernance intégrée</div>
                <h2>Définir le périmètre de confiance.</h2>
              </div>
              <p>
                Permissions explicites, périmètres définis, journal d’activité.
                L’autonomie des agents se construit selon les règles que vous
                choisissez, pas par défaut.
              </p>
            </div>
            <div className="home-control-grid">
              <div className="home-permission">
                <div className="home-permission-head">
                  <h3>Permissions de démonstration</h3>
                  <span className="home-demo-tag">CONFIGURATION</span>
                </div>
                {permissions.map(({ id, title, detail }) => {
                  const enabled = enabledPermissions[id];
                  return (
                    <div className="home-permission-row" key={id}>
                      <div><b>{title}</b><small>{detail}</small></div>
                      <button
                        className={`home-switch${enabled ? " is-on" : ""}`}
                        type="button"
                        role="switch"
                        aria-checked={enabled}
                        aria-label={`Permission : ${title}`}
                        onClick={() => togglePermission(id)}
                      >
                        <span />
                      </button>
                    </div>
                  );
                })}
              </div>
              <div className="home-audit">
                <div>
                  <div className="home-overline"><span />Audit</div>
                  <h3>Une traçabilité au fil du workflow.</h3>
                  <p>
                    Retrouvez le contexte des alertes, les recommandations, les
                    validations et les actions, pour faciliter le suivi et la revue.
                  </p>
                </div>
                <div className="home-audit-items">
                  <div className="home-audit-item">
                    <ClipboardCheck size={18} />
                    <div><b>Analyse terminée · OPS-284</b><small>Agent · proposition sans exécution</small></div>
                  </div>
                  <div className="home-audit-item">
                    <Eye size={18} />
                    <div><b>Validation en attente</b><small>Action sensible · approbateur désigné</small></div>
                  </div>
                </div>
              </div>
            </div>
          </section>

          <section className="home-final-cta">
            <div>
              <h2>Passez des alertes dispersées à des décisions plus claires.</h2>
              <p>Centralisez le contexte opérationnel et gardez votre équipe aux commandes.</p>
            </div>
            <button className="home-button" type="button" onClick={openAuthDialog}>
              Commencer <ArrowUpRight size={17} />
            </button>
            <Check className="home-cta-mark" size={180} aria-hidden="true" />
          </section>
        </main>

        <footer className="home-footer">
          <a className="home-footer-brand" href="#accueil">IntelliOps</a>
          <span>© 2026 IntelliOps · L’humain garde la main.</span>
          <a href="#accueil">Retour en haut ↑</a>
        </footer>
      </div>

      <dialog
        ref={authDialogRef}
        className="home-auth-dialog"
        aria-labelledby="home-auth-title"
        onClose={() => setIsAuthDialogOpen(false)}
      >
        <div className="home-auth-heading">
          <span className="home-kicker">Bienvenue sur IntelliOps</span>
          <button
            className="home-auth-close"
            type="button"
            aria-label="Fermer"
            onClick={() => setIsAuthDialogOpen(false)}
          >
            <X size={20} />
          </button>
        </div>
        <h2 id="home-auth-title">Comment souhaitez-vous continuer ?</h2>
        <p className="home-auth-description">
          Choisissez une option pour accéder à la plateforme.
        </p>
        <div className="home-auth-options">
          <button
            className={`home-auth-option${selectedAuthChoice === "login" ? " is-selected" : ""}`}
            type="button"
            aria-pressed={selectedAuthChoice === "login"}
            onClick={() => selectAuthChoice("login")}
          >
            <LogIn size={21} />
            <span><b>Se connecter</b><small>J’ai déjà un compte</small></span>
          </button>
          <button
            className={`home-auth-option${selectedAuthChoice === "signup" ? " is-selected" : ""}`}
            type="button"
            aria-pressed={selectedAuthChoice === "signup"}
            onClick={() => selectAuthChoice("signup")}
          >
            <UserPlus size={21} />
            <span><b>S’inscrire</b><small>Créer un compte IntelliOps</small></span>
          </button>
        </div>
        <p className="home-auth-status" role="status" aria-live="polite">
          {selectedAuthChoice
            ? `Option sélectionnée : ${selectedAuthChoice === "login" ? "se connecter" : "s’inscrire"}. Les écrans d’authentification seront disponibles prochainement.`
            : "Les écrans de connexion et d’inscription seront disponibles prochainement."}
        </p>
      </dialog>
    </div>
  );
}

export default Accueil;
