import { useEffect, useMemo, useRef, useState } from "react";
import { LogIn, UserPlus, X } from "lucide-react";
import "./Accueil.css";

const logs = [
  "WARN api latency 2.4s",
  "ERROR db connection timeout",
  "Jenkins build #412 failed",
  "Trivy: CVE detected (HIGH)",
  "pod api-7f9 restarted",
  "INFO healthcheck ok",
  "HTTP 502 /orders",
  "CPU 91% node-2",
  "SonarQube quality gate failed",
  "token=[SECRET] masked",
  "OOMKilled container=worker",
  "retry 3/3 upstream",
  "disk usage 84%",
  "ZAP alert: missing header",
  "INFO healthcheck ok",
  "WARN pool exhausted",
];

const commonSteps = [
  ["col", "Collecte", "Le signal arrive d'un outil de votre chaîne. Une empreinte évite de l'enregistrer deux fois."],
  ["nor", "Normalisation", "Les secrets sont masqués et l'événement passe dans un format commun."],
  ["fil", "Filtrage", "Les doublons et les événements non pertinents sont écartés."],
];

const finalSteps = [
  ["inc", "Incident", "L'analyse crée un incident, ou complète celui qui est déjà ouvert."],
  ["not", "Notification", "Les bonnes personnes sont prévenues selon la criticité."],
];

const cases = {
  rule: {
    title: "Un cas que les règles connaissent",
    steps: [
      ...commonSteps,
      ["reg", "Règles", "Une règle suffit pour classer l'événement. Le LLM n'est pas appelé."],
      ...finalSteps,
    ],
  },
  llm: {
    title: "Un cas que les règles ne couvrent pas",
    steps: [
      ...commonSteps,
      ["reg", "Règles", "Aucune règle ne suffit. Les événements liés sont rapprochés."],
      ["rag", "Recherche RAG", "Le système cherche des runbooks et des incidents passés proches."],
      ["llm", "LLM", "Le modèle propose une cause probable et indique sa confiance. La réponse est vérifiée."],
      ...finalSteps,
    ],
  },
  down: {
    title: "Quand l'IA ne répond pas de façon fiable",
    steps: [
      ...commonSteps,
      ["reg", "Règles", "Aucune règle précise ne suffit. Une analyse approfondie est demandée."],
      ["rag", "Recherche RAG", "Le contexte documentaire est préparé."],
      ["llm", "LLM", "Réponse absente, invalide ou trop peu sûre."],
      ["deg", "Mode dégradé", "Une règle par défaut prend le relais et le résultat est marqué à vérifier."],
      ...finalSteps,
    ],
  },
};

const stepData = {
  col: "source : DOCKER\nbrut   : ERROR backend OOMKilled restarts=14\nempreinte : nouvelle",
  nor: '{ "source": "DOCKER",\n  "component": "backend",\n  "severity": "HIGH" }',
  fil: "doublon : non\névénement pertinent : oui",
  rag: "recherche : backend, OOMKilled\nextrait trouvé : procédure « limite mémoire »",
  llm: "format attendu : JSON\ncontrôle : format et seuil de confiance",
  deg: "méthode : règle par défaut\nrésultat : à vérifier",
  inc: "statut : OUVERT\ncomposant : backend\ncriticité : HIGH",
  not: "canaux : tableau de bord, Teams, e-mail",
};

const auditEntries = [
  "Source configurée",
  "Validation refusée à un technicien",
  "Action approuvée",
  "Action exécutée",
];

const defaultVerdict = "Simulation uniquement : maintenez pour confirmer l’approbation.";

function fnv1a32(value) {
  let result = 2166136261;
  for (const byte of new TextEncoder().encode(value)) {
    result ^= byte;
    result = Math.imul(result, 16777619);
  }
  return (result >>> 0).toString(16).padStart(8, "0");
}

function verifyAuditChain(entries) {
  let previous = "00000000";
  return entries.every((entry) => {
    const matches = entry.previous === previous && entry.hash === fnv1a32(entry.previous + entry.text);
    previous = entry.hash;
    return matches;
  });
}

function Accueil() {
  const authDialogRef = useRef(null);
  const holdRef = useRef(null);
  const holdFrameRef = useRef(null);
  const lensFrameRef = useRef(null);
  const runRef = useRef(0);
  const introRef = useRef(true);
  const [authOpen, setAuthOpen] = useState(false);
  const [authMessage, setAuthMessage] = useState("");
  const [lens, setLens] = useState(() => {
    const end = window.innerWidth < 560 ? 82 : 62;
    return window.matchMedia("(prefers-reduced-motion: reduce)").matches ? end : 8;
  });
  const [scenario, setScenario] = useState("llm");
  const [scenarioStep, setScenarioStep] = useState(-1);
  const [scenarioRunning, setScenarioRunning] = useState(false);
  const [scenarioStarted, setScenarioStarted] = useState(false);
  const [role, setRole] = useState("app");
  const [verdict, setVerdict] = useState(defaultVerdict);
  const [decision, setDecision] = useState("pending");
  const [auditStatus, setAuditStatus] = useState("idle");

  const noiseRows = useMemo(() => {
    let seed = 7;
    const random = () => {
      seed = (seed * 16807) % 2147483647;
      return (seed - 1) / 2147483646;
    };

    return Array.from({ length: 13 }, (_, rowIndex) => ({
      marginLeft: -Math.round(random() * 110),
      tokens: Array.from({ length: 10 }, (_, tokenIndex) => {
        const index = rowIndex * 10 + tokenIndex;
        const token = {
          text: logs[(index * 5 + rowIndex) % logs.length],
          className: "",
          rotate: random() * 3 - 1.5,
          x: random() * 8 - 4,
          y: random() * 4 - 2,
          duration: 1.8 + random() * 2.5,
        };
        if (index % 7 === 2) token.className = "v";
        if (index % 9 === 4) token.className = "t";
        return token;
      }),
    }));
  }, []);

  const auditChain = useMemo(() => {
    let previous = "00000000";
    return auditEntries.map((text) => {
      const entry = { text, previous, hash: fnv1a32(previous + text) };
      previous = entry.hash;
      return entry;
    });
  }, []);

  useEffect(() => {
    const dialog = authDialogRef.current;
    if (!dialog) return;
    if (authOpen && !dialog.open) dialog.showModal();
    if (!authOpen && dialog.open) dialog.close();
  }, [authOpen]);

  useEffect(() => {
    if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) return undefined;
    const end = window.innerWidth < 560 ? 82 : 62;
    let startTime;

    function sweep(time) {
      if (!introRef.current) return;
      startTime ??= time;
      const progress = Math.min((time - startTime) / 2200, 1);
      const eased = 1 - Math.pow(1 - progress, 3);
      setLens(8 + (end - 8) * eased);
      if (progress < 1) lensFrameRef.current = window.requestAnimationFrame(sweep);
    }

    lensFrameRef.current = window.requestAnimationFrame(sweep);
    return () => window.cancelAnimationFrame(lensFrameRef.current);
  }, []);

  useEffect(() => () => {
    runRef.current += 1;
    window.cancelAnimationFrame(holdFrameRef.current);
    window.cancelAnimationFrame(lensFrameRef.current);
  }, []);

  const selectedCase = cases[scenario];
  const activeStep = selectedCase.steps[scenarioStep];
  const stepDataFor = (id) => {
    if (id === "reg") {
      return scenario === "rule"
        ? "règle trouvée : oui\nméthode : REGLE"
        : "règle suffisante : non\nsuite : analyse approfondie";
    }
    if (id === "llm" && scenario === "down") {
      return "réponse : invalide\nsuite : mode dégradé";
    }
    return stepData[id];
  };

  function openAuth(event) {
    event?.preventDefault();
    setAuthMessage("");
    setAuthOpen(true);
  }

  function stopLensIntro() {
    introRef.current = false;
    window.cancelAnimationFrame(lensFrameRef.current);
  }

  async function playScenario(nextScenario = scenario) {
    const currentRun = runRef.current + 1;
    runRef.current = currentRun;
    setScenario(nextScenario);
    setScenarioStep(-1);
    setScenarioStarted(true);
    setScenarioRunning(true);

    for (let index = 0; index < cases[nextScenario].steps.length; index += 1) {
      if (runRef.current !== currentRun) return;
      setScenarioStep(index);
      await new Promise((resolve) => window.setTimeout(resolve, 1700));
    }

    if (runRef.current === currentRun) setScenarioRunning(false);
  }

  function chooseScenario(nextScenario) {
    playScenario(nextScenario);
  }

  function startHold(event) {
    if (event.type === "pointerdown" && event.button !== 0) return;
    if (decision !== "pending" || holdFrameRef.current !== null) return;
    if (event.type === "pointerdown") {
      event.currentTarget.setPointerCapture(event.pointerId);
    }
    if (role === "tech") {
      setVerdict("Simulation refusée : le rôle Technicien ne peut pas approuver. Aucun événement n’a été enregistré.");
      return;
    }

    let startTime;
    function updateProgress(time) {
      startTime ??= time;
      const progress = Math.min((time - startTime) / 1400, 1);
      holdRef.current?.style.setProperty("--k", progress);
      if (progress < 1) {
        holdFrameRef.current = window.requestAnimationFrame(updateProgress);
        return;
      }
      holdFrameRef.current = null;
      setDecision("approved");
      setVerdict("Approbation simulée. Aucune action n’a été exécutée ni enregistrée.");
    }

    holdFrameRef.current = window.requestAnimationFrame(updateProgress);
  }

  function stopHold() {
    if (holdFrameRef.current === null) return;
    window.cancelAnimationFrame(holdFrameRef.current);
    holdFrameRef.current = null;
    holdRef.current?.style.setProperty("--k", 0);
  }

  function resetDecision() {
    stopHold();
    setDecision("pending");
    setVerdict(defaultVerdict);
    holdRef.current?.style.setProperty("--k", 0);
  }

  function refuseAction() {
    if (decision !== "pending") {
      resetDecision();
      return;
    }
    stopHold();
    if (role === "tech") {
      setVerdict("Simulation refusée : le rôle Technicien ne peut pas rejeter cette action. Aucun événement n’a été enregistré.");
      return;
    }
    setDecision("refused");
    setVerdict("Refus simulé. Aucune action n’a été exécutée ni enregistrée.");
  }

  const decisionText = decision === "approved"
    ? "Approbation simulée"
    : decision === "refused"
      ? "Refus simulé"
      : "Maintenir pour simuler";

  return (
    <div className={`home-page${authOpen ? " modal-open" : ""}`}>
      <header className="wrap">
        <a className="brand" href="#" aria-label="IntelliOps, accueil">
          <img src="/favicon.svg" alt="" aria-hidden="true" />
          IntelliOps
        </a>
        <nav aria-label="Navigation principale">
          <a href="#parcours">Le parcours</a>
          <a href="#controle">La décision humaine</a>
          <a href="#audit">La traçabilité</a>
        </nav>
        <button className="btn solid" type="button" onClick={openAuth}>Découvrir la plateforme</button>
      </header>

      <main>
        <div className="hero wrap">
          <div className="hero-top hero-integrated">
            <div className="hero-heading">
              <div className="hero-eyebrow"><span className="eyebrow-dot" /> INTELLIOPS <span className="eyebrow-divider">/</span> DÉMONSTRATION INTERACTIVE</div>
              <h1>Du bruit<br /><span>au signal.</span></h1>
              <div className="hero-caption"><span className="caption-line" /><span>Détecter. Comprendre. Décider.</span></div>
            </div>
            <div className="hero-side hero-description">
              <div className="hero-side-label"><span>UNE VISION PLUS CLAIRE</span><span className="hero-side-index">01 — 03</span></div>
              <p>Les chaînes DevSecOps produisent des logs, des alertes et des rapports. Cette démonstration montre comment IntelliOps peut les rapprocher pour éclairer un incident. <strong>Les actions sensibles restent soumises à une validation humaine.</strong></p>
              <div className="actions">
                <button className="btn solid" type="button" onClick={openAuth}>Commencer</button>
                <a className="btn" href="#parcours">Voir le parcours</a>
              </div>
            </div>
          </div>

          <div className="stage" id="stage" style={{ "--p": `${lens}%` }}>
            <div className="noise" aria-hidden="true">
              {noiseRows.map((row, rowIndex) => (
                <div className="row" key={rowIndex} style={{ marginLeft: `${row.marginLeft}px` }}>
                  {row.tokens.map((token, tokenIndex) => (
                    <span
                      className={token.className}
                      key={tokenIndex}
                      style={{
                        rotate: `${token.rotate}deg`,
                        "--x": `${token.x}px`,
                        "--y": `${token.y}px`,
                        "--d": `${token.duration}s`,
                      }}
                    >
                      {token.text}
                    </span>
                  ))}
                </div>
              ))}
            </div>
            <div className="signal">
              <div className="signal-in">
                <div className="sig-title">Un incident.<br />Toute son histoire.</div>
                <div className="sig-flow">
                  <div><b>Service API instable en production</b><small>5 événements reliés, doublons écartés</small></div>
                  <div><b>Cause probable : latence de la base de données</b><small>Score de confiance et sources consultables</small></div>
                  <div><b>Action proposée : redémarrer le pod</b><small>En attente d'un approbateur</small></div>
                </div>
              </div>
            </div>
            <span className="stage-tag l">Avec IntelliOps</span>
            <span className="stage-tag r">Flux brut</span>
            <div className="handle" aria-hidden="true"><div className="knob">⇆</div></div>
            <input
              id="lens"
              type="range"
              min="4"
              max="96"
              value={lens}
              onPointerDown={stopLensIntro}
              onChange={(event) => {
                stopLensIntro();
                setLens(Number(event.target.value));
              }}
              aria-label="Comparer le flux brut et la vue IntelliOps"
            />
          </div>
          <p className="hint">Explorez la comparaison : du flux d'événements bruts à une lecture contextualisée. Données fictives.</p>
        </div>

        <section className="block wrap" id="parcours">
          <div className="head">
            <h2>Le parcours d'un signal.</h2>
            <p>Les règles sont évaluées avant l’analyse assistée. Ces scénarios utilisent des données statiques : aucun événement n’est transmis et aucun modèle n’est appelé.</p>
          </div>
          <div className="panel">
            <div className="light">
              <div className="tabs" role="group" aria-label="Choisir un cas">
                <button className="tab" type="button" aria-pressed={scenario === "rule"} onClick={() => chooseScenario("rule")}>Cas connu</button>
                <button className="tab" type="button" aria-pressed={scenario === "llm"} onClick={() => chooseScenario("llm")}>Cas nouveau</button>
                <button className="tab" type="button" aria-pressed={scenario === "down"} onClick={() => chooseScenario("down")}>IA indisponible</button>
              </div>
              <ol className="flow" id="track">
                {selectedCase.steps.map(([id, name], index) => (
                  <li className={index < scenarioStep ? "on" : index === scenarioStep ? "now" : ""} key={`${id}-${index}`}>
                    <b>{name}</b>
                  </li>
                ))}
              </ol>
            </div>
            <div className="dark">
              <div aria-live="polite">
                <p className="step-count">{scenarioStep < 0 ? "Prêt à partir" : `Étape ${scenarioStep + 1} sur ${selectedCase.steps.length}`}</p>
                <h3 id="stTitle">{activeStep ? activeStep[1] : selectedCase.title}</h3>
                <p id="stText">{activeStep ? activeStep[2] : "Lancez le signal pour voir chaque étape de son analyse."}</p>
              </div>
              <pre className="data" id="stData">{activeStep ? stepDataFor(activeStep[0]) : "En attente d'un événement."}</pre>
              <button className="btn solid" id="play" type="button" onClick={() => playScenario()}>
                {scenarioRunning ? "Signal en route" : scenarioStarted ? "Rejouer le signal" : "Lancer le signal"}
              </button>
            </div>
          </div>
        </section>

        <section className="block wrap" id="controle">
          <div className="head">
            <h2>La décision reste humaine.</h2>
            <p>Selon la politique configurée, un seuil de risque peut imposer une approbation. Cette démonstration locale n’exécute aucune commande et ne persiste aucune décision.</p>
          </div>
          <div className="panel">
            <div className="light">
              <p className="panel-title">Quatre niveaux d'action</p>
              <ul className="flow levels">
                <li className="on"><b>Info</b><small>Affichée dans le tableau de bord, sans notification.</small></li>
                <li className="on"><b>Recommandation</b><small>Proposée à l'équipe. Rien n'est exécuté.</small></li>
                <li className="on"><b>Automatique</b><small>Exécutée, ou seulement simulée en mode simulation.</small></li>
                <li className="now"><b>À valider</b><small>En attente d'une personne autorisée. Sans réponse dans le délai, la demande est escaladée.</small></li>
              </ul>
            </div>
            <div className="dark">
              <div className="req">
                <h3>Exemple d’action à approuver.</h3>
                <dl>
                  <dt>Action</dt><dd>Redémarrer le pod de l'API</dd>
                  <dt>Origine</dt><dd>Proposition du LLM</dd>
                  <dt>Risque</dt><dd>Au-dessus du seuil</dd>
                </dl>
                <div className="roles" role="group" aria-label="Votre rôle">
                  <span>Votre rôle</span>
                  <button type="button" aria-pressed={role === "tech"} onClick={() => { setRole("tech"); resetDecision(); }}>Technicien</button>
                  <button type="button" aria-pressed={role === "app"} onClick={() => { setRole("app"); resetDecision(); }}>Approbateur</button>
                </div>
              </div>
              <div className="decide">
                <button
                  className={`hold${decision === "approved" ? " done" : ""}`}
                  id="hold"
                  ref={holdRef}
                  type="button"
                  onPointerDown={startHold}
                  onPointerUp={stopHold}
                  onPointerCancel={stopHold}
                  onLostPointerCapture={stopHold}
                  onBlur={stopHold}
                  onKeyDown={(event) => {
                    if ((event.key === " " || event.key === "Enter") && !event.repeat) {
                      event.preventDefault();
                      startHold(event);
                    }
                  }}
                  onKeyUp={stopHold}
                  onContextMenu={(event) => event.preventDefault()}
                  aria-label={decisionText}
                >
                  <span id="holdTxt">{decisionText}</span>
                </button>
                <p id="verdict" aria-live="polite">{verdict}</p>
                <button className="refuse" id="refuse" type="button" onClick={refuseAction}>
                  {decision === "pending" ? "Simuler un refus" : "Réinitialiser la démo"}
                </button>
              </div>
            </div>
          </div>
        </section>

        <section className="block wrap" id="audit">
          <div className="head">
            <h2>Chaque décision laisse une trace.</h2>
            <p>Une chaîne d’empreintes relie chaque entrée à la précédente. Cette démonstration locale n’écrit dans aucun journal réel.</p>
          </div>
          <div className="panel">
            <div className="light">
              <p className="panel-title">Contrôle d’intégrité — exemple local</p>
              <p className="lead" id="auditHelp">La vérification recalcule les liens de cette chaîne fictive. Les empreintes FNV‑1a 32 bits sont illustratives, non cryptographiques, et ne garantissent pas l’immutabilité d’un journal réel.</p>
              <p id="auditMsg" aria-live="polite">
                {auditStatus === "valid"
                  ? "Vérification réussie : toutes les empreintes de l’exemple concordent."
                  : auditStatus === "invalid"
                    ? "Écart détecté entre une entrée et son empreinte précédente."
                    : "Chaîne d’exemple prête à vérifier."}
              </p>
              <button
                className="btn"
                id="verify-chain"
                type="button"
                aria-describedby="auditHelp"
                onClick={() => setAuditStatus(verifyAuditChain(auditChain) ? "valid" : "invalid")}
              >
                Vérifier la chaîne
              </button>
            </div>
            <div className="dark">
              <ol className="chain" id="chain">
                {auditChain.map((entry) => {
                  return (
                    <li key={entry.text}>
                      <b>{entry.text}</b>
                      <code>précédente {entry.previous}<br />empreinte {entry.hash}</code>
                    </li>
                  );
                })}
              </ol>
            </div>
          </div>
        </section>

        <div className="wrap">
          <section className="end">
            <h2>Moins de bruit. Des décisions que vous pouvez expliquer.</h2>
            <button className="btn" type="button" onClick={openAuth}>Découvrir IntelliOps</button>
          </section>
        </div>
      </main>

      <footer className="wrap">
        <span>© 2026 IntelliOps. L'humain garde la main.</span>
        <a href="/incidents">Voir les incidents de démonstration</a>
      </footer>

      <dialog
        ref={authDialogRef}
        className={`modal-backdrop${authOpen ? " open" : ""}`}
        aria-labelledby="authTitle"
        aria-describedby="authDesc"
        onClose={() => setAuthOpen(false)}
      >
        <section className="auth-modal">
          <div className="modal-top">
            <div className="modal-eyebrow">BIENVENUE SUR INTELLIOPS</div>
            <button className="modal-close" type="button" aria-label="Fermer la fenêtre" onClick={() => setAuthOpen(false)}><X size={20} /></button>
          </div>
          <h2 id="authTitle">Accès à IntelliOps</h2>
          <p className="modal-subtitle" id="authDesc">Les parcours de connexion et d’inscription ne sont pas encore activés dans cette démonstration.</p>
          <div className="auth-options">
            <button className="auth-option login" type="button" onClick={() => setAuthMessage("Connexion indisponible : aucune session n’a été ouverte.")}>
              <span className="auth-icon"><LogIn size={24} /></span>
              <span><strong>Se connecter</strong><small>Parcours bientôt disponible</small></span>
            </button>
            <button className="auth-option signup" type="button" onClick={() => setAuthMessage("Inscription indisponible : aucun compte n’a été créé.")}>
              <span className="auth-icon"><UserPlus size={24} /></span>
              <span><strong>S’inscrire</strong><small>Création de compte bientôt disponible</small></span>
            </button>
          </div>
          <p className="modal-note">Cette page est une démonstration : elle ne crée pas de compte et n’ouvre pas de session.</p>
          {authMessage && <div className="modal-message show" role="status">{authMessage}</div>}
        </section>
      </dialog>
    </div>
  );
}

export default Accueil;
