"""
Configuration multi-clients du récepteur de webhooks GitLab.

Chaque client possède :
  - son propre secret de webhook (signing token recommandé, secret token
    accepté en repli) ;
  - la liste des projets GitLab autorisés ;
  - en option un token read_api, utilisé uniquement pour récupérer le log
    complet d'un job en échec et pour le rattrapage par l'API.

Les valeurs sensibles ne sont jamais écrites dans le JSON : on y met des
références ${VARIABLE} (obligatoire) ou ${VARIABLE:-defaut} (facultative),
résolues depuis l'environnement / le fichier .env.
"""

import json
import logging
import os
import re
from dataclasses import asdict, dataclass, field
from fnmatch import fnmatchcase
from pathlib import Path

from dotenv import load_dotenv

log = logging.getLogger("agent1.config")

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(dotenv_path=BASE_DIR / ".env")

DEFAULT_CONFIG_PATH = Path(__file__).parent / "gitlab_clients.json"

_ENV_PATTERN = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")
_CLIENT_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


# --------------------------------------------------------------------------
# Artifacts de jobs CI (rapports Trivy, SonarQube...)
# --------------------------------------------------------------------------

SUPPORTED_ARTIFACT_TYPES = ("trivy", "sonarqube")
ARTIFACT_JOB_STATUSES = ("success", "failed")
TRIVY_SEVERITIES = ("UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL")  # du moins grave au plus grave
DEFAULT_ARTIFACT_MAX_BYTES = 20 * 1024 * 1024
DEFAULT_ARTIFACT_MAX_EVENTS = 500


@dataclass(frozen=True)
class ArtifactRule:
    """
    Une règle dit : « quand un job dont le nom correspond à `job_name` se termine,
    télécharger le fichier `path` de ses artifacts et le lire comme un rapport `type` ».
    """
    job_name: str                      # motif avec jokers : "trivy*", "container-scan"
    path: str                          # chemin DANS les artifacts : "trivy-report.json"
    type: str                          # "trivy" | "sonarqube"
    when: tuple[str, ...] = ("success", "failed")
    min_severity: str = "MEDIUM"       # Trivy seulement : en dessous, pas d'Event
    max_bytes: int = DEFAULT_ARTIFACT_MAX_BYTES
    max_events: int = DEFAULT_ARTIFACT_MAX_EVENTS

    def matches(self, job_name: str | None, job_status: str | None) -> bool:
        return bool(job_name) and job_status in self.when and fnmatchcase(job_name, self.job_name)

    def to_dict(self) -> dict:
        data = asdict(self)
        data["when"] = list(self.when)
        return data

    @classmethod
    def from_dict(cls, raw: dict) -> "ArtifactRule":
        return cls(
            job_name=raw["job_name"],
            path=raw["path"],
            type=raw["type"],
            when=tuple(raw.get("when") or ARTIFACT_JOB_STATUSES),
            min_severity=raw.get("min_severity", "MEDIUM"),
            max_bytes=int(raw.get("max_bytes", DEFAULT_ARTIFACT_MAX_BYTES)),
            max_events=int(raw.get("max_events", DEFAULT_ARTIFACT_MAX_EVENTS)),
        )


@dataclass(frozen=True)
class SonarQubeSettings:
    """Serveur SonarQube du client. L'adresse vient d'ici, JAMAIS d'un fichier d'artifact."""
    url: str
    token: str
    platform: str = "server"           # "server" ou "cloud"
    organization: str | None = None
    timeout: int = 30

    def __repr__(self) -> str:
        return f"SonarQubeSettings(url={self.url!r}, platform={self.platform!r}, token=set)"


def _parse_artifact_rule(client_id: str, raw: dict) -> ArtifactRule:
    where = f"[{client_id}] artifact_rules"
    job_name = str(raw.get("job_name") or "").strip()
    path = str(raw.get("path") or "").strip()
    rule_type = str(raw.get("type") or "").strip().lower()

    if not job_name:
        raise ValueError(f"{where} : job_name manquant")
    if rule_type not in SUPPORTED_ARTIFACT_TYPES:
        raise ValueError(f"{where} : type {rule_type!r} inconnu (types possibles : {', '.join(SUPPORTED_ARTIFACT_TYPES)})")
    # Le chemin est relatif au dossier d'artifacts : pas de /, pas de .., pas de caractères bizarres
    parts = path.split("/")
    if (not path or path.startswith("/") or "\\" in path or ".." in parts or "" in parts
            or any(ord(c) < 32 for c in path)):
        raise ValueError(f"{where} : path invalide {path!r} (chemin relatif, sans '..')")

    when = tuple(str(w).strip().lower() for w in (raw.get("when") or ARTIFACT_JOB_STATUSES))
    if not when or any(w not in ARTIFACT_JOB_STATUSES for w in when):
        raise ValueError(f"{where} : when doit contenir {' et/ou '.join(ARTIFACT_JOB_STATUSES)}")

    min_severity = str(raw.get("min_severity") or "MEDIUM").upper()
    if min_severity not in TRIVY_SEVERITIES:
        raise ValueError(f"{where} : min_severity doit être parmi {', '.join(TRIVY_SEVERITIES)}")

    max_bytes = int(raw.get("max_bytes") or DEFAULT_ARTIFACT_MAX_BYTES)
    max_events = int(raw.get("max_events") or DEFAULT_ARTIFACT_MAX_EVENTS)
    if max_bytes <= 0 or max_events <= 0:
        raise ValueError(f"{where} : max_bytes et max_events doivent être positifs")

    return ArtifactRule(job_name, path, rule_type, when, min_severity, max_bytes, max_events)


def _parse_sonarqube(client_id: str, raw) -> SonarQubeSettings | None:
    if not raw:
        return None
    url = str(raw.get("url") or "").strip().rstrip("/")
    token = str(raw.get("token") or "").strip()
    if not url and not token:
        return None  # variables facultatives non remplies : SonarQube non configuré
    if not url.startswith(("https://", "http://")) or not token:
        raise ValueError(f"[{client_id}] sonarqube : url (http/https) et token sont tous les deux requis")
    platform = str(raw.get("platform") or "server").lower()
    if platform not in ("server", "cloud"):
        raise ValueError(f"[{client_id}] sonarqube : platform doit être 'server' ou 'cloud'")
    return SonarQubeSettings(
        url=url, token=token, platform=platform,
        organization=(raw.get("organization") or None),
        timeout=int(raw.get("timeout") or 30),
    )


@dataclass(frozen=True)
class GitLabClient:
    client_id: str
    gitlab_url: str
    projects: frozenset[str]
    signing_tokens: tuple[str, ...] = ()
    secret_tokens: tuple[str, ...] = ()
    api_token: str | None = None
    environment: str = "unknown"
    fetch_job_logs: bool = True
    emit_success: bool = True
    artifact_rules: tuple[ArtifactRule, ...] = ()
    sonarqube: SonarQubeSettings | None = None

    @property
    def api_url(self) -> str:
        return f"{self.gitlab_url}/api/v4"

    @property
    def can_call_api(self) -> bool:
        return bool(self.api_token)

    def allows_project(self, project_id) -> bool:
        return str(project_id) in self.projects

    def rules_for(self, job_name: str | None, job_status: str | None) -> list[tuple[int, ArtifactRule]]:
        """Règles d'artifact applicables à ce job, avec leur numéro (utile pour une clé stable)."""
        return [(i, r) for i, r in enumerate(self.artifact_rules) if r.matches(job_name, job_status)]

    # Ne jamais exposer les secrets dans un repr / un log
    def __repr__(self) -> str:
        return (
            f"GitLabClient(client_id={self.client_id!r}, "
            f"gitlab_url={self.gitlab_url!r}, projects={sorted(self.projects)}, "
            f"signing_tokens={len(self.signing_tokens)}, "
            f"secret_tokens={len(self.secret_tokens)}, "
            f"api_token={'set' if self.api_token else 'none'}, "
            f"artifact_rules={len(self.artifact_rules)})"
        )


def _resolve(value):
    if isinstance(value, dict):
        return {k: _resolve(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_resolve(v) for v in value]
    if isinstance(value, str):

        def replace(match):
            name, default = match.group(1), match.group(2)
            resolved = os.getenv(name)
            if resolved is None or resolved == "":
                if default is not None:
                    return default
                raise ValueError(f"Variable d'environnement manquante : {name}")
            return resolved

        return _ENV_PATTERN.sub(replace, value)
    return value


def _clean_list(values) -> tuple[str, ...]:
    if values is None:
        return ()
    if isinstance(values, str):
        values = [values]
    return tuple(v.strip() for v in values if isinstance(v, str) and v.strip())


def _keep_usable_rules(client_id, rules, api_token, sonarqube) -> tuple[ArtifactRule, ...]:
    """
    Une règle inutilisable (pas de token read_api, pas de SonarQube configuré) est
    désactivée avec un avertissement au démarrage, plutôt que d'empêcher tout l'agent
    de démarrer : les webhooks classiques continuent de fonctionner.
    """
    if rules and not api_token:
        log.warning("[%s] artifact_rules ignorées : il faut un api_token (read_api) pour télécharger les artifacts",
                    client_id)
        return ()
    usable = []
    for rule in rules:
        if rule.type == "sonarqube" and sonarqube is None:
            log.warning("[%s] règle sonarqube (%s) ignorée : bloc 'sonarqube' (url + token) non rempli",
                        client_id, rule.job_name)
            continue
        usable.append(rule)
    return tuple(usable)


def _parse_client(raw: dict) -> GitLabClient:
    client_id = raw.get("client_id", "")
    if not _CLIENT_ID_PATTERN.match(client_id):
        raise ValueError(
            f"client_id invalide : {client_id!r} "
            "(lettres, chiffres, '-' et '_' uniquement)"
        )

    gitlab_url = (raw.get("gitlab_url") or "").rstrip("/")
    if not gitlab_url.startswith(("https://", "http://")):
        raise ValueError(f"[{client_id}] gitlab_url invalide")

    projects = frozenset(str(p).strip() for p in raw.get("projects", []) if str(p).strip())
    if not projects:
        raise ValueError(f"[{client_id}] au moins un projet GitLab est requis")

    signing = _clean_list(raw.get("signing_tokens"))
    secrets = _clean_list(raw.get("secret_tokens"))
    if not signing and not secrets:
        raise ValueError(
            f"[{client_id}] un signing token ou un secret token est obligatoire : "
            "un webhook non authentifié est refusé"
        )

    api_token = (raw.get("api_token") or "").strip() or None

    sonarqube = _parse_sonarqube(client_id, raw.get("sonarqube"))
    rules = tuple(_parse_artifact_rule(client_id, r) for r in raw.get("artifact_rules") or [])
    rules = _keep_usable_rules(client_id, rules, api_token, sonarqube)

    return GitLabClient(
        client_id=client_id,
        gitlab_url=gitlab_url,
        projects=projects,
        signing_tokens=signing,
        secret_tokens=secrets,
        api_token=api_token,
        environment=raw.get("environment") or "unknown",
        fetch_job_logs=bool(raw.get("fetch_job_logs", True)),
        emit_success=bool(raw.get("emit_success", True)),
        artifact_rules=rules,
        sonarqube=sonarqube,
    )


def load_gitlab_clients(config_path: str | Path | None = None) -> dict[str, GitLabClient]:
    path = Path(config_path or os.getenv("GITLAB_CLIENTS_FILE") or DEFAULT_CONFIG_PATH)

    with open(path, "r", encoding="utf-8") as file:
        raw = json.load(file)

    clients = {}
    for item in _resolve(raw).get("clients", []):
        client = _parse_client(item)
        if client.client_id in clients:
            raise ValueError(f"client_id en double : {client.client_id}")
        clients[client.client_id] = client

    if not clients:
        raise ValueError("Aucun client GitLab configuré.")

    return clients
