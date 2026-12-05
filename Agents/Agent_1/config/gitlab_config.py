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
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(dotenv_path=BASE_DIR / ".env")

DEFAULT_CONFIG_PATH = Path(__file__).parent / "gitlab_clients.json"

_ENV_PATTERN = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")
_CLIENT_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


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

    @property
    def api_url(self) -> str:
        return f"{self.gitlab_url}/api/v4"

    @property
    def can_call_api(self) -> bool:
        return bool(self.api_token)

    def allows_project(self, project_id) -> bool:
        return str(project_id) in self.projects

    # Ne jamais exposer les secrets dans un repr / un log
    def __repr__(self) -> str:
        return (
            f"GitLabClient(client_id={self.client_id!r}, "
            f"gitlab_url={self.gitlab_url!r}, projects={sorted(self.projects)}, "
            f"signing_tokens={len(self.signing_tokens)}, "
            f"secret_tokens={len(self.secret_tokens)}, "
            f"api_token={'set' if self.api_token else 'none'})"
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
