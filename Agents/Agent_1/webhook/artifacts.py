"""
Lecture des artifacts de jobs GitLab CI (rapports Trivy, SonarQube).

Chemin complet, dans l'ordre :

  1. Un webhook (Job Hook ou Pipeline Hook) ou le rattrapage arrive.
     `enqueue_artifact_jobs` regarde les jobs terminés et, pour chaque job qui
     correspond à une règle `artifact_rules` du client, dépose une livraison
     « artifact » dans l'inbox. La clé est déterministe (client, projet, job,
     règle) : le même job reçu par deux chemins ne crée qu'UNE livraison.

  2. Le worker traite cette livraison avec ses propres réessais (même mécanique
     que les autres livraisons). Une panne SonarQube ne retarde donc jamais les
     évènements d'échec de pipeline.

  3. `build_artifact_events` télécharge le fichier (API GitLab, token read_api),
     le lit selon le type de règle et renvoie des Event.

Règles de sécurité :
  - l'adresse du serveur SonarQube vient de la configuration du client, JAMAIS
    du fichier d'artifact (sinon un pipeline pourrait faire appeler n'importe
    quelle adresse avec notre token) ;
  - un fichier trop gros est refusé (max_bytes) ;
  - tout texte qui part dans un Event passe par le masquage des secrets.
"""

import json
import logging
import re
from datetime import datetime, timezone

from collectors.sonarqube_collector import SonarQubeCollector
from config.gitlab_config import ArtifactRule, GitLabClient, TRIVY_SEVERITIES
from models.event import Event
from normalizers.gitlab_normalizer import (
    _job_from_build,
    _job_from_job_hook,
    _project_web_url,
    parse_gitlab_time,
)
from normalizers.sonarqube_normalizer import SonarQubeNormalizer
from normalizers.trivy_normalizer import TrivyNormalizer
from utils.redaction import redact, redact_mapping

log = logging.getLogger("agent1.webhook.artifacts")

ARTIFACT_KIND = "artifact"

_TRIVY_RANK = {name: rank for rank, name in enumerate(TRIVY_SEVERITIES)}
# "HIGH" = sévérité de l'évènement quality gate : il passe devant tout et n'est jamais coupé par max_events
_SONAR_RANK = {"INFO": 0, "MINOR": 1, "MAJOR": 2, "CRITICAL": 3, "BLOCKER": 4, "HIGH": 5}
_SONAR_PROJECT_KEY = re.compile(r"^[A-Za-z0-9_.:\-]{1,400}$")
_ID_CHUNK = 500  # SQLite refuse trop de « ? » dans une requête


class ArtifactNotReady(RuntimeError):
    """Pas une vraie erreur : l'analyse SonarQube n'est pas encore terminée. On réessaiera."""


# ---------------------------------------------------------------------------
# 1. Du webhook vers des livraisons « artifact »
# ---------------------------------------------------------------------------

def jobs_from_delivery(kind: str, payload: dict) -> list[tuple[dict, dict]]:
    """
    Renvoie [(job, contexte)] pour les jobs d'un Pipeline Hook (kind "pipeline")
    ou d'un Job Hook (kind "build"), dans le format commun du normalizer GitLab.
    """
    if kind == "pipeline":
        attrs = payload.get("object_attributes") or {}
        project = payload.get("project") or {}
        web_url = _project_web_url(payload)
        ctx = {
            "project_id": project.get("id"),
            "project_path": project.get("path_with_namespace"),
            "project_web_url": web_url,
            "pipeline_id": attrs.get("id"),
            "branch": attrs.get("ref"),
            "commit_sha": attrs.get("sha"),
        }
        jobs = [_job_from_build(b) for b in payload.get("builds") or []]
        # Un job relancé apparaît plusieurs fois : seule la dernière tentative compte
        latest = {}
        for job in sorted(jobs, key=lambda j: j.get("id") or 0):
            latest[job.get("name")] = job
        return [(job, ctx) for job in latest.values()]

    if kind == "build":
        project = payload.get("project") or {}
        web_url = _project_web_url(payload)
        ctx = {
            "project_id": payload.get("project_id") or project.get("id"),
            "project_path": project.get("path_with_namespace") or payload.get("project_name"),
            "project_web_url": web_url,
            "pipeline_id": payload.get("pipeline_id"),
            "branch": payload.get("ref"),
            "commit_sha": payload.get("sha") or (payload.get("commit") or {}).get("sha"),
        }
        return [(_job_from_job_hook(payload), ctx)]

    return []


def enqueue_artifact_jobs(store, client: GitLabClient, kind: str, payload: dict, origin: str) -> int:
    """Dépose une livraison « artifact » par (job terminé × règle applicable). Renvoie le nombre de NOUVELLES."""
    if not client.artifact_rules:
        return 0

    created = 0
    for job, ctx in jobs_from_delivery(kind, payload):
        if not job.get("id") or not ctx.get("project_id"):
            continue
        for rule_index, rule in client.rules_for(job.get("name"), job.get("status")):
            key = f"artifact:{client.client_id}:{ctx['project_id']}:{job['id']}:{rule_index}"
            body = {
                "rule": rule.to_dict(),
                "job": {
                    "id": job["id"],
                    "name": job.get("name"),
                    "status": job.get("status"),
                    "stage": job.get("stage"),
                    "finished_at": job.get("finished_at"),
                    "environment": job.get("environment"),
                },
                "ctx": ctx,
            }
            if store.enqueue(key, client.client_id, ARTIFACT_KIND, body, origin=origin):
                created += 1
    return created


# ---------------------------------------------------------------------------
# 2. Traitement d'une livraison « artifact »
# ---------------------------------------------------------------------------

def default_sonar_factory(client: GitLabClient) -> SonarQubeCollector:
    settings = client.sonarqube
    return SonarQubeCollector({
        "client_id": client.client_id,
        "url": settings.url,
        "token": settings.token,
        "projects": [],
        "timeout": settings.timeout,
        "organization": settings.organization,
        "platform": settings.platform,
    })


def build_artifact_events(client: GitLabClient, data: dict, api, store, sonar_factory=None) -> list[Event]:
    """
    Télécharge et lit l'artifact décrit par `data` (le corps d'une livraison « artifact »).
    Renvoie les Event NOUVEAUX (ceux qui n'existent pas déjà), triés du plus grave au moins grave
    et limités à `rule.max_events`.

    Lève GitLabAPIError / ArtifactNotReady / requests.RequestException pour demander un réessai.
    Un fichier illisible (JSON invalide...) donne [] : réessayer ne le réparerait pas.
    """
    rule = ArtifactRule.from_dict(data["rule"])
    job, ctx = data["job"], data["ctx"]

    content = api.get_job_artifact(ctx["project_id"], job["id"], rule.path, rule.max_bytes)
    if content is None:
        log.info("[%s] job %s : pas d'artifact %s (absent ou expiré)", client.client_id, job["id"], rule.path)
        return []

    environment = job.get("environment") or client.environment
    timestamp = parse_gitlab_time(job.get("finished_at")) or datetime.now(timezone.utc)

    if rule.type == "trivy":
        events, rank = _trivy_events(client, content, ctx, rule, environment, timestamp), _TRIVY_RANK
    elif rule.type == "sonarqube":
        events, rank = _sonarqube_events(client, content, ctx, environment, timestamp, sonar_factory), _SONAR_RANK
    else:  # impossible : la configuration refuse les types inconnus
        raise ValueError(f"type d'artifact non géré : {rule.type}")

    events = [_finalize(event, client, ctx, job, rule) for event in events]
    return _keep_new_and_cap(events, store, rule.max_events, rank)


def _finalize(event: Event, client: GitLabClient, ctx: dict, job: dict, rule: ArtifactRule) -> Event:
    """Ajoute le contexte CI (d'où vient ce rapport) et masque les secrets."""
    web_url = ctx.get("project_web_url")
    event.details = redact_mapping(event.details)
    event.details["ci"] = {
        "client_id": client.client_id,
        "gitlab_project_id": ctx.get("project_id"),
        "project_path": ctx.get("project_path"),
        "pipeline_id": ctx.get("pipeline_id"),
        "job_id": job.get("id"),
        "job_name": job.get("name"),
        "job_url": f"{web_url}/-/jobs/{job.get('id')}" if web_url else None,
        "branch": ctx.get("branch"),
        "commit_sha": ctx.get("commit_sha"),
    }
    event.details["artifact"] = {"type": rule.type, "path": rule.path}
    event.message = redact(event.message)
    return event


def _keep_new_and_cap(events: list[Event], store, max_events: int, rank: dict) -> list[Event]:
    """On enlève ce qui existe déjà AVANT de limiter : sinon les mêmes N premiers reviendraient toujours."""
    ids = [e.id for e in events]
    known = set()
    for start in range(0, len(ids), _ID_CHUNK):
        known |= store.existing_event_ids(ids[start:start + _ID_CHUNK])

    seen, fresh = set(), []
    for event in events:
        if event.id not in known and event.id not in seen:
            seen.add(event.id)
            fresh.append(event)

    fresh.sort(key=lambda e: rank.get(str(e.severity).upper(), -1), reverse=True)
    if len(fresh) > max_events:
        log.warning("%d évènements nouveaux, seuls les %d plus graves sont gardés (max_events). "
                    "Le reste sera repris au prochain rapport.", len(fresh), max_events)
        fresh = fresh[:max_events]
    return fresh


# ---------------------------------------------------------------------------
# Trivy
# ---------------------------------------------------------------------------

def _trivy_events(client, content: bytes, ctx: dict, rule: ArtifactRule, environment, timestamp) -> list[Event]:
    try:
        report = json.loads(content)
    except ValueError:
        log.warning("[%s] %s n'est pas un JSON valide : ignoré", client.client_id, rule.path)
        return []
    if not isinstance(report, dict):
        log.warning("[%s] %s : un rapport Trivy est un objet JSON : ignoré", client.client_id, rule.path)
        return []

    events = TrivyNormalizer().normalize(
        report, environment=environment,
        client_id=client.client_id, project_id=ctx.get("project_id"), timestamp=timestamp,
    )
    minimum = _TRIVY_RANK[rule.min_severity]
    return [e for e in events if _TRIVY_RANK.get(str(e.severity).upper(), 0) >= minimum]


# ---------------------------------------------------------------------------
# SonarQube
# ---------------------------------------------------------------------------

def parse_report_task(text: str) -> dict:
    """
    Lit `.scannerwork/report-task.txt` (lignes cle=valeur) écrit par le scanner SonarQube :
        projectKey=..., serverUrl=..., dashboardUrl=..., ceTaskId=..., ceTaskUrl=...
    """
    info = {}
    for line in text.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            info[key.strip()] = value.strip()
    return info


def _sonarqube_events(client, content: bytes, ctx, environment, timestamp, sonar_factory) -> list[Event]:
    info = parse_report_task(content.decode("utf-8", errors="replace"))
    project_key = info.get("projectKey", "")
    task_id = info.get("ceTaskId", "")
    if not _SONAR_PROJECT_KEY.match(project_key):
        log.warning("[%s] report-task.txt sans projectKey valide : ignoré", client.client_id)
        return []

    # NB : info["serverUrl"] est volontairement ignoré (voir l'en-tête du fichier).
    collector = (sonar_factory or default_sonar_factory)(client)

    analysis_id = None
    if task_id:
        task = collector.collect_ce_task(task_id)
        status = task.get("status")
        if status in ("PENDING", "IN_PROGRESS"):
            raise ArtifactNotReady(f"analyse SonarQube {task_id} pas terminée ({status})")
        if status in ("FAILED", "CANCELED"):
            log.warning("[%s] analyse SonarQube %s : %s, rien à lire", client.client_id, task_id, status)
            return []
        analysis_id = task.get("analysisId")

    normalizer = SonarQubeNormalizer()
    events = normalizer.normalize_all(
        collector.collect_issues(project_key), client.client_id, project_key, environment
    )
    gate = collector.collect_quality_gate(project_key, analysis_id)
    events += normalizer.normalize_quality_gate(
        gate, client.client_id, project_key, analysis_id or task_id or "latest", environment, timestamp
    )
    return events
