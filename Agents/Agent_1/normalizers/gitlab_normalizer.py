"""
Normalisation des évènements GitLab CI en objets Event.

Le normaliseur lit désormais le message (payload) des webhooks GitLab :
  - "Pipeline Hook" (object_kind = "pipeline")
  - "Job Hook"      (object_kind = "build")

Les réponses de l'API REST (utilisées pour le rattrapage) sont d'abord
converties au format webhook par `pipeline_hook_from_api`, si bien qu'il
n'existe qu'un seul chemin de normalisation.

Règles anti faux positifs :
  - aucun évènement pour un état non terminal (created, pending, running...) ;
  - un job en échec autorisé (allow_failure) donne un évènement LOW, pas HIGH ;
  - le message dit « pipeline failed » seulement si le pipeline a échoué ;
  - si un pipeline échoue avec des jobs en échec, seuls les évènements de
    job sont produits (ils portent la cause) ; l'évènement de pipeline
    n'est produit que si aucun job n'explique l'échec (erreur YAML...) ;
  - les identifiants sont déterministes : le même job reçu par le Job Hook
    puis par le Pipeline Hook (ou par le rattrapage) donne le même id,
    ce qui permet à l'état anti-doublon de l'ignorer.
"""

from datetime import datetime, timezone

from models.event import Event
from normalizers.error_patterns import extract_error_info
from utils.redaction import redact

PIPELINE_TERMINAL = {"success", "failed", "canceled"}
JOB_TERMINAL = {"success", "failed", "canceled"}

INFRA_FAILURE_REASONS = {
    "runner_system_failure",
    "stuck_or_timeout_failure",
    "job_execution_timeout",
    "scheduler_failure",
    "data_integrity_failure",
    "runner_unsupported",
    "archived_failure",
    "unmet_prerequisites",
    "api_failure",
    "missing_dependency_failure",
    "stale_schedule",
    "forward_deployment_failure",
}

MAX_LOG_CHARS = 12000


def parse_gitlab_time(value) -> datetime | None:
    """Accepte '2016-08-12 15:23:28 UTC' (GitLab < 19) et l'ISO 8601 (GitLab 19+, API)."""
    if not value:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)

    text = str(value).strip()
    if text.endswith(" UTC"):
        text = text[:-4] + "+00:00"
    text = text.replace("Z", "+00:00")
    # "2016-08-12 15:23:28 +0200" -> "2016-08-12 15:23:28+02:00"
    if len(text) > 6 and text[-6] == " " and text[-5] in "+-" and text[-4:].isdigit():
        text = f"{text[:-6]}{text[-5:-2]}:{text[-2:]}"

    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _job_from_build(build: dict) -> dict:
    """Élément de `builds` d'un Pipeline Hook -> job commun."""
    env = build.get("environment") or {}
    return {
        "id": build.get("id"),
        "name": build.get("name"),
        "stage": build.get("stage"),
        "status": build.get("status"),
        "created_at": build.get("created_at"),
        "started_at": build.get("started_at"),
        "finished_at": build.get("finished_at"),
        "duration": build.get("duration"),
        "failure_reason": build.get("failure_reason"),
        "allow_failure": bool(build.get("allow_failure")),
        "environment": env.get("name") if isinstance(env, dict) else None,
        "runner": (build.get("runner") or {}).get("description"),
    }


def _job_from_job_hook(payload: dict) -> dict:
    env = payload.get("environment") or {}
    return {
        "id": payload.get("build_id"),
        "name": payload.get("build_name"),
        "stage": payload.get("build_stage"),
        "status": payload.get("build_status"),
        "created_at": payload.get("build_created_at"),
        "started_at": payload.get("build_started_at"),
        "finished_at": payload.get("build_finished_at"),
        "duration": payload.get("build_duration"),
        "failure_reason": payload.get("build_failure_reason"),
        "allow_failure": bool(payload.get("build_allow_failure")),
        "environment": env.get("name") if isinstance(env, dict) else None,
        "runner": (payload.get("runner") or {}).get("description"),
    }


def _project_web_url(payload: dict) -> str | None:
    project = payload.get("project") or {}
    repository = payload.get("repository") or {}
    url = project.get("web_url") or repository.get("homepage")
    return url.rstrip("/") if url else None


class GitLabNormalizer:

    # ------------------------------------------------------------ entrées

    def normalize_pipeline_hook(
        self,
        payload: dict,
        client_id: str,
        environment: str = "unknown",
        emit_success: bool = True,
        job_logs: dict | None = None,
        origin: str = "webhook",
    ) -> list[Event]:
        attrs = payload.get("object_attributes") or {}
        status = attrs.get("status")
        if status not in PIPELINE_TERMINAL:
            return []

        project = payload.get("project") or {}
        web_url = _project_web_url(payload)
        ctx = {
            "client_id": client_id,
            "environment": environment,
            "origin": origin,
            "project_id": project.get("id"),
            "project_path": project.get("path_with_namespace"),
            "project_web_url": web_url,
            "pipeline_id": attrs.get("id"),
            "pipeline_iid": attrs.get("iid"),
            "pipeline_status": status,
            "pipeline_source": attrs.get("source"),
            "pipeline_url": attrs.get("url") or (f"{web_url}/-/pipelines/{attrs.get('id')}" if web_url else None),
            "branch": attrs.get("ref"),
            "is_tag": bool(attrs.get("tag")),
            "commit_sha": attrs.get("sha"),
            "commit_title": (payload.get("commit") or {}).get("title"),
        }

        jobs = [_job_from_build(b) for b in payload.get("builds") or []]
        # Un job relancé apparaît plusieurs fois : on ne garde que la dernière tentative par nom
        latest = {}
        for job in sorted(jobs, key=lambda j: j.get("id") or 0):
            latest[job.get("name")] = job
        failed_jobs = [j for j in latest.values() if j.get("status") == "failed"]

        logs = job_logs or {}
        events = [
            self._job_event(job, ctx, logs.get(job["id"]) or logs.get(str(job["id"])))
            for job in failed_jobs
        ]

        blocking_failures = [j for j in failed_jobs if not j["allow_failure"]]

        if status == "failed" and not blocking_failures:
            events.append(self._pipeline_event(ctx, attrs, "PIPELINE_FAILURE", "HIGH"))
        elif status == "canceled":
            events.append(self._pipeline_event(ctx, attrs, "PIPELINE_CANCELED", "LOW"))
        elif status == "success" and emit_success:
            events.append(self._pipeline_event(ctx, attrs, "PIPELINE_SUCCESS", "INFO"))

        return events

    def normalize_job_hook(
        self,
        payload: dict,
        client_id: str,
        environment: str = "unknown",
        job_log: str | None = None,
        origin: str = "webhook",
    ) -> list[Event]:
        job = _job_from_job_hook(payload)
        # Seul un échec produit un évènement ; le succès d'un job isolé est du bruit
        if job["status"] != "failed":
            return []

        web_url = _project_web_url(payload)
        commit = payload.get("commit") or {}
        project = payload.get("project") or {}
        ctx = {
            "client_id": client_id,
            "environment": environment,
            "origin": origin,
            "project_id": payload.get("project_id") or project.get("id"),
            "project_path": project.get("path_with_namespace") or payload.get("project_name"),
            "project_web_url": web_url,
            "pipeline_id": payload.get("pipeline_id") or commit.get("id"),
            "pipeline_iid": None,
            "pipeline_status": None,  # inconnu à ce stade : le pipeline peut encore tourner
            "pipeline_source": None,
            "pipeline_url": f"{web_url}/-/pipelines/{payload.get('pipeline_id')}" if web_url else None,
            "branch": payload.get("ref"),
            "is_tag": bool(payload.get("tag")),
            "commit_sha": payload.get("sha") or commit.get("sha"),
            "commit_title": (commit.get("message") or "").split("\n", 1)[0] or None,
        }
        return [self._job_event(job, ctx, job_log)]

    def normalize(self, pipeline: dict, client_id: str = "default", project_id=None,
                  environment: str = "unknown") -> list[Event]:
        """Compatibilité avec l'ancien mode pull : pipeline API enrichi de `jobs` (et `trace`)."""
        payload = pipeline_hook_from_api(pipeline, pipeline.get("jobs", []), project_id)
        logs = {job["id"]: job.get("trace") for job in pipeline.get("jobs", []) if job.get("trace")}
        return self.normalize_pipeline_hook(
            payload, client_id, environment, job_logs=logs, origin="api"
        )

    # ------------------------------------------------------------ construction

    def _job_event(self, job: dict, ctx: dict, log: str | None) -> Event:
        log = redact(log[-MAX_LOG_CHARS:]) if log else ""
        error_info = extract_error_info(log)
        failure_reason = job.get("failure_reason")

        if failure_reason in INFRA_FAILURE_REASONS:
            event_type = "CI_INFRA_FAILURE"
            if error_info["error_type"] in ("UnknownError", "JobExitCode"):
                error_info["error_type"] = failure_reason
                error_info["error_message"] = f"GitLab failure reason: {failure_reason}"
        else:
            event_type = "JOB_FAILURE"

        error_info["error_message"] = redact(error_info["error_message"])

        allowed = job.get("allow_failure", False)
        severity = "LOW" if allowed else "HIGH"
        if allowed:
            event_type += "_ALLOWED"

        web_url = ctx.get("project_web_url")
        timestamp = (
            parse_gitlab_time(job.get("finished_at"))
            or parse_gitlab_time(job.get("created_at"))
            or datetime.now(timezone.utc)
        )

        return Event(
            id=f"gitlab:{ctx['client_id']}:{ctx['project_id']}:job:{job['id']}:{job['status']}",
            timestamp=timestamp,
            source="GITLAB",
            component=job.get("name") or "unknown-job",
            environment=job.get("environment") or ctx["environment"],
            event_type=event_type,
            severity=severity,
            message=self._job_message(job, ctx, error_info, allowed),
            status="NEW",
            details={
                **self._common_details(ctx),
                "job_id": job.get("id"),
                "job_name": job.get("name"),
                "stage": job.get("stage"),
                "job_status": job.get("status"),
                "job_url": f"{web_url}/-/jobs/{job.get('id')}" if web_url else None,
                "allow_failure": allowed,
                "failure_reason": failure_reason,
                "duration": job.get("duration"),
                "runner": job.get("runner"),
                "error_type": error_info["error_type"],
                "error_message": error_info["error_message"],
                "test_name": error_info["test_name"],
                "file": error_info["file"],
                "line": error_info["line"],
                "language": error_info["language"],
                "log_available": bool(log),
                "error_log": log,
            },
        )

    def _pipeline_event(self, ctx: dict, attrs: dict, event_type: str, severity: str) -> Event:
        timestamp = (
            parse_gitlab_time(attrs.get("finished_at"))
            or parse_gitlab_time(attrs.get("created_at"))
            or datetime.now(timezone.utc)
        )
        kind = "tag" if ctx["is_tag"] else "branch"
        message = (
            f"Pipeline {ctx['pipeline_id']} on {kind} '{ctx['branch']}' "
            f"of {ctx['project_path'] or ctx['project_id']} is {ctx['pipeline_status']}."
        )
        if event_type == "PIPELINE_FAILURE":
            message += " No failed job explains the failure (configuration or YAML error is likely)."

        return Event(
            id=f"gitlab:{ctx['client_id']}:{ctx['project_id']}:pipeline:{ctx['pipeline_id']}:{ctx['pipeline_status']}",
            timestamp=timestamp,
            source="GITLAB",
            component="CI/CD",
            environment=ctx["environment"],
            event_type=event_type,
            severity=severity,
            message=message,
            status="NEW",
            details={
                **self._common_details(ctx),
                "duration": attrs.get("duration"),
                "detailed_status": attrs.get("detailed_status"),
            },
        )

    @staticmethod
    def _common_details(ctx: dict) -> dict:
        return {
            "client_id": ctx["client_id"],
            "project_id": ctx["project_id"],
            "project_path": ctx["project_path"],
            "pipeline_id": ctx["pipeline_id"],
            "pipeline_iid": ctx["pipeline_iid"],
            "pipeline_status": ctx["pipeline_status"],
            "pipeline_source": ctx["pipeline_source"],
            "pipeline_url": ctx["pipeline_url"],
            "branch": ctx["branch"],
            "is_tag": ctx["is_tag"],
            "commit_sha": ctx["commit_sha"],
            "commit_title": redact(ctx["commit_title"]),
            "origin": ctx["origin"],
        }

    @staticmethod
    def _job_message(job: dict, ctx: dict, error_info: dict, allowed: bool) -> str:
        message = (
            f"Job '{job.get('name')}' (stage '{job.get('stage')}') failed"
            f"{' (allowed to fail)' if allowed else ''} "
            f"in pipeline {ctx['pipeline_id']} on '{ctx['branch']}'."
        )
        if ctx.get("pipeline_status") == "failed":
            message += " The pipeline failed."
        if error_info["error_type"] != "UnknownError":
            message += f" Error: {error_info['error_type']}: {error_info['error_message']}"
            if not message.endswith("."):
                message += "."
        if error_info["test_name"]:
            message += f" Test: {error_info['test_name']}."
        if error_info["file"]:
            message += f" File: {error_info['file']}, line {error_info['line']}."
        return message


# ---------------------------------------------------------------- adaptateur API -> webhook

def pipeline_hook_from_api(pipeline: dict, jobs: list[dict], project_id=None, project: dict | None = None) -> dict:
    """Construit un payload au format « Pipeline Hook » à partir des réponses de l'API v4."""
    web_url = pipeline.get("web_url") or ""
    project_web_url = web_url.split("/-/pipelines/")[0] if "/-/pipelines/" in web_url else None
    project = project or {}
    return {
        "object_kind": "pipeline",
        "object_attributes": {
            "id": pipeline.get("id"),
            "iid": pipeline.get("iid"),
            "ref": pipeline.get("ref"),
            "tag": pipeline.get("tag", False),
            "sha": pipeline.get("sha"),
            "source": pipeline.get("source"),
            "status": pipeline.get("status"),
            "detailed_status": (pipeline.get("detailed_status") or {}).get("text")
            if isinstance(pipeline.get("detailed_status"), dict) else pipeline.get("detailed_status"),
            "created_at": pipeline.get("created_at"),
            "finished_at": pipeline.get("finished_at"),
            "duration": pipeline.get("duration"),
            "url": web_url or None,
        },
        "project": {
            "id": project.get("id") or pipeline.get("project_id") or project_id,
            "path_with_namespace": project.get("path_with_namespace"),
            "web_url": project.get("web_url") or project_web_url,
        },
        "builds": [
            {
                "id": job.get("id"),
                "name": job.get("name"),
                "stage": job.get("stage"),
                "status": job.get("status"),
                "created_at": job.get("created_at"),
                "started_at": job.get("started_at"),
                "finished_at": job.get("finished_at"),
                "duration": job.get("duration"),
                "failure_reason": job.get("failure_reason"),
                "allow_failure": job.get("allow_failure", False),
                "environment": None,
                "runner": job.get("runner"),
            }
            for job in jobs
        ],
    }
