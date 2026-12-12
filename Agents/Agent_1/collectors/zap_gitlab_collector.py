import io
import os
import re
import zipfile
from datetime import datetime, timezone
from pathlib import Path

import requests
from dotenv import load_dotenv

from collectors.base_collector import BaseCollector
from collectors.zap_collector import (
    MAX_ARTIFACT_BYTES,
    MAX_CANDIDATES,
    SECURITY_WORDS,
    ZAP_WORDS,
    is_zap_report,
)


# Nombre de pipelines analysés à chaque exécution
RUNS_LIMIT = 10

# Statuts GitLab qui indiquent qu'un pipeline / job est terminé
FINISHED = {
    "success": "success",
    "failed": "failure",
    "canceled": "cancelled",
    "skipped": "skipped"
}

# Signatures de ZAP dans le fichier .gitlab-ci.yml
ZAP_IN_CI = re.compile(
    r"zaproxy|owasp/zap|zap2docker"
    r"|zap-(?:baseline|full-scan|api-scan)\.py"
    r"|Jobs/DAST|Security/DAST|DAST\.gitlab-ci",
    re.IGNORECASE,
)


def parse_gitlab_date(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


class ZapGitLabCollector(BaseCollector):
    """Détecte automatiquement les scans OWASP ZAP dans GitLab CI
    et récupère leur état, leur rapport et leur artifact."""

    def __init__(self):
        load_dotenv()

        self.gitlab_url = os.getenv("GITLAB_URL")
        self.raw_project_id = os.getenv("GITLAB_PROJECT_ID")
        self.token = os.getenv("GITLAB_TOKEN")

        if not all([self.gitlab_url, self.raw_project_id, self.token]):
            raise ValueError("GitLab configuration is incomplete")

        self.api_url = (
            f"{self.gitlab_url.rstrip('/')}/api/v4/projects/"
            f"{self.raw_project_id}"
        )

        self.headers = {"PRIVATE-TOKEN": self.token}

        # Clé utilisée dans le fichier d'état (distincte de GitHub)
        self.project_id = f"gitlab:{self.raw_project_id}"

        self.artifacts_dir = (
            Path(__file__).resolve().parent.parent / "data" / "zap_artifacts"
        )

        self._ci_has_zap = None

    # ------------------------------------------------------------------
    # Pipelines
    # ------------------------------------------------------------------

    def collect(self):
        """Retourne les derniers pipelines (sans les jobs)."""

        response = requests.get(
            f"{self.api_url}/pipelines",
            headers=self.headers,
            params={
                "per_page": RUNS_LIMIT,
                "order_by": "id",
                "sort": "desc"
            },
            timeout=15
        )

        response.raise_for_status()

        return response.json()

    def is_finished(self, pipeline):

        return pipeline.get("status") in FINISHED

    # ------------------------------------------------------------------
    # Couche 1 : fichier .gitlab-ci.yml
    # ------------------------------------------------------------------

    def ci_file_has_zap(self):
        """Indique (avec cache) si .gitlab-ci.yml mentionne ZAP."""

        if self._ci_has_zap is not None:
            return self._ci_has_zap

        found = False

        try:
            project = requests.get(
                self.api_url, headers=self.headers, timeout=15
            )
            project.raise_for_status()

            branch = project.json().get("default_branch") or "main"

            response = requests.get(
                f"{self.api_url}/repository/files/.gitlab-ci.yml/raw",
                headers=self.headers,
                params={"ref": branch},
                timeout=15
            )

            if response.status_code != 404:
                response.raise_for_status()
                found = bool(ZAP_IN_CI.search(response.text))

        except requests.exceptions.RequestException as error:
            # Les couches jobs et artifacts restent utilisables
            print(f"Unable to read .gitlab-ci.yml: {error}")

        self._ci_has_zap = found
        return self._ci_has_zap

    # ------------------------------------------------------------------
    # Couche 2 : jobs / Couche 3 : artifacts
    # ------------------------------------------------------------------

    def get_pipeline_jobs(self, pipeline_id):

        response = requests.get(
            f"{self.api_url}/pipelines/{pipeline_id}/jobs",
            headers=self.headers,
            params={"per_page": 100},
            timeout=15
        )

        response.raise_for_status()

        return response.json()

    def has_artifacts(self, job):

        if job.get("artifacts_file"):
            return True

        return any(
            artifact.get("file_type") == "archive"
            for artifact in job.get("artifacts", [])
        )

    def artifacts_expired(self, job):

        expire = job.get("artifacts_expire_at")

        if not expire:
            return False

        try:
            return parse_gitlab_date(expire) < datetime.now(timezone.utc)
        except ValueError:
            return False

    def artifact_size(self, job):

        if job.get("artifacts_file"):
            return job["artifacts_file"].get("size", 0) or 0

        for artifact in job.get("artifacts", []):
            if artifact.get("file_type") == "archive":
                return artifact.get("size", 0) or 0

        return 0

    def select_candidates(self, jobs, zap_job_id):
        """Choisit, dans l'ordre, les jobs dont l'artifact sera ouvert."""

        priority = []
        secondary = []

        for job in jobs:

            if not self.has_artifacts(job) or self.artifacts_expired(job):
                continue

            if self.artifact_size(job) > MAX_ARTIFACT_BYTES:
                continue

            text = f"{job.get('name', '')} {job.get('stage', '')}"

            if job["id"] == zap_job_id or ZAP_WORDS.search(text):
                priority.append(job)

            elif SECURITY_WORDS.search(job.get("name", "")):
                secondary.append(job)

        return (priority + secondary)[:MAX_CANDIDATES]

    def download_artifact(self, job):

        response = requests.get(
            f"{self.api_url}/jobs/{job['id']}/artifacts",
            headers=self.headers,
            timeout=120
        )

        # 404 : artifact absent ou expiré
        if response.status_code in (404, 410):
            return None

        response.raise_for_status()

        return response.content

    def save_artifact(self, pipeline_id, job, zip_bytes):

        self.artifacts_dir.mkdir(parents=True, exist_ok=True)

        safe_name = re.sub(r"[^\w.\-]", "_", job.get("name", "job"))
        path = (
            self.artifacts_dir
            / f"gitlab_pipeline_{pipeline_id}_{safe_name}.zip"
        )

        path.write_bytes(zip_bytes)

        return str(path)

    # ------------------------------------------------------------------
    # Adaptation au format commun (même forme que GitHub)
    # ------------------------------------------------------------------

    def to_run(self, pipeline):

        status = pipeline.get("status")

        return {
            "id": pipeline["id"],
            "run_number": pipeline.get("iid"),
            "status": "completed" if status in FINISHED else status,
            "conclusion": FINISHED.get(status),
            "name": pipeline.get("name") or "GitLab CI pipeline",
            "path": ".gitlab-ci.yml",
            "head_branch": pipeline.get("ref"),
            "head_sha": pipeline.get("sha"),
            "event": pipeline.get("source"),
            "html_url": pipeline.get("web_url"),
            "created_at": pipeline["created_at"]
        }

    def to_job(self, job):

        status = job.get("status")

        return {
            "id": job["id"],
            "name": job.get("name"),
            "stage": job.get("stage"),
            "status": "completed" if status in FINISHED else status,
            "conclusion": FINISHED.get(status),
            "steps": [],
            "started_at": job.get("started_at"),
            "completed_at": job.get("finished_at"),
            "failure_reason": job.get("failure_reason"),
            "allow_failure": job.get("allow_failure")
        }

    def find_zap_job(self, jobs):

        for job in jobs:
            text = f"{job.get('name', '')} {job.get('stage', '')}"

            if ZAP_WORDS.search(text):
                return job

        return None

    # ------------------------------------------------------------------
    # Analyse complète d'un pipeline
    # ------------------------------------------------------------------

    def inspect_pipeline(self, pipeline):
        """Retourne les infos ZAP d'un pipeline, ou None si aucun ZAP."""

        pipeline_id = pipeline["id"]

        ci_has_zap = self.ci_file_has_zap()

        raw_jobs = self.get_pipeline_jobs(pipeline_id)
        raw_zap_job = self.find_zap_job(raw_jobs)

        # Job reconnu par son nom (avant la recherche dans les artifacts)
        job_found_by_name = raw_zap_job is not None

        candidates = self.select_candidates(
            raw_jobs, raw_zap_job["id"] if raw_zap_job else None
        )

        report = None
        report_file = None
        artifact_info = None
        saved_path = None
        files = []

        for job in candidates:

            zip_bytes = self.download_artifact(job)

            if zip_bytes is None:
                continue

            found = is_zap_report(zip_bytes)

            if not found:
                continue

            report_file, report = found

            with zipfile.ZipFile(io.BytesIO(zip_bytes)) as archive:
                files = archive.namelist()

            saved_path = self.save_artifact(pipeline_id, job, zip_bytes)

            artifact_info = {
                "id": job["id"],
                "name": f"{job.get('name')} (job artifacts)",
                "job_id": job["id"],
                "size_bytes": self.artifact_size(job),
                "created_at": job.get("finished_at"),
                "expires_at": job.get("artifacts_expire_at"),
                "expired": False,
                "download_url": f"{self.api_url}/jobs/{job['id']}/artifacts"
            }

            # Si le rapport est dans un autre job, c'est lui le job ZAP
            if raw_zap_job is None:
                raw_zap_job = job

            break

        # Aucun job ZAP et aucun rapport : pas de ZAP dans ce pipeline
        if not (raw_zap_job or report):
            return None

        detection = []

        if ci_has_zap:
            detection.append("ci_file")
        if job_found_by_name:
            detection.append("job")
        if report:
            detection.append("artifact_content")

        return {
            "platform": "gitlab",
            "run": self.to_run(pipeline),
            "repository": self.project_id,
            "zap_job": self.to_job(raw_zap_job) if raw_zap_job else None,
            "in_zap_workflow": ci_has_zap,
            "artifact": artifact_info,
            "artifact_files": files,
            "artifact_saved_path": saved_path,
            "report_file": report_file,
            "report": report,
            "detection": detection
        }