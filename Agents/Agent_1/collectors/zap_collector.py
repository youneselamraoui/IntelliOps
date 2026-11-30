import base64
import io
import json
import re
import zipfile
from pathlib import Path

import requests
from dotenv import load_dotenv
import os

from collectors.base_collector import BaseCollector


# Nombre de runs analysés à chaque exécution
RUNS_LIMIT = 10

# Artifacts plus gros que cette taille ne sont pas téléchargés
MAX_ARTIFACT_BYTES = 50 * 1024 * 1024

# Nombre maximum d'artifacts téléchargés par run pour trouver le rapport
MAX_CANDIDATES = 5

# Signatures de ZAP dans un fichier de workflow
ZAP_IN_WORKFLOW = re.compile(
    r"zaproxy/action-(?:baseline|full-scan|api-scan)"
    r"|owasp/zap|zaproxy/zap|ghcr\.io/zaproxy"
    r"|zap-(?:baseline|full-scan|api-scan)\.py",
    re.IGNORECASE,
)

# Mots qui trahissent un job, une étape ou un artifact ZAP
ZAP_WORDS = re.compile(r"zap|owasp|dast", re.IGNORECASE)

# Noms d'artifact "ambigus" qui peuvent contenir un rapport de sécurité
SECURITY_WORDS = re.compile(
    r"security|report|scan|result|audit", re.IGNORECASE
)


def find_zap_job(jobs):
    """Retourne le job dont le nom ou une étape mentionne ZAP."""

    for job in jobs:

        if ZAP_WORDS.search(job.get("name", "")):
            return job

        for step in job.get("steps", []):
            if ZAP_WORDS.search(step.get("name", "")):
                return job

    return None


def is_zap_report(zip_bytes):
    """Retourne (nom_fichier, rapport) si le zip contient un rapport ZAP JSON."""

    try:
        archive = zipfile.ZipFile(io.BytesIO(zip_bytes))
    except zipfile.BadZipFile:
        return None

    with archive:
        for name in archive.namelist():

            if not name.lower().endswith(".json"):
                continue

            try:
                data = json.loads(archive.read(name))
            except ValueError:
                continue

            if isinstance(data, dict) and (
                "ZAP" in str(data.get("@programName", ""))
                or ("site" in data and "@version" in data)
            ):
                return name, data

    return None


class ZapCollector(BaseCollector):
    """Détecte automatiquement les scans OWASP ZAP dans GitHub Actions
    et récupère leur état, leur rapport et leur artifact."""

    def __init__(self):
        load_dotenv()

        self.owner = os.getenv("GITHUB_OWNER")
        self.repo = os.getenv("GITHUB_REPO")
        self.token = os.getenv("GITHUB_TOKEN")
        self.api_base = os.getenv(
            "GITHUB_API_URL", "https://api.github.com"
        ).rstrip("/")

        if not all([self.owner, self.repo, self.token]):
            raise ValueError("GitHub configuration is incomplete")

        self.project_id = f"{self.owner}/{self.repo}"
        self.repo_url = f"{self.api_base}/repos/{self.owner}/{self.repo}"

        self.headers = {
            "Authorization": f"Bearer {self.token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28"
        }

        # Les artifacts téléchargés sont conservés ici
        self.artifacts_dir = (
            Path(__file__).resolve().parent.parent / "data" / "zap_artifacts"
        )

        self._zap_workflows = None

    # ------------------------------------------------------------------
    # Runs
    # ------------------------------------------------------------------

    def collect(self):
        """Retourne les derniers runs, tous workflows confondus."""

        response = requests.get(
            f"{self.repo_url}/actions/runs",
            headers=self.headers,
            params={"per_page": RUNS_LIMIT},
            timeout=15
        )

        response.raise_for_status()

        return response.json().get("workflow_runs", [])

    # ------------------------------------------------------------------
    # Couche 1 : fichiers de workflow
    # ------------------------------------------------------------------

    def get_zap_workflows(self):
        """Liste (avec cache) les workflows qui contiennent ZAP."""

        if self._zap_workflows is not None:
            return self._zap_workflows

        found = []

        try:
            response = requests.get(
                f"{self.repo_url}/contents/.github/workflows",
                headers=self.headers,
                timeout=15
            )

            if response.status_code == 404:
                self._zap_workflows = []
                return self._zap_workflows

            response.raise_for_status()

            for item in response.json():

                if item["type"] != "file" or not item["name"].endswith(
                    (".yml", ".yaml")
                ):
                    continue

                file_response = requests.get(
                    item["url"], headers=self.headers, timeout=15
                )
                file_response.raise_for_status()

                text = base64.b64decode(
                    file_response.json()["content"]
                ).decode("utf-8")

                if not ZAP_IN_WORKFLOW.search(text):
                    continue

                # Noms d'artifact déclarés (indices seulement)
                names = re.findall(
                    r"artifact_name:\s*['\"]?([\w.\-]+)", text
                )
                names += re.findall(
                    r"upload-artifact@[^\n]*\n(?:[^\n]*\n){0,6}?"
                    r"\s+name:\s*['\"]?([\w.\-]+)",
                    text
                )

                found.append({
                    "path": item["path"],
                    "artifact_names": sorted(set(names))
                })

        except requests.exceptions.RequestException as error:
            # Les couches jobs et artifacts restent utilisables
            print(f"Unable to read GitHub workflow files: {error}")

        self._zap_workflows = found
        return self._zap_workflows

    # ------------------------------------------------------------------
    # Couche 2 : jobs / Couche 3 : artifacts
    # ------------------------------------------------------------------

    def get_run_jobs(self, run_id):

        response = requests.get(
            f"{self.repo_url}/actions/runs/{run_id}/jobs",
            headers=self.headers,
            params={"per_page": 100, "filter": "latest"},
            timeout=15
        )

        response.raise_for_status()

        return response.json().get("jobs", [])

    def list_artifacts(self, run_id):

        response = requests.get(
            f"{self.repo_url}/actions/runs/{run_id}/artifacts",
            headers=self.headers,
            params={"per_page": 100},
            timeout=15
        )

        response.raise_for_status()

        return response.json().get("artifacts", [])

    def select_candidates(self, artifacts, declared_names, has_hint):
        """Choisit, dans l'ordre, les artifacts à ouvrir."""

        priority = []
        secondary = []

        for artifact in artifacts:

            if artifact.get("expired"):
                continue

            if artifact.get("size_in_bytes", 0) > MAX_ARTIFACT_BYTES:
                continue

            name = artifact["name"]

            if ZAP_WORDS.search(name) or name in declared_names:
                priority.append(artifact)

            elif has_hint or SECURITY_WORDS.search(name):
                secondary.append(artifact)

        return (priority + secondary)[:MAX_CANDIDATES]

    def download_artifact(self, artifact):

        response = requests.get(
            artifact["archive_download_url"],
            headers=self.headers,
            timeout=120
        )

        # 404 : introuvable, 410 : expiré
        if response.status_code in (404, 410):
            return None

        response.raise_for_status()

        return response.content

    def save_artifact(self, run_id, artifact_name, zip_bytes):

        self.artifacts_dir.mkdir(parents=True, exist_ok=True)

        safe_name = re.sub(r"[^\w.\-]", "_", artifact_name)
        path = self.artifacts_dir / f"run_{run_id}_{safe_name}.zip"

        path.write_bytes(zip_bytes)

        return str(path)

    # ------------------------------------------------------------------
    # Analyse complète d'un run
    # ------------------------------------------------------------------

    def inspect_run(self, run):
        """Retourne les infos ZAP d'un run, ou None si aucun ZAP détecté."""

        run_id = run["id"]

        zap_workflows = self.get_zap_workflows()
        workflow_paths = {workflow["path"] for workflow in zap_workflows}
        declared_names = {
            name
            for workflow in zap_workflows
            for name in workflow["artifact_names"]
        }

        in_zap_workflow = run.get("path") in workflow_paths

        zap_job = find_zap_job(self.get_run_jobs(run_id))

        artifacts = self.list_artifacts(run_id)

        candidates = self.select_candidates(
            artifacts,
            declared_names,
            has_hint=bool(zap_job or in_zap_workflow)
        )

        report = None
        report_file = None
        artifact_info = None
        saved_path = None
        files = []

        for artifact in candidates:

            zip_bytes = self.download_artifact(artifact)

            if zip_bytes is None:
                continue

            found = is_zap_report(zip_bytes)

            if not found:
                continue

            report_file, report = found

            with zipfile.ZipFile(io.BytesIO(zip_bytes)) as archive:
                files = archive.namelist()

            saved_path = self.save_artifact(
                run_id, artifact["name"], zip_bytes
            )

            artifact_info = {
                "id": artifact.get("id"),
                "name": artifact["name"],
                "size_bytes": artifact.get("size_in_bytes"),
                "created_at": artifact.get("created_at"),
                "expires_at": artifact.get("expires_at"),
                "expired": artifact.get("expired", False),
                "download_url": artifact.get("archive_download_url")
            }

            break

        # Aucun signe de ZAP dans ce run
        if not (zap_job or in_zap_workflow or report):
            return None

        detection = []

        if in_zap_workflow:
            detection.append("workflow")
        if zap_job:
            detection.append("job")
        if report:
            detection.append("artifact_content")

        return {
            "run": run,
            "repository": self.project_id,
            "zap_job": zap_job,
            "in_zap_workflow": in_zap_workflow,
            "artifact": artifact_info,
            "artifact_files": files,
            "artifact_saved_path": saved_path,
            "report_file": report_file,
            "report": report,
            "detection": detection
        }