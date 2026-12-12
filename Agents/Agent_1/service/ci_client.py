import io
import os
import zipfile
from urllib.parse import quote, urlparse

import requests


class CIClient:
    def __init__(self, project):
        url = urlparse(project["repo_url"])
        path = url.path.strip("/").removesuffix(".git")
        self.platform = project["platform"]
        token = os.getenv(project["token_env"])
        if not token:
            raise ValueError(f"Variable {project['token_env']} absente du .env")
        if self.platform == "github":
            self.base = f"https://api.github.com/repos/{path}"
            self.headers = {"Authorization": f"Bearer {token}"}
        else:
            self.base = f"{url.scheme}://{url.netloc}/api/v4/projects/{quote(path, safe='')}"
            self.headers = {"PRIVATE-TOKEN": token}

    @staticmethod
    def detect(repo_url):
        url = urlparse(repo_url)
        gitlab = urlparse(os.getenv("GITLAB_URL", "https://gitlab.com")).netloc
        if url.scheme == "https" and url.netloc == "github.com":
            return "github"
        if url.scheme in ("http", "https") and url.netloc == gitlab:
            return "gitlab"
        raise ValueError("Dépôt non reconnu (github.com ou l’hôte de GITLAB_URL)")

    def _get(self, url, **params):
        r = requests.get(url, headers=self.headers, params=params or None, timeout=30)
        r.raise_for_status()
        return r

    def _pages(self, url, key=None, **params):
        params["per_page"] = 100
        r = self._get(url, **params)
        while True:
            body = r.json()
            yield from (body[key] if key else body)
            if "next" not in r.links:
                return
            r = self._get(r.links["next"]["url"])

    def check(self):
        suffix = "/actions/runs" if self.platform == "github" else "/pipelines"
        self._get(self.base + suffix, per_page=1)

    def list_runs(self, registered_at, since):
        if self.platform == "github":
            return list(self._pages(f"{self.base}/actions/runs", "workflow_runs",
                                    created=f">={registered_at}"))
        return list(self._pages(f"{self.base}/pipelines", updated_after=since))

    def get_run(self, run):
        return run if self.platform == "github" else self._get(f"{self.base}/pipelines/{run['id']}").json()

    def get_jobs(self, run_id):
        if self.platform == "github":
            return list(self._pages(f"{self.base}/actions/runs/{run_id}/jobs", "jobs"))
        return list(self._pages(f"{self.base}/pipelines/{run_id}/jobs",
                                include_retried="true"))

    def get_report(self, run_id, jobs, filename):
        """Fichier publié par le pipeline (artefact). None s'il n'existe pas."""
        if self.platform == "github":
            listing = self._get(f"{self.base}/actions/runs/{run_id}/artifacts", per_page=100)
            for art in listing.json()["artifacts"]:
                if art["expired"] or art["size_in_bytes"] > 20_000_000:
                    continue
                archive = zipfile.ZipFile(io.BytesIO(self._get(f"{self.base}/actions/artifacts/{art['id']}/zip").content))
                for info in archive.infolist():
                    if info.filename.split("/")[-1] == filename and info.file_size < 50_000_000:
                        return archive.read(info)
            return None
        for job in jobs:
            try:
                return self._get(f"{self.base}/jobs/{job['id']}/artifacts/{filename}").content
            except requests.HTTPError as error:
                if error.response.status_code != 404:
                    raise
        return None

    def get_logs(self, job_id):
        prefix = "/actions/jobs" if self.platform == "github" else "/jobs"
        suffix = "logs" if self.platform == "github" else "trace"
        try:
            return self._get(f"{self.base}{prefix}/{job_id}/{suffix}").text
        except requests.HTTPError as error:
            if error.response.status_code in (404, 410):
                return ""
            raise
