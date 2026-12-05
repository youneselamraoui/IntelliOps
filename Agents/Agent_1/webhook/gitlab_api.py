"""
Accès minimal à l'API GitLab v4 avec un token read_api.

Utilisé seulement pour :
  - récupérer le log complet d'un job en échec (le webhook ne le contient pas) ;
  - le rattrapage (pipelines mis à jour depuis le dernier passage).
"""

from datetime import datetime

import requests

from config.gitlab_config import GitLabClient


class GitLabAPIError(RuntimeError):
    pass


class GitLabAPI:

    def __init__(self, client: GitLabClient, timeout: int = 20, session: requests.Session | None = None):
        if not client.api_token:
            raise GitLabAPIError(f"[{client.client_id}] aucun token read_api configuré")
        self.client = client
        self.timeout = timeout
        self.session = session or requests.Session()
        self.session.headers.update({"PRIVATE-TOKEN": client.api_token})

    def _get(self, path: str, params: dict | None = None, timeout: int | None = None):
        url = f"{self.client.api_url}{path}"
        try:
            response = self.session.get(url, params=params, timeout=timeout or self.timeout)
        except requests.RequestException as error:
            # Le message d'erreur de requests ne contient pas l'en-tête PRIVATE-TOKEN
            raise GitLabAPIError(f"GET {path} : {type(error).__name__}") from error
        return response

    def get_job_trace(self, project_id, job_id) -> str:
        response = self._get(f"/projects/{project_id}/jobs/{job_id}/trace", timeout=self.timeout + 10)
        if response.status_code == 404:
            return ""
        if not response.ok:
            raise GitLabAPIError(f"trace job {job_id} : HTTP {response.status_code}")
        return response.text

    def get_project(self, project_id) -> dict:
        response = self._get(f"/projects/{project_id}")
        if not response.ok:
            raise GitLabAPIError(f"projet {project_id} : HTTP {response.status_code}")
        return response.json()

    def list_pipelines_updated_after(self, project_id, updated_after: datetime, max_pages: int = 10) -> list[dict]:
        pipelines = []
        for page in range(1, max_pages + 1):
            response = self._get(
                f"/projects/{project_id}/pipelines",
                params={
                    "updated_after": updated_after.isoformat(),
                    "order_by": "updated_at",
                    "sort": "asc",
                    "per_page": 100,
                    "page": page,
                },
            )
            if not response.ok:
                raise GitLabAPIError(f"pipelines projet {project_id} : HTTP {response.status_code}")
            batch = response.json()
            pipelines.extend(batch)
            if len(batch) < 100:
                break
        return pipelines

    def list_pipeline_jobs(self, project_id, pipeline_id) -> list[dict]:
        jobs = []
        for page in range(1, 6):
            response = self._get(
                f"/projects/{project_id}/pipelines/{pipeline_id}/jobs",
                params={"per_page": 100, "page": page},
            )
            if not response.ok:
                raise GitLabAPIError(f"jobs pipeline {pipeline_id} : HTTP {response.status_code}")
            batch = response.json()
            jobs.extend(batch)
            if len(batch) < 100:
                break
        return jobs
