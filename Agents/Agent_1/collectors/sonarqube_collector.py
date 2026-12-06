import requests

class SonarQubeCollector:

    def __init__(self, client_config):
        self.client_id = client_config["client_id"]
        self.url = client_config["url"].rstrip("/")
        self.token = client_config["token"]
        self.projects = client_config["projects"]
        self.timeout = client_config.get("timeout", 30)
        self.organization = client_config.get("organization")
        self.session = requests.Session()

        # Authentification SonarQube Server ou SonarQube Cloud
        platform = client_config.get("platform", "server").lower()

        if platform == "cloud":
            self.session.headers.update({
                "Authorization": f"Bearer {self.token}"
            })
        else:
            self.session.auth = (self.token, "")

    def _request(self, endpoint, params=None):
        url = f"{self.url}/api/{endpoint}"

        if self.organization:
            params = params.copy() if params else {}
            params["organization"] = self.organization

        response = self.session.get( url, params=params, timeout=self.timeout  )
        response.raise_for_status()
        
        return response.json()

    def test_connection(self):
        data = self._request("authentication/validate")

        if not data.get("valid", False):
            raise ValueError(
                f"Authentification refusée pour {self.client_id}"
            )

        return True

    def collect_issues(self, project_key):
        issues = []
        page = 1
        page_size = 500

        while True:
            data = self._request(
                "issues/search",
                params={
                    "componentKeys": project_key,
                    "resolved": "false",
                    "p": page,
                    "ps": page_size
                }
            )

            current_issues = data.get("issues", [])
            issues.extend(current_issues)

            total = data.get("total", len(issues))

            if not current_issues or len(issues) >= total:
                break

            page += 1

        return issues

    def collect_quality_gate(self, project_key, analysis_id=None):
        # Avec analysis_id on lit le quality gate de CETTE analyse (celle du job CI),
        # pas simplement de la dernière analyse du projet.
        params = {"analysisId": analysis_id} if analysis_id else {"projectKey": project_key}
        data = self._request("qualitygates/project_status", params=params)

        return data.get("projectStatus", {})

    def collect_ce_task(self, task_id):
        """Etat de l'analyse côté serveur (PENDING, IN_PROGRESS, SUCCESS, FAILED, CANCELED)."""
        data = self._request("ce/task", params={"id": task_id})

        return data.get("task", {})

    def collect_project(self, project_key):
        issues = self.collect_issues(project_key)
        quality_gate = self.collect_quality_gate(project_key)

        return {
            "client_id": self.client_id,
            "project_key": project_key,
            "issues": issues,
            "issues_count": len(issues),
            "quality_gate": quality_gate
        }

    # def collect_all(self):
    #     results = []

    #     for project_key in self.projects:
    #         project_data = self.collect_project(project_key)
    #         results.append(project_data)

    #     return results