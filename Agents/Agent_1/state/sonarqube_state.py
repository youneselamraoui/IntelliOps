import json
from pathlib import Path

class SonarQubeState:

    def __init__(self, state_file="data/processed_sonarqube.json"):

        self.state_file = Path(state_file)
        # Créer le dossier si nécessaire
        self.state_file.parent.mkdir( parents=True, exist_ok=True )

        # Charger l'état existant ou initialiser un état vide
        if self.state_file.exists():
            with open(self.state_file, "r", encoding="utf-8") as file:
                self.data = json.load(file)
        else:
            self.data = {"clients": {}}

    def _get_project_state(self, client_id, project_key):

        clients = self.data.setdefault("clients", {})
        client = clients.setdefault(client_id, {})
        project = client.setdefault( project_key, {"processed_issues": []} )
        return project

    def _save(self):

        temp_file = self.state_file.with_suffix(".tmp")
        with open(temp_file, "w", encoding="utf-8") as file:
            json.dump(
                self.data,
                file,
                indent=4,
                ensure_ascii=False )

        temp_file.replace(self.state_file)

    def is_processed(self, client_id, project_key, issue_key):

        project = self._get_project_state( client_id, project_key )
        return issue_key in project["processed_issues"]

    def mark_as_processed(self, client_id, project_key, issue_key):

        project = self._get_project_state( client_id, project_key )
        if issue_key not in project["processed_issues"]:
            project["processed_issues"].append(issue_key)

            self._save()

    def get_processed_issues(self, client_id, project_key):

        project = self._get_project_state( client_id, project_key )
        return project["processed_issues"]
