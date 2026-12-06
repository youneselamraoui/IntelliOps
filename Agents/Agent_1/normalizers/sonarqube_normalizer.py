from datetime import datetime, timezone
from typing import Any
from models.event import Event

class SonarQubeNormalizer:

    def normalize(
        self,
        issue: dict[str, Any],
        client_id: str,
        project_key: str,
        environment: str = "unknown"
    ) -> Event:

        # 1. Vérifier l'identifiant de l'issue
        issue_key = issue.get("key")
        if not issue_key:
            raise ValueError("SonarQube issue is missing its key")

        # 2. Récupérer et convertir la date
        creation_date = issue.get("creationDate")
        if creation_date:
            timestamp = datetime.fromisoformat(
                creation_date.replace("Z", "+00:00")  )

            if timestamp.tzinfo is None:
                timestamp = timestamp.replace(tzinfo=timezone.utc)
        else:
            timestamp = datetime.now(timezone.utc)

        # 3. Récupérer le fichier concerné
        original_component = issue.get("component", "unknown")

        if ":" in original_component:
            component = original_component.split(":", 1)[1]
        else:
            component = original_component

        # 4. Construire les détails techniques
        details = {
            "client_id": client_id,
            "project_key": project_key,
            "issue_key": issue_key,
            "rule": issue.get("rule"),
            "type": issue.get("type"),
            "issue_status": issue.get("status"),
            "line": issue.get("line"),
            "text_range": issue.get("textRange"),
            "effort": issue.get("effort"),
            "original_component": original_component,
            "tags": issue.get("tags", []),
            "message": issue.get("message")
        }

        # 5. Construire l'événement IntelliOps
        return Event(
            id=f"sonarqube-{client_id}-{project_key}-{issue_key}",
            timestamp=timestamp,
            source="SONARQUBE",
            component=component,
            environment=environment,
            event_type="CODE_ISSUE",
            severity=issue.get("severity", "UNKNOWN"),
            message=issue.get(
                "message",
                "SonarQube issue detected"
            ),
            status="NEW",
            details=details
        )

    def normalize_quality_gate(
        self,
        quality_gate: dict[str, Any],
        client_id: str,
        project_key: str,
        analysis_ref: str,
        environment: str = "unknown",
        timestamp: datetime | None = None
    ) -> list[Event]:
        """Un seul Event, et seulement si le quality gate est en échec (status ERROR)."""

        if (quality_gate or {}).get("status") != "ERROR":
            return []

        failed = [
            {
                "metric": condition.get("metricKey"),
                "comparator": condition.get("comparator"),
                "threshold": condition.get("errorThreshold"),
                "actual": condition.get("actualValue")
            }
            for condition in quality_gate.get("conditions", [])
            if condition.get("status") == "ERROR"
        ]
        metrics = ", ".join(str(item["metric"]) for item in failed) or "unknown"

        return [Event(
            id=f"sonarqube-{client_id}-{project_key}-qualitygate-{analysis_ref}",
            timestamp=timestamp or datetime.now(timezone.utc),
            source="SONARQUBE",
            component=project_key,
            environment=environment,
            event_type="QUALITY_GATE_FAILED",
            severity="HIGH",
            message=f"SonarQube quality gate failed for {project_key} (conditions: {metrics})",
            status="NEW",
            details={
                "client_id": client_id,
                "project_key": project_key,
                "analysis_ref": analysis_ref,
                "failed_conditions": failed
            }
        )]

    def normalize_all(
        self,
        issues: list[dict[str, Any]],
        client_id: str,
        project_key: str,
        environment: str = "unknown"
    ) -> list[Event]:

        events = []

        for issue in issues:
            event = self.normalize(
                issue=issue,
                client_id=client_id,
                project_key=project_key,
                environment=environment
            )

            events.append(event)

        return events
