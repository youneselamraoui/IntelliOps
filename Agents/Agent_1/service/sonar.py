import os

from collectors.sonarqube_collector import SonarQubeCollector


def sonar_events(pid, project, branch, run_id):
    key = project.get("sonar_key")
    if not key:
        return []
    url = os.getenv("SONARQUBE_URL", "https://sonarcloud.io")
    token = os.getenv("SONARQUBE_TOKEN")
    if not token:
        raise ValueError("SONARQUBE_TOKEN absent du .env")
    sonar = SonarQubeCollector({
        "client_id": pid, "url": url, "token": token, "projects": [key],
        "organization": os.getenv("SONARQUBE_ORGANIZATION"),
        "platform": "cloud" if "sonarcloud.io" in url else "server",
    })

    def event(ident, kind, severity, component, message, date, **details):
        return {"id": f"{pid}-sonar-{ident}", "timestamp": date, "source": "sonarqube",
                "component": component, "environment": "ci", "event_type": kind,
                "severity": severity, "message": message, "status": "open",
                "details": {"project_id": pid, "branch": branch, "run_id": run_id, **details}}

    from service.scheduler import now, parse
    events = []
    gate = sonar._request("qualitygates/project_status",
                          {"projectKey": key, "branch": branch})["projectStatus"]
    if gate.get("status") == "ERROR":
        failed = [f"{c['metricKey']} : {c.get('actualValue')}"
                  for c in gate.get("conditions", []) if c.get("status") == "ERROR"]
        events.append(event(f"gate-{run_id}", "sonarqube_quality_gate", "high", key,
                            "Quality Gate en échec", now(), error_lines=failed))

    # Les 500 problèmes ouverts les plus récents
    data = sonar._request("issues/search", {
        "componentKeys": key, "branch": branch, "resolved": "false",
        "s": "CREATION_DATE", "asc": "false", "ps": 500})
    for issue in data.get("issues", []):
        if parse(issue["creationDate"]) < parse(project["registered_at"]):
            continue
        severity = "high" if issue.get("severity") in ("BLOCKER", "CRITICAL", "MAJOR") else "info"
        events.append(event(issue["key"], "sonarqube_issue", severity,
                            issue["component"].split(":", 1)[-1], issue["message"],
                            issue["creationDate"],
                            error_lines=[f"{issue.get('rule')} ligne {issue.get('line', '?')}"],
                            rule=issue.get("rule"), line=issue.get("line"), type=issue.get("type"),
                            sonar_severity=issue.get("severity"), effort=issue.get("effort")))
    return events
