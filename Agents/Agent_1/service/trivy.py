import json
from datetime import datetime, timezone

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")


def trivy_report(client, run_id, jobs):
    """Lit trivy-report.json publié en artefact. None si le run n'en a pas."""
    try:
        raw = client.get_report(run_id, jobs, "trivy-report.json")
        if raw is None:
            return None
        data = json.loads(raw)
    except Exception as error:
        return {"error": str(error)[:200]}
    counts = dict.fromkeys(SEVERITIES, 0)
    found = []
    for result in data.get("Results") or []:
        for v in result.get("Vulnerabilities") or []:
            severity = v.get("Severity", "UNKNOWN")
            counts[severity] = counts.get(severity, 0) + 1
            if severity in ("CRITICAL", "HIGH"):
                found.append({
                    "id": v.get("VulnerabilityID"), "severity": severity,
                    "package": v.get("PkgName"), "installed_version": v.get("InstalledVersion"),
                    "fixed_version": v.get("FixedVersion"), "title": v.get("Title"),
                    "target": result.get("Target"), "url": v.get("PrimaryURL")})
    found.sort(key=lambda v: v["severity"] != "CRITICAL")
    return {"image": data.get("ArtifactName"), "counts": counts,
            "vulnerabilities": found[:100], "truncated": len(found) > 100}


def trivy_events(pid, branch, run_id, report):
    if not report or "error" in report:
        return []
    counts = report["counts"]
    if not counts["CRITICAL"] and not counts["HIGH"]:
        return []
    lines = [f"{v['id']} {v['package']} {v['installed_version']} -> {v['fixed_version'] or 'pas de correctif'}"
             for v in report["vulnerabilities"][:10]]
    return [{
        "id": f"{pid}-trivy-{run_id}", "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source": "trivy", "component": report.get("image") or "image", "environment": "ci",
        "event_type": "trivy_vulnerabilities", "severity": "high",
        "message": f"Trivy : {counts['CRITICAL']} critiques, {counts['HIGH']} élevées",
        "status": "open",
        "details": {"project_id": pid, "branch": branch, "run_id": run_id, "error_lines": lines}}]
