import html
import json
import re
from datetime import datetime, timezone

RISKS = {"3": "HIGH", "2": "MEDIUM", "1": "LOW", "0": "INFO"}
ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}


def _text(value, limit=400):
    text = html.unescape(re.sub(r"<[^>]+>", " ", value or ""))
    return re.sub(r"\s+", " ", text).strip()[:limit]


def zap_report(client, run_id, jobs):
    """Lit report_json.json publié en artefact. None si le run n'en a pas."""
    try:
        raw = client.get_report(run_id, jobs, "report_json.json")
        if raw is None:
            return None
        data = json.loads(raw)
    except Exception as error:
        return {"error": str(error)[:200]}
    counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    alerts = []
    for site in data.get("site") or []:
        for a in site.get("alerts") or []:
            risk = RISKS.get(str(a.get("riskcode")), "INFO")
            counts[risk] += 1
            if risk == "INFO":
                continue
            instances = a.get("instances") or []
            alerts.append({
                "name": a.get("name") or a.get("alert"), "risk": risk,
                "risk_description": a.get("riskdesc"), "plugin_id": a.get("pluginid"),
                "cwe": a.get("cweid"), "wasc": a.get("wascid"), "site": site.get("@name"),
                "description": _text(a.get("desc")), "solution": _text(a.get("solution")),
                "references": re.findall(r"https?://[^<\s]+", a.get("reference") or "")[:3],
                "instance_count": int(a.get("count") or len(instances)),
                "instances": [{"uri": i.get("uri"), "method": i.get("method"),
                               "param": i.get("param"), "evidence": _text(i.get("evidence"), 200)}
                              for i in instances[:5]]})
    alerts.sort(key=lambda a: ORDER[a["risk"]])
    return {"version": data.get("@version"), "generated": data.get("@generated"),
            "counts": counts, "alerts": alerts[:100]}


def zap_events(pid, branch, run_id, report):
    if not report or "error" in report:
        return []
    counts = report["counts"]
    if not counts["HIGH"] and not counts["MEDIUM"]:
        return []
    lines = [f"{a['risk']} : {a['name']} ({a['instance_count']} URL)"
             for a in report["alerts"] if a["risk"] != "LOW"][:10]
    return [{
        "id": f"{pid}-zap-{run_id}", "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source": "owasp_zap", "component": report["alerts"][0]["site"] if report["alerts"] else "zap",
        "environment": "ci", "event_type": "owasp_zap_alerts",
        "severity": "high" if counts["HIGH"] else "medium",
        "message": f"ZAP : {counts['HIGH']} élevées, {counts['MEDIUM']} moyennes",
        "status": "open",
        "details": {"project_id": pid, "branch": branch, "run_id": run_id, "error_lines": lines}}]