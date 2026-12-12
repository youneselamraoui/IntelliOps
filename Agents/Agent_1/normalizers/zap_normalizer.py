import hashlib
import html
import re
from datetime import datetime

from models.event import Event


# riskcode ZAP -> sévérité commune
RISK_TO_SEVERITY = {
    "3": "HIGH",
    "2": "MEDIUM",
    "1": "LOW",
    "0": "INFO"
}

RISK_ORDER = ["INFO", "LOW", "MEDIUM", "HIGH"]

RISK_LABELS = {
    "3": "high",
    "2": "medium",
    "1": "low",
    "0": "informational"
}

FAILED_CONCLUSIONS = ("failure", "timed_out")

MAX_INSTANCES = 10


def parse_date(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def clean_html(value):
    """Enlève les balises HTML des textes du rapport ZAP."""

    if not value:
        return ""

    text = re.sub(r"<[^>]+>", " ", str(value))
    text = html.unescape(text)

    return re.sub(r"\s+", " ", text).strip()


def to_int(value, default=0):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


class ZapNormalizer:

    def platform_of(self, result):

        return result.get("platform", "github")

    def prefix(self, result):
        """Préfixe des identifiants : inchangé pour GitHub."""

        platform = self.platform_of(result)

        return "zap" if platform == "github" else f"zap-{platform}"

    def normalize(self, result):
        """Transforme le résultat d'inspect_run en événements."""

        report = result["report"]

        # ZAP détecté mais pas de rapport exploitable
        if report is None:
            return [self.build_missing_report_event(result)]

        alerts = self.collect_alerts(report)

        events = [self.build_scan_event(result, alerts)]

        for site_name, alert in alerts:
            events.append(
                self.build_alert_event(result, site_name, alert)
            )

        return events

    # ------------------------------------------------------------------

    def collect_alerts(self, report):

        alerts = []

        for site in report.get("site", []):
            site_name = site.get("@name", "unknown")

            for alert in site.get("alerts", []):
                alerts.append((site_name, alert))

        return alerts

    def risk_of(self, alert):

        return str(alert.get("riskcode", "0"))

    def job_details(self, result):

        run = result["run"]
        job = result["zap_job"]

        details = {
            "run_status": run.get("status"),
            "run_conclusion": run.get("conclusion")
        }

        if job:
            failed_step = None

            for step in job.get("steps", []):
                if step.get("conclusion") in FAILED_CONCLUSIONS:
                    failed_step = step.get("name")
                    break

            details.update({
                "job_id": job.get("id"),
                "job_name": job.get("name"),
                "job_status": job.get("conclusion") or job.get("status"),
                "failed_step": failed_step,
                "started_at": job.get("started_at"),
                "completed_at": job.get("completed_at")
            })

            # Informations propres à GitLab CI
            for key in ("stage", "failure_reason", "allow_failure"):
                if job.get(key) is not None:
                    details[key] = job[key]

        return details

    def run_details(self, result):

        run = result["run"]

        return {
            "platform": self.platform_of(result),
            "run_id": run["id"],
            "run_number": run.get("run_number"),
            "workflow_name": run.get("name"),
            "workflow_path": run.get("path"),
            "branch": run.get("head_branch"),
            "commit_sha": run.get("head_sha"),
            "trigger_event": run.get("event"),
            "url": run.get("html_url")
        }

    # ------------------------------------------------------------------

    def build_scan_event(self, result, alerts):

        run = result["run"]
        report = result["report"]

        counts = {label: 0 for label in RISK_LABELS.values()}
        total_instances = 0

        for _, alert in alerts:
            counts[RISK_LABELS.get(self.risk_of(alert), "informational")] += 1
            total_instances += to_int(
                alert.get("count"), len(alert.get("instances", []))
            )

        highest = "INFO"

        for _, alert in alerts:
            severity = RISK_TO_SEVERITY.get(self.risk_of(alert), "INFO")

            if RISK_ORDER.index(severity) > RISK_ORDER.index(highest):
                highest = severity

        sites = [site.get("@name") for site in report.get("site", [])]

        job = result["zap_job"]
        job_status = (
            (job.get("conclusion") or job.get("status"))
            if job else run.get("conclusion")
        )

        unit = "pipeline" if self.platform_of(result) == "gitlab" else "run"

        message = (
            f"OWASP ZAP scan of {unit} {run['id']} finished with state "
            f"'{job_status}': {len(alerts)} alert(s) "
            f"({counts['high']} high, {counts['medium']} medium, "
            f"{counts['low']} low, {counts['informational']} informational)."
        )

        return Event(
            id=f"{self.prefix(result)}-{run['id']}-scan",
            timestamp=parse_date(run["created_at"]),
            source="OWASP_ZAP",
            component=job["name"] if job else "OWASP ZAP",
            environment="unknown",
            event_type="SECURITY_SCAN",
            severity=highest,
            message=message,
            status="NEW",
            details={
                **self.run_details(result),
                **self.job_details(result),
                "detection": result["detection"],
                "scan": {
                    "zap_version": report.get("@version"),
                    "generated": report.get("@generated"),
                    "sites": sites,
                    "total_alerts": len(alerts),
                    "total_instances": total_instances,
                    "alerts_by_risk": counts
                },
                "artifact": {
                    **(result["artifact"] or {}),
                    "report_file": result["report_file"],
                    "files": result["artifact_files"],
                    "saved_path": result["artifact_saved_path"]
                }
            }
        )

    def build_alert_event(self, result, site_name, alert):

        run = result["run"]

        risk = self.risk_of(alert)
        plugin_id = alert.get("pluginid")
        alert_ref = alert.get("alertRef") or plugin_id
        name = alert.get("name") or alert.get("alert") or "Unknown alert"

        instances = alert.get("instances", [])
        count = to_int(alert.get("count"), len(instances))

        raw = f"{run['id']}|{site_name}|{alert_ref}|{name}"
        if self.platform_of(result) != "github":
            raw = f"{self.platform_of(result)}|{raw}"
        digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

        cwe = to_int(alert.get("cweid"), -1)

        message = (
            f"ZAP alert '{name}' ({alert.get('riskdesc', 'unknown risk')}) "
            f"on {site_name}: {count} instance(s)."
        )

        return Event(
            id=f"ZAP-{digest}",
            timestamp=parse_date(run["created_at"]),
            source="OWASP_ZAP",
            component=site_name,
            environment="unknown",
            event_type="VULNERABILITY",
            severity=RISK_TO_SEVERITY.get(risk, "INFO"),
            message=message,
            status="NEW",
            details={
                **self.run_details(result),
                "alert": name,
                "plugin_id": plugin_id,
                "alert_ref": alert_ref,
                "risk_code": risk,
                "risk_description": alert.get("riskdesc"),
                "confidence": alert.get("confidence"),
                "cwe_id": cwe if cwe > 0 else None,
                "wasc_id": to_int(alert.get("wascid"), -1)
                if to_int(alert.get("wascid"), -1) > 0 else None,
                "description": clean_html(alert.get("desc")),
                "solution": clean_html(alert.get("solution")),
                "other_info": clean_html(alert.get("otherinfo")),
                "references": re.findall(
                    r"https?://[^\s<>\"']+", alert.get("reference", "") or ""
                ),
                "count": count,
                "instances": [
                    {
                        "uri": instance.get("uri"),
                        "method": instance.get("method"),
                        "param": instance.get("param"),
                        "attack": instance.get("attack"),
                        "evidence": (instance.get("evidence") or "")[:300]
                    }
                    for instance in instances[:MAX_INSTANCES]
                ],
                "site": site_name,
                "artifact_name": (result["artifact"] or {}).get("name")
            }
        )

    def build_missing_report_event(self, result):

        run = result["run"]
        job = result["zap_job"]

        job_status = (
            (job.get("conclusion") or job.get("status"))
            if job else run.get("conclusion")
        )

        failed = job_status in FAILED_CONCLUSIONS

        unit = "pipeline" if self.platform_of(result) == "gitlab" else "run"

        message = (
            f"OWASP ZAP detected in {unit} {run['id']} (state "
            f"'{job_status}') but no ZAP report artifact could be found "
            "(missing, expired or not uploaded)."
        )

        return Event(
            id=f"{self.prefix(result)}-{run['id']}-no-report",
            timestamp=parse_date(run["created_at"]),
            source="OWASP_ZAP",
            component=job["name"] if job else "OWASP ZAP",
            environment="unknown",
            event_type="PIPELINE_FAILURE" if failed else "SECURITY_SCAN",
            severity="HIGH" if failed else "MEDIUM",
            message=message,
            status="NEW",
            details={
                **self.run_details(result),
                **self.job_details(result),
                "detection": result["detection"],
                "artifact": None
            }
        )