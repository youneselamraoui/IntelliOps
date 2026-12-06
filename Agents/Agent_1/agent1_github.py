import io
import sys
from collections import Counter
from contextlib import redirect_stdout
from datetime import datetime
from pathlib import Path

from service.github_extraction_service import GitHubExtractionService


OUTPUT_FILE = Path(__file__).resolve().parent / "github_output.txt"

SEPARATOR = "=" * 40


class Tee(io.TextIOBase):
    """Affiche dans la console et garde une copie des messages."""

    def __init__(self, console):
        self.console = console
        self.buffer = io.StringIO()

    def write(self, text):
        self.console.write(text)
        self.buffer.write(text)
        return len(text)

    def flush(self):
        self.console.flush()


# Informations techniques à afficher, selon le type d'événement
GITHUB_RUN_KEYS = [
    "run_id", "workflow_name", "branch", "commit_sha", "pipeline_status", "url"
]

GITHUB_FAILURE_KEYS = [
    "run_id", "workflow_name", "branch", "commit_sha",
    "job_name", "failed_step", "error_type", "error_message",
    "test_name", "file", "line", "url"
]

ZAP_SCAN_KEYS = [
    "run_id", "workflow_name", "branch", "commit_sha",
    "job_name", "job_status", "failed_step", "detection", "url"
]

ZAP_ALERT_KEYS = [
    "alert", "risk_description", "confidence", "cwe_id",
    "count", "site", "references"
]

TRIVY_KEYS = [
    "target", "vulnerability_id", "package",
    "installed_version", "fixed_version"
]


def keys_for(event):

    if event.source == "GITHUB":
        if event.event_type == "PIPELINE_FAILURE":
            return GITHUB_FAILURE_KEYS
        return GITHUB_RUN_KEYS

    if event.source == "OWASP_ZAP":
        if event.event_type == "VULNERABILITY":
            return ZAP_ALERT_KEYS
        return ZAP_SCAN_KEYS

    return TRIVY_KEYS


def shorten(value, limit=300):

    text = str(value)

    return text if len(text) <= limit else text[:limit] + "..."


def format_event(event):

    lines = [
        "",
        SEPARATOR,
        f"ID         : {event.id}",
        f"Source     : {event.source}",
        f"Composant  : {event.component}",
        f"Type       : {event.event_type}",
        f"Sévérité   : {event.severity}",
        f"Message    : {event.message}",
        f"Statut     : {event.status}",
        f"Date       : {event.timestamp}",
    ]

    details = event.details or {}
    info = []

    for key in keys_for(event):
        value = details.get(key)

        if value not in (None, "", []):
            info.append(f"{key} : {value}")

    # ----- Détails propres à ZAP -----
    if event.source == "OWASP_ZAP" and event.event_type == "VULNERABILITY":

        if details.get("description"):
            info.append(f"description : {shorten(details['description'])}")

        if details.get("solution"):
            info.append(f"solution : {shorten(details['solution'])}")

        for instance in details.get("instances", [])[:3]:
            info.append(
                f"instance : {instance.get('method')} {instance.get('uri')}"
            )

    if event.source == "OWASP_ZAP" and event.event_type != "VULNERABILITY":

        for key, value in (details.get("scan") or {}).items():
            info.append(f"scan.{key} : {value}")

        for key, value in (details.get("artifact") or {}).items():
            if value not in (None, "", []) and key != "download_url":
                info.append(f"artifact.{key} : {value}")

    if info:
        lines.append("")
        lines.append("--- Informations techniques ---")
        lines.extend(info)

    # ----- Fin du log d'un job GitHub en échec -----
    log = details.get("error_log")

    if event.source == "GITHUB" and log:
        tail = log.strip().splitlines()[-15:]

        lines.append("")
        lines.append("--- Fin du log du job ---")
        lines.extend(tail)

    return "\n".join(lines)


def build_report(service, events, journal):

    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    repository = service.github_collector.project_id

    lines = [
        "",
        "========== INTELLIOPS - AGENT 1 - GITHUB ACTIONS ==========",
        f"Date d'exécution              : {now}",
        f"Dépôt                         : {repository}",
        f"Nombre de nouveaux événements : {len(events)}",
    ]

    if events:
        by_source = Counter(
            f"{event.source} / {event.event_type}" for event in events
        )
        lines.append("")
        lines.append("--- Répartition par source et type ---")
        for key, count in sorted(by_source.items()):
            lines.append(f"{key} : {count}")

        by_severity = Counter(event.severity for event in events)
        lines.append("")
        lines.append("--- Répartition par sévérité ---")
        for severity, count in sorted(by_severity.items()):
            lines.append(f"{severity} : {count}")
    else:
        lines.append("")
        lines.append("Aucun nouvel événement détecté.")

    if journal.strip():
        lines.append("")
        lines.append("--- Journal d'extraction ---")
        lines.append(journal.strip())

    for event in events:
        lines.append(format_event(event))

    lines.append("")

    return "\n".join(lines)


def main(output_path=OUTPUT_FILE, reimport_all=False):

    service = GitHubExtractionService()

    # --all : oublier les runs déjà traités et tout ré-importer
    if reimport_all:
        service.reset_state()

    tee = Tee(sys.stdout)

    with redirect_stdout(tee):
        events = service.extract()

    report = build_report(service, events, tee.buffer.getvalue())

    # Le résultat s'ajoute à la suite du fichier (UTF-8)
    with open(output_path, "a", encoding="utf-8") as file:
        file.write(report)

    print(report)
    print(f"\nRésultat enregistré dans : {output_path}")


if __name__ == "__main__":
    main(reimport_all="--all" in sys.argv)