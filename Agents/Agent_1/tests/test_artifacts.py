"""
Tests de la lecture des artifacts (Trivy + SonarQube).

Aucun réseau, aucun serveur FastAPI : on branche un faux GitLab et un faux
SonarQube directement sur le DeliveryProcessor et le Reconciler.
"""

import json
import tempfile
from pathlib import Path

import pytest

from config.gitlab_config import ArtifactRule, GitLabClient, SonarQubeSettings, load_gitlab_clients
from state.webhook_store import WebhookStore
from webhook.artifacts import jobs_from_delivery, parse_report_task
from webhook.gitlab_api import GitLabAPI, GitLabAPIError
from webhook.processor import DeliveryProcessor
from webhook.reconciler import Reconciler

FIXTURES = Path(__file__).parent / "fixtures"
TRIVY_REPORT = (FIXTURES / "trivy_report.json").read_bytes()
SONAR_REPORT_TASK = (FIXTURES / "sonar_report_task.txt").read_bytes()
PROJECT_ID = 89112860


# --------------------------------------------------------------------------
# Faux outils
# --------------------------------------------------------------------------

class ListSink:
    def __init__(self):
        self.events = []

    def emit(self, event):
        self.events.append(event)


class FakeGitLab:
    """Faux GitLab : `files` = {(job_id, chemin): octets}. Un fichier absent donne None (404)."""

    def __init__(self, files=None):
        self.files = files or {}
        self.downloads = []

    def get_job_trace(self, project_id, job_id):
        return ""

    def get_job_artifact(self, project_id, job_id, path, max_bytes=0):
        self.downloads.append((job_id, path))
        return self.files.get((job_id, path))

    # Utilisés par le rattrapage
    def list_pipelines_updated_after(self, project_id, since):
        return [{"id": 77, "iid": 7, "status": "success", "ref": "main", "sha": "abc123",
                 "updated_at": "2026-12-06T10:00:00Z", "finished_at": "2026-12-06T10:00:00Z",
                 "web_url": "https://gitlab.example.com/grp/app/-/pipelines/77"}]

    def get_project(self, project_id):
        return {"id": PROJECT_ID, "path_with_namespace": "grp/app", "web_url": "https://gitlab.example.com/grp/app"}

    def list_pipeline_jobs(self, project_id, pipeline_id):
        return [{"id": 501, "name": "trivy_scan", "stage": "test", "status": "success",
                 "finished_at": "2026-12-06T09:59:00Z"}]


class FakeSonar:
    """Faux SonarQube. `task_statuses` : un statut par appel à ce/task (le dernier se répète)."""

    def __init__(self, task_statuses=("SUCCESS",), issues=None, gate=None):
        self.task_statuses = list(task_statuses)
        self.issues = issues if issues is not None else []
        self.gate = gate or {"status": "OK", "conditions": []}
        self.calls = []

    def collect_ce_task(self, task_id):
        self.calls.append(("ce_task", task_id))
        status = self.task_statuses.pop(0) if len(self.task_statuses) > 1 else self.task_statuses[0]
        return {"status": status, "analysisId": "AN-1"}

    def collect_issues(self, project_key):
        self.calls.append(("issues", project_key))
        return self.issues

    def collect_quality_gate(self, project_key, analysis_id=None):
        self.calls.append(("gate", project_key, analysis_id))
        return self.gate


def make_client(client_id="acme", rules=None, sonarqube=True, environment="staging"):
    return GitLabClient(
        client_id=client_id,
        gitlab_url="https://gitlab.example.com",
        projects=frozenset({str(PROJECT_ID)}),
        signing_tokens=("whsec_" + "x" * 32,),
        api_token="glpat-test-token-xxxxxxxx",
        environment=environment,
        artifact_rules=tuple(rules if rules is not None else [
            ArtifactRule("trivy*", "trivy-report.json", "trivy", min_severity="MEDIUM"),
            ArtifactRule("sonar*", ".scannerwork/report-task.txt", "sonarqube"),
        ]),
        sonarqube=SonarQubeSettings("https://sonar.acme.test", "squ_secret_token_value") if sonarqube else None,
    )


def make_env(clients, gitlab, sonar=None, max_attempts=8):
    tmp = Path(tempfile.mkdtemp(prefix="agent1-test-"))
    store = WebhookStore(tmp / "state.sqlite3")
    sink = ListSink()
    processor = DeliveryProcessor(
        store, {c.client_id: c for c in clients}, sink, max_attempts=max_attempts,
        api_factory=lambda client: gitlab,
        sonar_factory=(lambda client: sonar) if sonar else None,
    )
    return store, sink, processor


def job_hook(job_id, name, status="success", pipeline_id=5):
    return {
        "object_kind": "build", "build_id": job_id, "build_name": name, "build_stage": "test",
        "build_status": status, "build_finished_at": "2026-12-06 09:59:00 UTC",
        "project_id": PROJECT_ID, "project_name": "grp / app", "pipeline_id": pipeline_id,
        "ref": "main", "sha": "abc123", "tag": False,
        "commit": {"id": 1, "sha": "abc123", "message": "feat: x"},
        "repository": {"homepage": "https://gitlab.example.com/grp/app"},
    }


def pipeline_hook(builds, status="success", pipeline_id=5):
    return {
        "object_kind": "pipeline",
        "object_attributes": {"id": pipeline_id, "iid": 1, "ref": "main", "sha": "abc123", "status": status,
                              "source": "push", "tag": False},
        "project": {"id": PROJECT_ID, "path_with_namespace": "grp/app", "web_url": "https://gitlab.example.com/grp/app"},
        "builds": builds,
    }


def drain(processor, rounds=4):
    """Traite l'inbox jusqu'à ce qu'il n'y ait plus rien de dû (les livraisons artifact sont créées en cours de route)."""
    for _ in range(rounds):
        processor.run_once()


def by_source(sink, source):
    return [e for e in sink.events if e["source"] == source]


# --------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------

def _write_config(rules, sonarqube=None, api_token="glpat-test-token-xxxxxxxx"):
    path = Path(tempfile.mkdtemp(prefix="agent1-cfg-")) / "clients.json"
    client = {
        "client_id": "acme", "gitlab_url": "https://gitlab.example.com", "api_token": api_token,
        "signing_tokens": ["whsec_" + "x" * 32], "projects": [str(PROJECT_ID)], "artifact_rules": rules,
    }
    if sonarqube is not None:
        client["sonarqube"] = sonarqube
    path.write_text(json.dumps({"clients": [client]}))
    return path


def test_config_loads_rules_with_defaults():
    path = _write_config([{"job_name": "trivy*", "path": "trivy-report.json", "type": "trivy"}])
    rule = load_gitlab_clients(path)["acme"].artifact_rules[0]
    assert rule.when == ("success", "failed")
    assert rule.min_severity == "MEDIUM"
    assert rule.max_bytes == 20 * 1024 * 1024


def test_config_rejects_dangerous_or_wrong_rules():
    for bad_path in ["../secret.txt", "/etc/passwd", "a//b.json", "dir\\file.json", ""]:
        with pytest.raises(ValueError, match="path invalide|job_name"):
            load_gitlab_clients(_write_config([{"job_name": "x", "path": bad_path, "type": "trivy"}]))
    with pytest.raises(ValueError, match="inconnu"):
        load_gitlab_clients(_write_config([{"job_name": "x", "path": "r.json", "type": "nessus"}]))
    with pytest.raises(ValueError, match="min_severity"):
        load_gitlab_clients(_write_config([{"job_name": "x", "path": "r.json", "type": "trivy", "min_severity": "URGENT"}]))
    with pytest.raises(ValueError, match="when"):
        load_gitlab_clients(_write_config([{"job_name": "x", "path": "r.json", "type": "trivy", "when": ["running"]}]))


def test_config_disables_unusable_rules_instead_of_crashing():
    rules = [{"job_name": "trivy*", "path": "r.json", "type": "trivy"},
             {"job_name": "sonar*", "path": ".scannerwork/report-task.txt", "type": "sonarqube"}]
    # pas de bloc sonarqube -> la règle sonarqube est écartée, Trivy reste
    client = load_gitlab_clients(_write_config(rules))["acme"]
    assert [r.type for r in client.artifact_rules] == ["trivy"]
    # variables facultatives vides -> même chose
    client = load_gitlab_clients(_write_config(rules, sonarqube={"url": "", "token": ""}))["acme"]
    assert [r.type for r in client.artifact_rules] == ["trivy"]
    # sans token GitLab, aucune règle n'est utilisable
    client = load_gitlab_clients(_write_config(rules, api_token=""))["acme"]
    assert client.artifact_rules == ()
    # url sans token = erreur franche (mauvaise config)
    with pytest.raises(ValueError, match="sonarqube"):
        load_gitlab_clients(_write_config(rules, sonarqube={"url": "https://s.test", "token": ""}))


def test_rule_matching_and_secrets_not_in_repr():
    client = make_client()
    assert [i for i, _ in client.rules_for("trivy_scan", "success")] == [0]
    assert [i for i, _ in client.rules_for("trivy_scan", "failed")] == [0]  # Trivy en échec = vulnérabilités
    assert client.rules_for("trivy_scan", "running") == []
    assert client.rules_for("build", "success") == []
    assert [i for i, _ in client.rules_for("sonarqube-check", "success")] == [1]
    assert "squ_secret_token_value" not in repr(client)
    assert "squ_secret_token_value" not in repr(client.sonarqube)


# --------------------------------------------------------------------------
# Téléchargement (GitLabAPI.get_job_artifact)
# --------------------------------------------------------------------------

class FakeResponse:
    def __init__(self, status=200, body=b"", headers=None):
        self.status_code, self.body, self.headers = status, body, headers or {}
        self.ok = status < 400
        self.closed = False

    def iter_content(self, chunk_size=1):
        for start in range(0, len(self.body), chunk_size):
            yield self.body[start:start + chunk_size]

    def close(self):
        self.closed = True


class FakeSession:
    def __init__(self, response):
        self.headers, self.response, self.urls = {}, response, []

    def get(self, url, params=None, timeout=None, stream=False):
        self.urls.append(url)
        return self.response


def _api(response):
    session = FakeSession(response)
    return GitLabAPI(make_client(), session=session), session


def test_get_job_artifact_downloads_and_encodes_path():
    api, session = _api(FakeResponse(200, b'{"ok": true}'))
    assert api.get_job_artifact(PROJECT_ID, 12, ".scannerwork/report-task.txt") == b'{"ok": true}'
    assert session.urls[0].endswith(f"/projects/{PROJECT_ID}/jobs/12/artifacts/.scannerwork/report-task.txt")
    assert session.response.closed


def test_get_job_artifact_404_means_none_and_errors_raise():
    api, _ = _api(FakeResponse(404))
    assert api.get_job_artifact(PROJECT_ID, 12, "x.json") is None
    api, _ = _api(FakeResponse(500))
    with pytest.raises(GitLabAPIError, match="HTTP 500"):
        api.get_job_artifact(PROJECT_ID, 12, "x.json")


def test_get_job_artifact_refuses_oversized_files():
    api, _ = _api(FakeResponse(200, b"x" * 10, headers={"Content-Length": "999999"}))
    with pytest.raises(GitLabAPIError, match="octets"):
        api.get_job_artifact(PROJECT_ID, 12, "x.json", max_bytes=100)
    # Content-Length absent ou mensonger : on compte pendant la lecture
    api, _ = _api(FakeResponse(200, b"x" * 500))
    with pytest.raises(GitLabAPIError, match="dépasse"):
        api.get_job_artifact(PROJECT_ID, 12, "x.json", max_bytes=100)


# --------------------------------------------------------------------------
# Trivy, de bout en bout (inbox -> processor -> sink)
# --------------------------------------------------------------------------

def test_trivy_report_becomes_events_with_ci_context():
    gitlab = FakeGitLab({(10, "trivy-report.json"): TRIVY_REPORT})
    store, sink, processor = make_env([make_client()], gitlab)

    store.enqueue("webhook:acme:1", "acme", "build", job_hook(10, "trivy_scan"))
    drain(processor)

    events = by_source(sink, "TRIVY")
    # CRITICAL, HIGH, MEDIUM gardés ; LOW écarté (min_severity = MEDIUM)
    assert [e["severity"] for e in events] == ["CRITICAL", "HIGH", "MEDIUM"]
    first = events[0]
    assert first["event_type"] == "VULNERABILITY"
    assert first["environment"] == "staging"
    assert first["timestamp"].startswith("2026-12-06T09:59:00")  # date du job, pas de l'import
    assert first["details"]["vulnerability_id"] == "CVE-2025-0001"
    assert first["details"]["ci"]["job_id"] == 10
    assert first["details"]["ci"]["job_url"] == "https://gitlab.example.com/grp/app/-/jobs/10"
    assert first["details"]["ci"]["commit_sha"] == "abc123"
    assert first["details"]["artifact"] == {"type": "trivy", "path": "trivy-report.json"}


def test_secrets_inside_reports_are_masked():
    gitlab = FakeGitLab({(10, "trivy-report.json"): TRIVY_REPORT})
    store, sink, processor = make_env([make_client()], gitlab)
    store.enqueue("webhook:acme:1", "acme", "build", job_hook(10, "trivy_scan"))
    drain(processor)
    text = json.dumps(sink.events)
    assert "hunter2hunter2" not in text
    assert "[MASKED]" in text


def test_same_job_from_job_hook_and_pipeline_hook_is_downloaded_once():
    gitlab = FakeGitLab({(10, "trivy-report.json"): TRIVY_REPORT})
    store, sink, processor = make_env([make_client()], gitlab)

    store.enqueue("webhook:acme:1", "acme", "build", job_hook(10, "trivy_scan"))
    store.enqueue("webhook:acme:2", "acme", "pipeline", pipeline_hook(
        [{"id": 10, "name": "trivy_scan", "stage": "test", "status": "success"}]))
    drain(processor)

    assert gitlab.downloads == [(10, "trivy-report.json")]
    assert len(by_source(sink, "TRIVY")) == 3


def test_same_vulnerabilities_in_next_pipeline_are_not_reemitted():
    gitlab = FakeGitLab({(10, "trivy-report.json"): TRIVY_REPORT, (20, "trivy-report.json"): TRIVY_REPORT})
    store, sink, processor = make_env([make_client()], gitlab)

    store.enqueue("webhook:acme:1", "acme", "build", job_hook(10, "trivy_scan", pipeline_id=5))
    drain(processor)
    store.enqueue("webhook:acme:2", "acme", "build", job_hook(20, "trivy_scan", pipeline_id=6))
    drain(processor)

    assert len(gitlab.downloads) == 2          # les deux rapports ont été lus
    assert len(by_source(sink, "TRIVY")) == 3  # mais rien de nouveau n'a été produit


def test_two_clients_scanning_the_same_image_do_not_hide_each_other():
    gitlab = FakeGitLab({(10, "trivy-report.json"): TRIVY_REPORT})
    store, sink, processor = make_env([make_client("acme"), make_client("globex")], gitlab)

    store.enqueue("webhook:acme:1", "acme", "build", job_hook(10, "trivy_scan"))
    store.enqueue("webhook:globex:1", "globex", "build", job_hook(10, "trivy_scan"))
    drain(processor)

    assert len(by_source(sink, "TRIVY")) == 6
    assert len({e["id"] for e in sink.events}) == 6


def test_failed_trivy_job_still_reads_its_report():
    """`trivy --exit-code 1` fait échouer le job quand il trouve des failles : le rapport est justement utile."""
    gitlab = FakeGitLab({(10, "trivy-report.json"): TRIVY_REPORT})
    store, sink, processor = make_env([make_client()], gitlab)
    store.enqueue("webhook:acme:1", "acme", "build", job_hook(10, "trivy_scan", status="failed"))
    drain(processor)
    assert len(by_source(sink, "TRIVY")) == 3
    assert len(by_source(sink, "GITLAB")) == 1  # + l'évènement d'échec du job lui-même


def test_missing_or_invalid_artifact_gives_no_event_and_no_retry_loop():
    gitlab = FakeGitLab({(11, "trivy-report.json"): b"<html>not json</html>"})
    store, sink, processor = make_env([make_client()], gitlab)
    store.enqueue("webhook:acme:1", "acme", "build", job_hook(10, "trivy_scan"))  # pas d'artifact (404)
    store.enqueue("webhook:acme:2", "acme", "build", job_hook(11, "trivy_scan"))  # JSON invalide
    drain(processor)
    assert by_source(sink, "TRIVY") == []
    assert store.stats()["inbox"] == {"done": 4}  # 2 webhooks + 2 livraisons artifact, toutes terminées


def test_job_without_matching_rule_is_never_downloaded():
    gitlab = FakeGitLab({(10, "trivy-report.json"): TRIVY_REPORT})
    store, sink, processor = make_env([make_client()], gitlab)
    store.enqueue("webhook:acme:1", "acme", "build", job_hook(10, "unit-tests"))
    store.enqueue("webhook:acme:2", "acme", "build", job_hook(11, "trivy_scan", status="running"))
    drain(processor)
    assert gitlab.downloads == []


def test_max_events_keeps_the_most_severe_then_continues_next_time():
    rule = ArtifactRule("trivy*", "trivy-report.json", "trivy", min_severity="UNKNOWN", max_events=2)
    gitlab = FakeGitLab({(10, "trivy-report.json"): TRIVY_REPORT, (20, "trivy-report.json"): TRIVY_REPORT})
    store, sink, processor = make_env([make_client(rules=[rule])], gitlab)

    store.enqueue("webhook:acme:1", "acme", "build", job_hook(10, "trivy_scan"))
    drain(processor)
    assert [e["severity"] for e in by_source(sink, "TRIVY")] == ["CRITICAL", "HIGH"]

    store.enqueue("webhook:acme:2", "acme", "build", job_hook(20, "trivy_scan", pipeline_id=6))
    drain(processor)
    # le deuxième passage ne répète pas les 2 premiers : il prend la suite
    assert [e["severity"] for e in by_source(sink, "TRIVY")] == ["CRITICAL", "HIGH", "MEDIUM", "LOW"]


# --------------------------------------------------------------------------
# SonarQube
# --------------------------------------------------------------------------

def test_parse_report_task():
    info = parse_report_task(SONAR_REPORT_TASK.decode())
    assert info["projectKey"] == "intelliops_backend"
    assert info["ceTaskId"] == "AYx-task-1"


ISSUES = [
    {"key": "AY-1", "rule": "python:S1481", "severity": "MINOR", "component": "intelliops_backend:src/a.py",
     "type": "CODE_SMELL", "status": "OPEN", "message": "Remove unused variable", "line": 3,
     "creationDate": "2026-12-06T09:00:00+0000", "tags": []},
    {"key": "AY-2", "rule": "python:S2068", "severity": "BLOCKER", "component": "intelliops_backend:src/b.py",
     "type": "VULNERABILITY", "status": "OPEN", "message": "Hard-coded credential", "line": 9,
     "creationDate": "2026-12-06T09:00:00+0000", "tags": ["cwe"]},
]
FAILED_GATE = {"status": "ERROR", "conditions": [
    {"status": "OK", "metricKey": "coverage"},
    {"status": "ERROR", "metricKey": "new_vulnerabilities", "comparator": "GT", "errorThreshold": "0", "actualValue": "1"},
]}


def test_sonarqube_issues_and_failed_quality_gate_become_events():
    gitlab = FakeGitLab({(30, ".scannerwork/report-task.txt"): SONAR_REPORT_TASK})
    sonar = FakeSonar(issues=ISSUES, gate=FAILED_GATE)
    store, sink, processor = make_env([make_client()], gitlab, sonar)

    store.enqueue("webhook:acme:1", "acme", "build", job_hook(30, "sonarqube-check"))
    drain(processor)

    events = by_source(sink, "SONARQUBE")
    assert [e["event_type"] for e in events] == ["QUALITY_GATE_FAILED", "CODE_ISSUE", "CODE_ISSUE"]
    assert [e["severity"] for e in events] == ["HIGH", "BLOCKER", "MINOR"]
    gate = events[0]
    assert gate["details"]["failed_conditions"] == [
        {"metric": "new_vulnerabilities", "comparator": "GT", "threshold": "0", "actual": "1"}]
    assert gate["details"]["ci"]["job_name"] == "sonarqube-check"
    # le quality gate lu est celui de CETTE analyse
    assert ("gate", "intelliops_backend", "AN-1") in sonar.calls


def test_sonarqube_passing_gate_gives_no_gate_event():
    gitlab = FakeGitLab({(30, ".scannerwork/report-task.txt"): SONAR_REPORT_TASK})
    store, sink, processor = make_env([make_client()], gitlab, FakeSonar(issues=ISSUES))
    store.enqueue("webhook:acme:1", "acme", "build", job_hook(30, "sonarqube-check"))
    drain(processor)
    assert [e["event_type"] for e in by_source(sink, "SONARQUBE")] == ["CODE_ISSUE", "CODE_ISSUE"]


def test_sonarqube_analysis_not_finished_is_retried_later():
    gitlab = FakeGitLab({(30, ".scannerwork/report-task.txt"): SONAR_REPORT_TASK})
    sonar = FakeSonar(task_statuses=("IN_PROGRESS", "SUCCESS"), issues=ISSUES)
    store, sink, processor = make_env([make_client()], gitlab, sonar)

    store.enqueue("webhook:acme:1", "acme", "build", job_hook(30, "sonarqube-check"))
    drain(processor)
    assert by_source(sink, "SONARQUBE") == []
    assert store.stats()["inbox"] == {"done": 1, "pending": 1}  # la livraison artifact attend son prochain essai

    # on avance l'horloge : l'essai est dû tout de suite
    import sqlite3
    with sqlite3.connect(store.db_path) as conn:
        conn.execute("UPDATE inbox SET next_attempt = '2000-01-01T00:00:00+00:00' WHERE status = 'pending'")
    drain(processor)
    assert len(by_source(sink, "SONARQUBE")) == 2
    assert store.stats()["inbox"] == {"done": 2}


def test_sonarqube_failed_analysis_gives_nothing():
    gitlab = FakeGitLab({(30, ".scannerwork/report-task.txt"): SONAR_REPORT_TASK})
    store, sink, processor = make_env([make_client()], gitlab, FakeSonar(task_statuses=("FAILED",), issues=ISSUES))
    store.enqueue("webhook:acme:1", "acme", "build", job_hook(30, "sonarqube-check"))
    drain(processor)
    assert by_source(sink, "SONARQUBE") == []
    assert store.stats()["inbox"] == {"done": 2}


def test_sonarqube_url_comes_from_config_never_from_the_artifact():
    """report-task.txt contient serverUrl=https://evil.example.org : il ne doit jamais être appelé."""
    from webhook.artifacts import default_sonar_factory
    collector = default_sonar_factory(make_client())
    assert collector.url == "https://sonar.acme.test"
    assert "evil" not in collector.url


# --------------------------------------------------------------------------
# Pipeline Hook, rattrapage
# --------------------------------------------------------------------------

def test_pipeline_hook_keeps_only_the_last_attempt_of_a_retried_job():
    payload = pipeline_hook([
        {"id": 10, "name": "trivy_scan", "status": "failed"},
        {"id": 12, "name": "trivy_scan", "status": "success"},
    ])
    jobs = jobs_from_delivery("pipeline", payload)
    assert [job["id"] for job, _ in jobs] == [12]


def test_reconciler_reads_artifacts_of_successful_pipelines_too():
    gitlab = FakeGitLab({(501, "trivy-report.json"): TRIVY_REPORT})
    store, sink, processor = make_env([make_client()], gitlab)
    reconciler = Reconciler(store, {"acme": make_client()}, api_factory=lambda client: gitlab)

    assert reconciler.run_once() == 1
    drain(processor)

    assert gitlab.downloads == [(501, "trivy-report.json")]
    assert len(by_source(sink, "TRIVY")) == 3
    assert all(e["details"]["ci"]["job_id"] == 501 for e in by_source(sink, "TRIVY"))


def test_client_without_rules_behaves_exactly_as_before():
    gitlab = FakeGitLab({(10, "trivy-report.json"): TRIVY_REPORT})
    store, sink, processor = make_env([make_client(rules=[], sonarqube=False)], gitlab)
    store.enqueue("webhook:acme:1", "acme", "build", job_hook(10, "trivy_scan"))
    drain(processor)
    assert gitlab.downloads == []
    assert store.stats()["inbox"] == {"done": 1}
