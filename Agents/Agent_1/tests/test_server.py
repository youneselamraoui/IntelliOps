import json
import threading
import time

import pytest
from fastapi.testclient import TestClient

from security.webhook_verifier import compute_signature
from tests.conftest import SECRET_TOKEN, SIGNING_TOKEN, load_fixture
from webhook.settings import Settings
from webhook_server import create_app


class ListSink:
    def __init__(self):
        self.events, self.fail = [], False

    def emit(self, event):
        if self.fail:
            raise RuntimeError("agent 2 down")
        self.events.append(event)


class FakeAPI:
    """Simule l'API GitLab (read_api)."""
    calls = []

    def __init__(self, client, pipelines=None):
        self.client = client

    def get_job_trace(self, project_id, job_id):
        FakeAPI.calls.append(("trace", job_id))
        return load_fixture("trace_python.txt")

    def get_project(self, project_id):
        return {"id": int(project_id), "path_with_namespace": "intelliops/demo-app",
                "web_url": "https://gitlab.com/intelliops/demo-app"}

    def list_pipelines_updated_after(self, project_id, since):
        FakeAPI.calls.append(("pipelines", since))
        return [
            {"id": 3100000001, "project_id": int(project_id), "status": "failed", "ref": "main",
             "sha": "abc", "created_at": "2026-12-05T10:00:00Z", "updated_at": "2026-12-05T10:04:31Z",
             "web_url": "https://gitlab.com/intelliops/demo-app/-/pipelines/3100000001"},
            {"id": 3100000002, "project_id": int(project_id), "status": "running", "ref": "main"},
            {"id": 3100000003, "project_id": int(project_id), "status": "success", "ref": "dev",
             "sha": "def", "created_at": "2026-12-05T11:00:00Z", "finished_at": "2026-12-05T11:02:00Z",
             "web_url": "https://gitlab.com/intelliops/demo-app/-/pipelines/3100000003"},
        ]

    def list_pipeline_jobs(self, project_id, pipeline_id):
        return [{"id": 9002, "name": "unit-tests", "stage": "test", "status": "failed",
                 "failure_reason": "script_failure", "allow_failure": False,
                 "created_at": "2026-12-05T10:00:00Z", "finished_at": "2026-12-05T10:03:40Z"}]


@pytest.fixture
def env(tmp_path, signed_client, legacy_client):
    FakeAPI.calls = []
    settings = Settings.from_env()
    settings = settings.__class__(**{**settings.__dict__, "db_path": tmp_path / "state.sqlite3",
                                     "admin_token": "admin-secret"})
    sink = ListSink()
    app = create_app(settings, clients={"acme": signed_client, "legacy": legacy_client},
                     sink=sink, api_factory=FakeAPI, start_background=False)
    with TestClient(app) as http:
        yield http, app, sink


def post_signed(http, payload, event="Pipeline Hook", client="acme", msg_id="msg_1", token=SIGNING_TOKEN):
    body = json.dumps(payload).encode()
    ts = str(int(time.time()))
    return http.post(f"/webhooks/gitlab/{client}", content=body, headers={
        "Content-Type": "application/json",
        "X-Gitlab-Event": event,
        "webhook-id": msg_id,
        "webhook-timestamp": ts,
        "webhook-signature": compute_signature(token, msg_id, ts, body),
        "Idempotency-Key": msg_id,
    })


def test_health(env):
    http, _, _ = env
    assert http.get("/health").json() == {"status": "ok"}


def test_full_flow_job_then_pipeline_without_duplicates(env):
    http, app, sink = env

    r = post_signed(http, load_fixture("job_failed.json"), event="Job Hook", msg_id="job-1")
    assert r.status_code == 202 and r.json()["auth"] == "signature"
    app.state.processor.run_once()

    assert len(sink.events) == 1
    event = sink.events[0]
    assert event["id"] == "gitlab:acme:89112860:job:9002:failed"
    assert event["environment"] == "staging"
    assert event["details"]["error_type"] == "KeyError"
    assert isinstance(event["timestamp"], str)
    assert FakeAPI.calls == [("trace", 9002)]

    # Le Pipeline Hook arrive ensuite : unit-tests est déjà connu -> seul « lint » est nouveau
    r = post_signed(http, load_fixture("pipeline_failed.json"), msg_id="pipe-1")
    assert r.status_code == 202
    app.state.processor.run_once()
    assert [e["details"]["job_name"] for e in sink.events] == ["unit-tests", "lint"]
    assert ("trace", 9002) == FakeAPI.calls[0] and FakeAPI.calls.count(("trace", 9002)) == 1

    # GitLab renvoie la même livraison (même webhook-id) -> doublon
    r = post_signed(http, load_fixture("pipeline_failed.json"), msg_id="pipe-1")
    assert r.json() == {"status": "duplicate"}


def test_auth_failures(env):
    http, _, _ = env
    body = json.dumps(load_fixture("pipeline_failed.json"))
    # Pas de signature
    r = http.post("/webhooks/gitlab/acme", content=body, headers={"X-Gitlab-Event": "Pipeline Hook"})
    assert r.status_code == 401
    # Mauvais token de signature
    r = post_signed(http, load_fixture("pipeline_failed.json"), token="whsec_" + "A" * 32)
    assert r.status_code == 401
    # Client inconnu
    assert post_signed(http, {}, client="nobody").status_code == 404


def test_legacy_secret_token_and_ignored_cases(env):
    http, _, _ = env
    payload = load_fixture("pipeline_failed.json")
    headers = {"X-Gitlab-Event": "Pipeline Hook", "X-Gitlab-Token": SECRET_TOKEN,
               "X-Gitlab-Event-UUID": "uuid-1"}
    r = http.post("/webhooks/gitlab/legacy", content=json.dumps(payload), headers=headers)
    assert r.status_code == 202 and r.json()["auth"] == "secret_token"

    # Type d'évènement non géré -> 200 (ne doit pas faire désactiver le webhook)
    r = http.post("/webhooks/gitlab/legacy", content="{}", headers={**headers, "X-Gitlab-Event": "Push Hook"})
    assert r.status_code == 200 and r.json()["status"] == "ignored"

    # Projet non autorisé -> 200 ignored
    other = json.loads(json.dumps(payload))
    other["project"]["id"] = 1
    r = http.post("/webhooks/gitlab/legacy", content=json.dumps(other), headers={**headers, "X-Gitlab-Event-UUID": "u2"})
    assert r.json()["reason"] == "project not allowed"

    # JSON invalide après authentification -> 400
    r = http.post("/webhooks/gitlab/legacy", content="{not json", headers=headers)
    assert r.status_code == 400


def test_body_too_large(env, monkeypatch):
    http, _, _ = env
    r = http.post("/webhooks/gitlab/acme", content=b"x" * (10 * 1024 * 1024 + 1),
                  headers={"X-Gitlab-Event": "Pipeline Hook"})
    assert r.status_code == 413


def test_sink_failure_keeps_event_in_outbox(env):
    http, app, sink = env
    sink.fail = True
    post_signed(http, load_fixture("job_failed.json"), event="Job Hook", msg_id="job-x")
    app.state.processor.run_once()
    assert sink.events == []
    assert app.state.store.stats()["events_pending_delivery"] == 1

    sink.fail = False
    app.state.processor.run_once()
    assert len(sink.events) == 1
    assert app.state.store.stats()["events_pending_delivery"] == 0


def test_reconcile_catches_missed_webhooks_and_dedupes(env):
    http, app, sink = env

    # Le Job Hook est bien arrivé...
    post_signed(http, load_fixture("job_failed.json"), event="Job Hook", msg_id="job-1")
    app.state.processor.run_once()
    assert len(sink.events) == 1

    # ...mais le Pipeline Hook de 3100000003 (success) a été perdu : le rattrapage le retrouve
    r = http.post("/admin/reconcile", headers={"Authorization": "Bearer admin-secret"})
    assert r.json() == {"enqueued": 2}  # failed + success ; running est ignoré
    app.state.processor.run_once()

    ids = [e["id"] for e in sink.events]
    assert ids.count("gitlab:acme:89112860:job:9002:failed") == 1  # pas de doublon
    assert "gitlab:acme:89112860:pipeline:3100000003:success" in ids
    assert sink.events[-1]["details"]["origin"] == "reconcile"

    status = http.get("/status", headers={"Authorization": "Bearer admin-secret"}).json()
    assert status["events_missed_by_webhook"] == 1

    # 2e passage : curseur avancé, livraisons déjà connues -> rien de nouveau
    assert app.state.reconciler.run_once() == 0


def test_admin_endpoints_hidden_without_token(env):
    http, _, _ = env
    assert http.get("/status").status_code == 404
    assert http.get("/status", headers={"Authorization": "Bearer wrong"}).status_code == 404


def test_concurrent_identical_deliveries_are_stored_once(env):
    _, app, _ = env
    store = app.state.store
    results = []

    def worker():
        results.append(store.enqueue("webhook:acme:same", "acme", "build", "{}"))

    threads = [threading.Thread(target=worker) for _ in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results.count(True) == 1


def test_failed_delivery_is_retried_then_dead(env):
    _, app, _ = env
    store = app.state.store
    store.enqueue("webhook:acme:bad", "acme", "pipeline", "{not json")
    processor = app.state.processor
    processor.max_attempts = 2
    processor.run_once()
    stats = store.stats()["inbox"]
    assert stats.get("pending") == 1  # reprogrammée plus tard (backoff)
    # forcer l'échéance pour tester le passage en « dead »
    with store._connect() as conn:
        conn.execute("UPDATE inbox SET next_attempt = '2000-01-01T00:00:00+00:00'")
    processor.run_once()
    assert store.stats()["inbox"].get("dead") == 1


def test_reconcile_catches_retried_job_in_same_pipeline(env, monkeypatch):
    """Retry d'un job dans un pipeline déjà rattrapé : le nouvel échec doit être trouvé."""
    http, app, sink = env
    assert app.state.reconciler.run_once() == 2
    app.state.processor.run_once()
    before = [e["id"] for e in sink.events]
    assert "gitlab:acme:89112860:job:9002:failed" in before

    # Même pipeline, même statut « failed », mais mis à jour : un nouveau job a échoué
    def updated_pipelines(self, project_id, since):
        return [{"id": 3100000001, "project_id": int(project_id), "status": "failed", "ref": "main",
                 "sha": "abc", "created_at": "2026-12-05T10:00:00Z", "updated_at": "2026-12-05T12:30:00Z",
                 "web_url": "https://gitlab.com/intelliops/demo-app/-/pipelines/3100000001"}]

    def jobs_after_retry(self, project_id, pipeline_id):
        job = {"name": "unit-tests", "stage": "test", "status": "failed",
               "failure_reason": "script_failure", "allow_failure": False,
               "created_at": "2026-12-05T10:00:00Z"}
        return [{**job, "id": 9002, "finished_at": "2026-12-05T10:03:40Z"},
                {**job, "id": 9005, "finished_at": "2026-12-05T12:29:50Z"}]

    monkeypatch.setattr(FakeAPI, "list_pipelines_updated_after", updated_pipelines)
    monkeypatch.setattr(FakeAPI, "list_pipeline_jobs", jobs_after_retry)

    assert app.state.reconciler.run_once() == 1
    app.state.processor.run_once()
    ids = [e["id"] for e in sink.events]
    assert "gitlab:acme:89112860:job:9005:failed" in ids
    assert ids.count("gitlab:acme:89112860:job:9002:failed") == 1  # l'ancien échec n'est pas dupliqué

    # Rien de nouveau au passage suivant
    assert app.state.reconciler.run_once() == 0
