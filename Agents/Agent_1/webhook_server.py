"""
IntelliOps — Agent 1 — récepteur de webhooks GitLab (mode push).

Lancement (depuis le dossier Agent_1) :
    uvicorn webhook_server:create_app --factory --host 0.0.0.0 --port 8000
    (ou simplement : python webhook_server.py)

URL à déclarer dans GitLab (Settings > Webhooks), une par client :
    https://<adresse publique>/webhooks/gitlab/<client_id>
Évènements à cocher : « Pipeline events » et « Job events ».
Pour lire les rapports Trivy / SonarQube (artifacts), voir « artifact_rules » dans
config/gitlab_clients.json et EXPLICATIONS_ARTIFACTS.md.

Chemin d'une requête :
    1. client_id connu ?                                  sinon 404
    2. taille du corps raisonnable ?                      sinon 413
    3. signature (ou secret token) valide ?               sinon 401
    4. X-Gitlab-Event = Pipeline Hook / Job Hook ?        sinon 200 "ignored"
    5. JSON valide et projet autorisé pour ce client ?    sinon 400 / 200 "ignored"
    6. stockage dans l'inbox (dédupliqué par webhook-id)  -> 202 "accepted" / 200 "duplicate"
Le traitement (log du job, normalisation, envoi) se fait ensuite en arrière-plan.
"""

import hashlib
import hmac
import json
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse

from config.gitlab_config import load_gitlab_clients
from security.webhook_verifier import verify_request
from state.webhook_store import WebhookStore
from webhook.processor import DeliveryProcessor
from webhook.reconciler import Reconciler
from webhook.settings import Settings
from webhook.sinks import build_sink

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("agent1.webhook")

SUPPORTED_EVENTS = {
    "Pipeline Hook": "pipeline",
    "Job Hook": "build",
}


def create_app(settings: Settings | None = None, clients=None, sink=None,
               api_factory=None, start_background: bool = True, sonar_factory=None) -> FastAPI:
    settings = settings or Settings.from_env()
    clients = clients if clients is not None else load_gitlab_clients(settings.clients_file)
    store = WebhookStore(settings.db_path)
    sink = sink or build_sink(settings)

    processor = DeliveryProcessor(store, clients, sink, settings.max_delivery_attempts,
                                  settings.api_timeout_seconds, api_factory, sonar_factory)
    reconciler = Reconciler(store, clients, settings.reconcile_lookback_hours,
                            settings.reconcile_overlap_seconds, settings.api_timeout_seconds,
                            api_factory, on_enqueued=processor.wakeup.set)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        log.info("clients chargés : %s", ", ".join(sorted(clients)))
        store.purge(settings.retention_days)
        if start_background:
            processor.start(settings.worker_poll_seconds)
            reconciler.start(settings.reconcile_interval_seconds)
        yield
        reconciler.stop()
        processor.stop()

    app = FastAPI(title="IntelliOps Agent 1 - GitLab webhooks", version="2.0.0",
                  lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.store = store
    app.state.processor = processor
    app.state.reconciler = reconciler
    app.state.clients = clients

    def require_admin(authorization: str | None) -> None:
        expected = settings.admin_token
        provided = (authorization or "").removeprefix("Bearer ").strip()
        if not expected or not hmac.compare_digest(expected.encode(), provided.encode()):
            raise HTTPException(status_code=404)  # ne pas révéler l'existence de l'endpoint

    @app.get("/health")
    def health():
        return {"status": "ok"}

    @app.get("/status")
    def status(authorization: str | None = Header(default=None)):
        require_admin(authorization)
        return {"clients": sorted(clients), **store.stats()}

    @app.post("/admin/reconcile")
    def reconcile_now(authorization: str | None = Header(default=None)):
        require_admin(authorization)
        return {"enqueued": reconciler.run_once()}

    @app.post("/webhooks/gitlab/{client_id}")
    async def receive(client_id: str, request: Request):
        client = clients.get(client_id)
        if client is None:
            raise HTTPException(status_code=404, detail="unknown client")

        declared = request.headers.get("content-length")
        if declared and declared.isdigit() and int(declared) > settings.max_body_bytes:
            raise HTTPException(status_code=413, detail="payload too large")
        body = await request.body()
        if len(body) > settings.max_body_bytes:
            raise HTTPException(status_code=413, detail="payload too large")

        result = verify_request(client, request.headers, body, settings.signature_tolerance_seconds)
        if not result.ok:
            # On journalise la raison, jamais le token reçu
            log.warning("[%s] webhook refusé (%s) depuis %s", client_id, result.reason,
                        request.client.host if request.client else "?")
            raise HTTPException(status_code=401, detail="invalid webhook credentials")

        gitlab_event = request.headers.get("x-gitlab-event", "")
        kind = SUPPORTED_EVENTS.get(gitlab_event)
        if kind is None:
            # 2xx : un type non coché par erreur ne doit pas faire désactiver le webhook
            return JSONResponse({"status": "ignored", "reason": "unsupported event"}, status_code=200)

        try:
            payload = json.loads(body)
        except ValueError:
            raise HTTPException(status_code=400, detail="invalid JSON")
        if not isinstance(payload, dict) or payload.get("object_kind") != kind:
            raise HTTPException(status_code=400, detail="unexpected payload")

        project_id = (payload.get("project") or {}).get("id") or payload.get("project_id")
        if not client.allows_project(project_id):
            log.warning("[%s] projet %s non autorisé pour ce client : ignoré", client_id, project_id)
            return JSONResponse({"status": "ignored", "reason": "project not allowed"}, status_code=200)

        delivery_id = (
            request.headers.get("webhook-id")
            or request.headers.get("idempotency-key")
            or request.headers.get("x-gitlab-event-uuid")
            or hashlib.sha256(body).hexdigest()
        )
        key = f"webhook:{client_id}:{delivery_id}"

        if not app.state.store.enqueue(key, client_id, kind, body.decode("utf-8"), origin="webhook"):
            return JSONResponse({"status": "duplicate"}, status_code=200)

        processor.wakeup.set()
        return JSONResponse({"status": "accepted", "auth": result.method}, status_code=202)

    return app


if __name__ == "__main__":
    import os

    import uvicorn

    uvicorn.run(
        "webhook_server:create_app",
        factory=True,
        host=os.getenv("AGENT1_HOST", "0.0.0.0"),
        port=int(os.getenv("AGENT1_PORT", "8000")),
        proxy_headers=True,
    )
