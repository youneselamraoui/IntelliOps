"""
Traitement asynchrone des livraisons stockées dans l'inbox.

Le endpoint HTTP ne fait que vérifier, stocker et répondre (en quelques
millisecondes) : GitLab considère une réponse lente comme un échec, et
4 échecs consécutifs désactivent temporairement le webhook. Tout le reste
(appel API pour le log, normalisation, envoi à l'agent 2) se fait ici,
dans un thread de fond.
"""

import json
import logging
import threading

from config.gitlab_config import GitLabClient
from normalizers.gitlab_normalizer import GitLabNormalizer
from state.webhook_store import WebhookStore
from webhook.artifacts import (
    ARTIFACT_KIND,
    ArtifactNotReady,
    build_artifact_events,
    enqueue_artifact_jobs,
)
from webhook.gitlab_api import GitLabAPI, GitLabAPIError
from webhook.sinks import event_to_dict

log = logging.getLogger("agent1.webhook.processor")

PIPELINE = "pipeline"
JOB = "build"


class DeliveryProcessor:

    def __init__(self, store: WebhookStore, clients: dict[str, GitLabClient], sink,
                 max_attempts: int = 8, api_timeout: int = 20, api_factory=None, sonar_factory=None):
        self.store = store
        self.sonar_factory = sonar_factory
        self.clients = clients
        self.sink = sink
        self.max_attempts = max_attempts
        self.normalizer = GitLabNormalizer()
        self.api_factory = api_factory or (lambda client: GitLabAPI(client, timeout=api_timeout))
        self.wakeup = threading.Event()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    # ------------------------------------------------------------ boucle

    def start(self, poll_seconds: int = 2) -> None:
        self._thread = threading.Thread(target=self._loop, args=(poll_seconds,),
                                        name="webhook-processor", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self.wakeup.set()
        if self._thread:
            self._thread.join(timeout=10)

    def _loop(self, poll_seconds: int) -> None:
        while not self._stop.is_set():
            try:
                self.run_once()
            except Exception:  # la boucle ne doit jamais mourir
                log.exception("erreur inattendue dans la boucle de traitement")
            self.wakeup.wait(poll_seconds)
            self.wakeup.clear()

    def run_once(self) -> None:
        for row in self.store.due_deliveries():
            self.process_delivery(row)
        self.dispatch_events()

    # ------------------------------------------------------------ livraison -> Event

    def process_delivery(self, row) -> None:
        key = row["delivery_key"]
        client = self.clients.get(row["client_id"])
        try:
            if client is None:
                raise ValueError(f"client inconnu : {row['client_id']}")
            payload = json.loads(row["payload"])
            if row["event_kind"] == ARTIFACT_KIND:
                events = self._artifact_events(client, payload)
            else:
                events = self._normalize(client, row["event_kind"], payload, row["origin"])
                # AVANT complete_delivery : si l'écriture échoue, la livraison est rejouée et
                # l'ajout est idempotent (clé déterministe). Après, on pourrait perdre des artifacts.
                if enqueue_artifact_jobs(self.store, client, row["event_kind"], payload, row["origin"]):
                    self.wakeup.set()
            bodies = [
                (event.id, client.client_id, json.dumps(event_to_dict(event), ensure_ascii=False, default=str))
                for event in events
            ]
            created = self.store.complete_delivery(key, bodies, row["origin"])
            if created and row["origin"] == "reconcile":
                log.warning("[%s] %d évènement(s) rattrapé(s) par l'API : un webhook a été manqué "
                            "(webhook désactivé ? vérifier Settings > Webhooks)", client.client_id, created)
            log.info("[%s] livraison %s traitée : %d évènement(s), %d nouveau(x)",
                     row["client_id"], key, len(events), created)
        except ArtifactNotReady as error:
            log.info("livraison %s : %s, nouvel essai plus tard", key, error)
            self.store.fail_delivery(key, f"ArtifactNotReady: {error}", self.max_attempts)
        except Exception as error:
            log.warning("livraison %s en échec : %s", key, error)
            self.store.fail_delivery(key, f"{type(error).__name__}: {error}", self.max_attempts)

    def _normalize(self, client: GitLabClient, kind: str, payload: dict, origin: str):
        common = {"client_id": client.client_id, "environment": client.environment, "origin": origin}

        if kind == PIPELINE:
            # 1er passage sans log pour connaître les évènements réellement nouveaux
            events = self.normalizer.normalize_pipeline_hook(payload, emit_success=client.emit_success, **common)
            new_ids = {e.id for e in events} - self.store.existing_event_ids([e.id for e in events])
            to_fetch = [e for e in events if e.id in new_ids and e.details.get("job_id")]
            if not to_fetch:
                return [e for e in events if e.id in new_ids]
            project_id = payload.get("project", {}).get("id")
            logs = {e.details["job_id"]: self._fetch_log(client, project_id, e.details["job_id"]) for e in to_fetch}
            events = self.normalizer.normalize_pipeline_hook(
                payload, emit_success=client.emit_success, job_logs=logs, **common
            )
            return [e for e in events if e.id in new_ids]

        if kind == JOB:
            events = self.normalizer.normalize_job_hook(payload, **common)
            if not events or self.store.existing_event_ids([events[0].id]):
                return []
            job_log = self._fetch_log(client, payload.get("project_id"), payload.get("build_id"))
            return self.normalizer.normalize_job_hook(payload, job_log=job_log, **common)

        raise ValueError(f"type d'évènement non géré : {kind}")

    def _artifact_events(self, client: GitLabClient, data: dict):
        if not client.can_call_api:
            log.warning("[%s] artifact ignoré : aucun token read_api", client.client_id)
            return []
        return build_artifact_events(
            client, data, self.api_factory(client), self.store, self.sonar_factory
        )

    def _fetch_log(self, client: GitLabClient, project_id, job_id) -> str | None:
        """Le log est un bonus : son absence ne bloque pas la création de l'évènement."""
        if not (client.fetch_job_logs and client.can_call_api and project_id and job_id):
            return None
        try:
            return self.api_factory(client).get_job_trace(project_id, job_id)
        except GitLabAPIError as error:
            log.warning("[%s] log du job %s indisponible : %s", client.client_id, job_id, error)
            return None

    # ------------------------------------------------------------ outbox -> agent 2

    def dispatch_events(self) -> int:
        sent = 0
        for row in self.store.undelivered_events():
            try:
                self.sink.emit(json.loads(row["body"]))
                self.store.mark_event_delivered(row["event_id"])
                sent += 1
            except Exception as error:
                log.warning("envoi de %s impossible, nouvel essai plus tard : %s", row["event_id"], error)
                self.store.mark_event_failed(row["event_id"], str(error))
                break  # destination probablement indisponible : on n'insiste pas
        return sent
