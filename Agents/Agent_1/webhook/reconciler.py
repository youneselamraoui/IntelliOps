"""
Rattrapage par l'API GitLab.

GitLab ne garantit pas la livraison des webhooks : pas de calendrier de
réessai documenté, désactivation temporaire après 4 échecs consécutifs et
définitive après 40. Le rattrapage comble ces trous :

  1. pour chaque client disposant d'un token read_api et chaque projet,
     lister les pipelines mis à jour depuis le dernier passage ;
  2. pour chaque pipeline terminé, reconstruire un payload « Pipeline Hook »
     (avec ses jobs) et le déposer dans l'inbox avec une clé déterministe ;
  3. le worker le traite exactement comme un webhook : l'Event.id stable
     garantit qu'un échec déjà reçu par webhook n'est pas reproduit.

Un évènement qui n'existe QUE grâce au rattrapage signifie qu'un webhook a
été manqué : il est compté dans /status (events_missed_by_webhook).
"""

import logging
import threading
from datetime import datetime, timedelta, timezone

from config.gitlab_config import GitLabClient
from normalizers.gitlab_normalizer import PIPELINE_TERMINAL, pipeline_hook_from_api
from state.webhook_store import WebhookStore
from webhook.gitlab_api import GitLabAPI, GitLabAPIError

log = logging.getLogger("agent1.webhook.reconciler")


class Reconciler:

    def __init__(self, store: WebhookStore, clients: dict[str, GitLabClient],
                 lookback_hours: int = 24, overlap_seconds: int = 300,
                 api_timeout: int = 20, api_factory=None, on_enqueued=None):
        self.store = store
        self.clients = clients
        self.lookback = timedelta(hours=lookback_hours)
        self.overlap = timedelta(seconds=overlap_seconds)
        self.api_factory = api_factory or (lambda client: GitLabAPI(client, timeout=api_timeout))
        self.on_enqueued = on_enqueued or (lambda: None)
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()

    def start(self, interval_seconds: int) -> None:
        if interval_seconds <= 0:
            log.info("rattrapage périodique désactivé")
            return
        self._thread = threading.Thread(target=self._loop, args=(interval_seconds,),
                                        name="gitlab-reconciler", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=10)

    def _loop(self, interval: int) -> None:
        # Premier passage immédiat : rattrape ce qui a été perdu pendant un arrêt de l'agent
        while not self._stop.is_set():
            try:
                self.run_once()
            except Exception:
                log.exception("erreur inattendue pendant le rattrapage")
            self._stop.wait(interval)

    def run_once(self) -> int:
        """Renvoie le nombre de livraisons nouvellement déposées dans l'inbox."""
        if not self._lock.acquire(blocking=False):
            return 0  # un rattrapage est déjà en cours
        try:
            total = 0
            for client in self.clients.values():
                if not client.can_call_api:
                    continue
                for project_id in sorted(client.projects):
                    try:
                        total += self._reconcile_project(client, project_id)
                    except GitLabAPIError as error:
                        log.warning("[%s] rattrapage du projet %s impossible : %s",
                                    client.client_id, project_id, error)
            if total:
                self.on_enqueued()
            return total
        finally:
            self._lock.release()

    def _reconcile_project(self, client: GitLabClient, project_id: str) -> int:
        started = datetime.now(timezone.utc)
        since = self.store.get_cursor(client.client_id, project_id) or (started - self.lookback)
        api = self.api_factory(client)

        pipelines = [p for p in api.list_pipelines_updated_after(project_id, since)
                     if p.get("status") in PIPELINE_TERMINAL]
        project = api.get_project(project_id) if pipelines else {}

        enqueued = 0
        for pipeline in pipelines:
            # Les jobs servent aux échecs, et (si le client a des règles d'artifact) aux rapports
            # des pipelines réussis aussi.
            need_jobs = pipeline["status"] == "failed" or bool(client.artifact_rules)
            jobs = api.list_pipeline_jobs(project_id, pipeline["id"]) if need_jobs else []
            payload = pipeline_hook_from_api(pipeline, jobs, project_id, project)
            # La date de mise à jour fait partie de la clé : un « Retry » d'un job dans un pipeline
            # déjà connu change updated_at, donc il est de nouveau examiné. Les doublons restent
            # impossibles : l'Event.id (basé sur job_id) empêche de recréer un évènement existant.
            version = pipeline.get("updated_at") or pipeline.get("finished_at") or ""
            key = (f"reconcile:{client.client_id}:{project_id}:pipeline:"
                   f"{pipeline['id']}:{pipeline['status']}:{version}")
            if self.store.enqueue(key, client.client_id, "pipeline", payload, origin="reconcile"):
                enqueued += 1

        # Chevauchement volontaire : la déduplication rend les doublons sans effet
        self.store.set_cursor(client.client_id, project_id, started - self.overlap)
        if enqueued:
            log.info("[%s] projet %s : %d pipeline(s) déposé(s) pour rattrapage",
                     client.client_id, project_id, enqueued)
        return enqueued