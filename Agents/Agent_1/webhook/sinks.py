"""
Destinations des Event produits (« outbox » -> sink).

  - jsonl : ajoute une ligne JSON par évènement dans un fichier (défaut, utile en test)
  - http  : POST vers l'agent 2 (AGENT2_EVENTS_URL), avec un Bearer optionnel
  - both  : les deux

Un évènement n'est marqué « livré » qu'après le succès du sink : en cas de
panne de l'agent 2, il reste dans l'outbox et sera renvoyé (au moins une fois).
L'agent 2 peut dédupliquer sur `id`, qui est stable.
"""

import json
import os
import threading
from dataclasses import asdict
from datetime import datetime
from pathlib import Path

import requests

from models.event import Event


def event_to_dict(event: Event) -> dict:
    data = asdict(event)
    data["timestamp"] = event.timestamp.isoformat() if isinstance(event.timestamp, datetime) else event.timestamp
    return data


class JsonlSink:

    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def emit(self, event: dict) -> None:
        line = json.dumps(event, ensure_ascii=False, default=str)
        with self._lock, open(self.path, "a", encoding="utf-8") as file:
            file.write(line + "\n")
            file.flush()
            os.fsync(file.fileno())


class HttpSink:

    def __init__(self, url: str, token: str | None = None, timeout: int = 10):
        self.url = url
        self.timeout = timeout
        self.session = requests.Session()
        if token:
            self.session.headers["Authorization"] = f"Bearer {token}"

    def emit(self, event: dict) -> None:
        response = self.session.post(self.url, json=event, timeout=self.timeout)
        if response.status_code >= 300:
            raise RuntimeError(f"agent 2 a répondu HTTP {response.status_code}")


class MultiSink:

    def __init__(self, sinks):
        self.sinks = list(sinks)

    def emit(self, event: dict) -> None:
        for sink in self.sinks:
            sink.emit(event)


def build_sink(settings):
    sinks = []
    if settings.event_sink in ("jsonl", "both"):
        sinks.append(JsonlSink(settings.events_file))
    if settings.event_sink in ("http", "both"):
        if not settings.agent2_events_url:
            raise ValueError("EVENT_SINK=http exige AGENT2_EVENTS_URL")
        sinks.append(HttpSink(settings.agent2_events_url, settings.agent2_token))
    if not sinks:
        raise ValueError(f"EVENT_SINK inconnu : {settings.event_sink}")
    return sinks[0] if len(sinks) == 1 else MultiSink(sinks)
