"""Réglages du service webhook, lus depuis l'environnement (.env)."""

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(dotenv_path=BASE_DIR / ".env")


def _int(name: str, default: int) -> int:
    value = os.getenv(name)
    return int(value) if value not in (None, "") else default


@dataclass(frozen=True)
class Settings:
    db_path: Path
    clients_file: str | None
    max_body_bytes: int
    signature_tolerance_seconds: int
    worker_poll_seconds: int
    max_delivery_attempts: int
    reconcile_interval_seconds: int
    reconcile_lookback_hours: int
    reconcile_overlap_seconds: int
    retention_days: int
    event_sink: str
    events_file: Path
    agent2_events_url: str | None
    agent2_token: str | None
    admin_token: str | None
    api_timeout_seconds: int

    @classmethod
    def from_env(cls) -> "Settings":
        data_dir = Path(os.getenv("AGENT1_DATA_DIR", BASE_DIR / "data"))
        return cls(
            db_path=Path(os.getenv("WEBHOOK_DB_PATH", data_dir / "gitlab_webhooks.sqlite3")),
            clients_file=os.getenv("GITLAB_CLIENTS_FILE") or None,
            max_body_bytes=_int("WEBHOOK_MAX_BODY_BYTES", 10 * 1024 * 1024),
            signature_tolerance_seconds=_int("WEBHOOK_SIGNATURE_TOLERANCE_SECONDS", 300),
            worker_poll_seconds=_int("WEBHOOK_WORKER_POLL_SECONDS", 2),
            max_delivery_attempts=_int("WEBHOOK_MAX_ATTEMPTS", 8),
            reconcile_interval_seconds=_int("GITLAB_RECONCILE_INTERVAL_SECONDS", 600),
            reconcile_lookback_hours=_int("GITLAB_RECONCILE_LOOKBACK_HOURS", 24),
            reconcile_overlap_seconds=_int("GITLAB_RECONCILE_OVERLAP_SECONDS", 300),
            retention_days=_int("WEBHOOK_RETENTION_DAYS", 30),
            event_sink=os.getenv("EVENT_SINK", "jsonl").lower(),
            events_file=Path(os.getenv("EVENTS_FILE", data_dir / "gitlab_events.jsonl")),
            agent2_events_url=os.getenv("AGENT2_EVENTS_URL") or None,
            agent2_token=os.getenv("AGENT2_TOKEN") or None,
            admin_token=os.getenv("AGENT1_ADMIN_TOKEN") or None,
            api_timeout_seconds=_int("GITLAB_API_TIMEOUT_SECONDS", 20),
        )
