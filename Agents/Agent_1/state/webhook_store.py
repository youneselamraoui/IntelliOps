"""
État persistant du récepteur de webhooks GitLab (SQLite, bibliothèque standard).

Pourquoi SQLite plutôt qu'un JSON :
  - chaque écriture est une transaction atomique (pas de fichier à moitié
    écrit si le conteneur s'arrête) ;
  - les contraintes PRIMARY KEY + INSERT OR IGNORE rendent la déduplication
    atomique, même avec plusieurs threads (requêtes HTTP, worker, rattrapage) ;
  - le mode WAL permet de lire pendant qu'on écrit.

Trois tables :
  inbox    : chaque livraison reçue, stockée AVANT de répondre à GitLab.
             Clé = identifiant de livraison (webhook-id / Idempotency-Key),
             donc une même livraison renvoyée par GitLab n'est stockée qu'une fois.
  events   : « outbox » des Event produits. Clé = Event.id déterministe,
             donc un même échec reçu par deux chemins n'est produit qu'une fois.
             `delivered_at` vaut NULL tant que l'évènement n'est pas transmis.
  cursors  : point de reprise du rattrapage par l'API, par client et projet.
"""

import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS inbox (
    delivery_key  TEXT PRIMARY KEY,
    client_id     TEXT NOT NULL,
    event_kind    TEXT NOT NULL,
    origin        TEXT NOT NULL,
    payload       TEXT NOT NULL,
    received_at   TEXT NOT NULL,
    status        TEXT NOT NULL DEFAULT 'pending',
    attempts      INTEGER NOT NULL DEFAULT 0,
    next_attempt  TEXT NOT NULL,
    last_error    TEXT
);
CREATE INDEX IF NOT EXISTS idx_inbox_pending ON inbox(status, next_attempt);

CREATE TABLE IF NOT EXISTS events (
    event_id      TEXT PRIMARY KEY,
    client_id     TEXT NOT NULL,
    delivery_key  TEXT,
    origin        TEXT NOT NULL,
    body          TEXT NOT NULL,
    created_at    TEXT NOT NULL,
    delivered_at  TEXT,
    attempts      INTEGER NOT NULL DEFAULT 0,
    last_error    TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_undelivered ON events(delivered_at);

CREATE TABLE IF NOT EXISTS cursors (
    client_id     TEXT NOT NULL,
    project_id    TEXT NOT NULL,
    updated_after TEXT NOT NULL,
    PRIMARY KEY (client_id, project_id)
);
"""


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="seconds")


class WebhookStore:

    def __init__(self, db_path: str | Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._write_lock = threading.Lock()
        with self._connect() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.executescript(SCHEMA)

    @contextmanager
    def _connect(self):
        conn = sqlite3.connect(self.db_path, timeout=30, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=30000")
        conn.execute("PRAGMA synchronous=NORMAL")
        try:
            yield conn
        finally:
            conn.close()

    @contextmanager
    def _transaction(self):
        with self._write_lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                yield conn
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise

    # ------------------------------------------------------------ inbox

    def enqueue(self, delivery_key: str, client_id: str, event_kind: str,
                payload: dict | str, origin: str = "webhook") -> bool:
        """Stocke une livraison. Renvoie False si elle était déjà connue (doublon)."""
        body = payload if isinstance(payload, str) else json.dumps(payload)
        now = _iso(_now())
        with self._transaction() as conn:
            cursor = conn.execute(
                "INSERT OR IGNORE INTO inbox "
                "(delivery_key, client_id, event_kind, origin, payload, received_at, next_attempt) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (delivery_key, client_id, event_kind, origin, body, now, now),
            )
            return cursor.rowcount == 1

    def due_deliveries(self, limit: int = 20) -> list[sqlite3.Row]:
        with self._connect() as conn:
            return conn.execute(
                "SELECT * FROM inbox WHERE status = 'pending' AND next_attempt <= ? "
                "ORDER BY received_at LIMIT ?",
                (_iso(_now()), limit),
            ).fetchall()

    def complete_delivery(self, delivery_key: str, events: list[tuple[str, str, str]], origin: str) -> int:
        """
        Enregistre les Event produits et marque la livraison traitée, dans UNE transaction.
        `events` = [(event_id, client_id, body_json)]. Renvoie le nombre d'évènements nouveaux.
        """
        now = _iso(_now())
        created = 0
        with self._transaction() as conn:
            for event_id, client_id, body in events:
                cursor = conn.execute(
                    "INSERT OR IGNORE INTO events "
                    "(event_id, client_id, delivery_key, origin, body, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (event_id, client_id, delivery_key, origin, body, now),
                )
                created += cursor.rowcount
            conn.execute(
                "UPDATE inbox SET status = 'done', attempts = attempts + 1, last_error = NULL "
                "WHERE delivery_key = ?",
                (delivery_key,),
            )
        return created

    def fail_delivery(self, delivery_key: str, error: str, max_attempts: int) -> None:
        with self._transaction() as conn:
            row = conn.execute(
                "SELECT attempts FROM inbox WHERE delivery_key = ?", (delivery_key,)
            ).fetchone()
            attempts = (row["attempts"] if row else 0) + 1
            status = "dead" if attempts >= max_attempts else "pending"
            delay = min(60 * 2 ** (attempts - 1), 3600)  # 1 min, 2, 4 ... 1 h max
            conn.execute(
                "UPDATE inbox SET attempts = ?, status = ?, last_error = ?, next_attempt = ? "
                "WHERE delivery_key = ?",
                (attempts, status, error[:2000], _iso(_now() + timedelta(seconds=delay)), delivery_key),
            )

    # ------------------------------------------------------------ events / outbox

    def existing_event_ids(self, event_ids: list[str]) -> set[str]:
        if not event_ids:
            return set()
        with self._connect() as conn:
            placeholders = ",".join("?" * len(event_ids))
            rows = conn.execute(
                f"SELECT event_id FROM events WHERE event_id IN ({placeholders})", event_ids
            ).fetchall()
        return {row["event_id"] for row in rows}

    def undelivered_events(self, limit: int = 50) -> list[sqlite3.Row]:
        with self._connect() as conn:
            return conn.execute(
                "SELECT * FROM events WHERE delivered_at IS NULL ORDER BY created_at LIMIT ?",
                (limit,),
            ).fetchall()

    def mark_event_delivered(self, event_id: str) -> None:
        with self._transaction() as conn:
            conn.execute(
                "UPDATE events SET delivered_at = ?, attempts = attempts + 1, last_error = NULL "
                "WHERE event_id = ?",
                (_iso(_now()), event_id),
            )

    def mark_event_failed(self, event_id: str, error: str) -> None:
        with self._transaction() as conn:
            conn.execute(
                "UPDATE events SET attempts = attempts + 1, last_error = ? WHERE event_id = ?",
                (error[:2000], event_id),
            )

    # ------------------------------------------------------------ cursors

    def get_cursor(self, client_id: str, project_id: str) -> datetime | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT updated_after FROM cursors WHERE client_id = ? AND project_id = ?",
                (client_id, str(project_id)),
            ).fetchone()
        return datetime.fromisoformat(row["updated_after"]) if row else None

    def set_cursor(self, client_id: str, project_id: str, value: datetime) -> None:
        with self._transaction() as conn:
            conn.execute(
                "INSERT INTO cursors (client_id, project_id, updated_after) VALUES (?, ?, ?) "
                "ON CONFLICT(client_id, project_id) DO UPDATE SET updated_after = excluded.updated_after",
                (client_id, str(project_id), _iso(value)),
            )

    # ------------------------------------------------------------ maintenance

    def purge(self, retention_days: int) -> None:
        limit = _iso(_now() - timedelta(days=retention_days))
        with self._transaction() as conn:
            conn.execute("DELETE FROM inbox WHERE status = 'done' AND received_at < ?", (limit,))
            conn.execute(
                "DELETE FROM events WHERE delivered_at IS NOT NULL AND created_at < ?", (limit,)
            )

    def stats(self) -> dict:
        with self._connect() as conn:
            inbox = {
                row["status"]: row["n"]
                for row in conn.execute("SELECT status, COUNT(*) AS n FROM inbox GROUP BY status")
            }
            events = conn.execute(
                "SELECT COUNT(*) AS total, "
                "SUM(CASE WHEN delivered_at IS NULL THEN 1 ELSE 0 END) AS pending, "
                "SUM(CASE WHEN origin = 'reconcile' THEN 1 ELSE 0 END) AS from_reconcile "
                "FROM events"
            ).fetchone()
        return {
            "inbox": inbox,
            "events_total": events["total"] or 0,
            "events_pending_delivery": events["pending"] or 0,
            "events_missed_by_webhook": events["from_reconcile"] or 0,
        }
