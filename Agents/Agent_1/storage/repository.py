import copy, json, os, threading
from pathlib import Path

PATH = Path(__file__).resolve().parent.parent / "data" / "agent_state.json"
_lock = threading.RLock()


def _load():
    if not PATH.exists():
        return {"projects": {}}
    return json.loads(PATH.read_text(encoding="utf-8"))


def _save(data):
    PATH.parent.mkdir(parents=True, exist_ok=True)
    tmp = PATH.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, PATH)


def projects():
    with _lock:
        return copy.deepcopy(_load()["projects"])


def add(project_id, project):
    with _lock:
        data = _load()
        if project_id in data["projects"]:
            raise ValueError("Projet déjà enregistré")
        data["projects"][project_id] = project
        _save(data)


def delete(project_id):
    with _lock:
        data = _load()
        found = data["projects"].pop(project_id, None) is not None
        _save(data)
        return found


def update(project_id, events=(), processed=(), **fields):
    """Événements, runs traités et curseur sont écrits en une seule fois."""
    with _lock:
        data = _load()
        p = data["projects"].get(project_id)
        if p is None:
            return
        merged = {e["id"]: e for e in p["events"]}
        merged.update({e["id"]: e for e in events})
        p["events"] = list(merged.values())[-500:]
        p["processed_runs"] = (p["processed_runs"] + list(processed))[-2000:]
        p.update(fields)
        _save(data)


RESULTS = PATH.parent / "results.json"


def save_run(record):
    """Résultat détaillé d'un run : remplacé s'il existe déjà (même clé)."""
    with _lock:
        data = json.loads(RESULTS.read_text(encoding="utf-8")) if RESULTS.exists() else {"runs": []}
        key = (record["project_id"], record["run_id"], record["attempt"])
        runs = [r for r in data["runs"] if (r["project_id"], r["run_id"], r["attempt"]) != key]
        runs.append(record)
        runs.sort(key=lambda r: r["created_at"] or "")
        data = {"runs": runs[-1000:]}
        tmp = RESULTS.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, RESULTS)


def results():
    with _lock:
        return json.loads(RESULTS.read_text(encoding="utf-8"))["runs"] if RESULTS.exists() else []
