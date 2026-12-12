import re
from collections import Counter
from dataclasses import asdict
from pydantic import BaseModel
from service.ci_client import CIClient
from dataclasses import asdict
import os
import secrets
from fastapi import APIRouter, Request, HTTPException, Header
from service.normalization_service import NormalizationService
from service.event_store import EventStore
from service.normalization_service import NormalizationService
from service.scheduler import now
from storage import repository

router = APIRouter()
normalization_service = NormalizationService()
event_store = EventStore()
COLLECTOR_TOKEN = os.getenv("COLLECTOR_TOKEN")

if not COLLECTOR_TOKEN:
    raise RuntimeError("COLLECTOR_TOKEN is not configured")

class NewProject(BaseModel):
    name: str
    repo_url: str
    token_env: str
    branches: list[str] = []
    sonar_key: str = ""


@router.get("/health")
def health():
    return {"status": "healthy"}


@router.get("/projects")
def list_projects():
    hidden = ("events", "processed_runs")
    return [{"id": i, **{k: v for k, v in p.items() if k not in hidden}}
            for i, p in repository.projects().items()]
@router.post("/ingest")
async def ingest(
    request: Request,
    collector_token: str = Header(None, alias="X-Collector-Token")
):
    if not collector_token or not secrets.compare_digest(
        collector_token, COLLECTOR_TOKEN
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid or missing collector token"
        )


@router.post("/projects", status_code=201)
def add_project(body: NewProject):
    pid = re.sub(r"[^a-z0-9]+", "-", body.name.lower()).strip("-")
    if not pid or not body.token_env.endswith("_TOKEN"):
        raise HTTPException(400, "Nom requis ; la variable doit finir par _TOKEN")
    try:
        date = now()
        project = {**body.model_dump(), "platform": CIClient.detect(body.repo_url),
                   "registered_at": date, "cursor": date,
                   "processed_runs": [], "events": []}
        CIClient(project).check()
        repository.add(pid, project)
    except Exception as error:
        raise HTTPException(400, str(error))
    return {"id": pid, "platform": project["platform"]}


@router.delete("/projects/{pid}")
def delete_project(pid: str):
    if not repository.delete(pid):
        raise HTTPException(404, "Projet introuvable")
    return {"deleted": pid}


def all_events():
    events = [e for p in repository.projects().values() for e in p["events"]]
    for event in event_store.get_all_events():
        events.append({**asdict(event), "timestamp": event.timestamp.isoformat()})
    return sorted(events, key=lambda e: e["timestamp"], reverse=True)


@router.get("/events")
def get_events(project: str = "", severity: str = ""):
    events = [e for e in all_events()
              if (not project or e["details"].get("project_id") == project)
              and (not severity or e["severity"] == severity)]
    return {"total_events": len(events), "events": events}


@router.get("/results")
def get_results(project: str = "", status: str = ""):
    runs = [r for r in repository.results()
            if (not project or r["project_id"] == project) and (not status or r["status"] == status)]
    return {"total_runs": len(runs), "runs": list(reversed(runs))}


@router.get("/events/stats")
def stats():
    events = all_events()
    return {"total_events": len(events),
            "severity_distribution": Counter(e["severity"] for e in events),
            "source_distribution": Counter(e["source"] for e in events)}

@router.post("/ingest")
async def ingest(request: Request):
    try:
        payload = await request.json()
    except ValueError:
        raise HTTPException(400, "JSON invalide")
    records = payload if isinstance(payload, list) else [payload]
    if not all(isinstance(r, dict) for r in records):
        raise HTTPException(400, "Chaque élément doit être un objet")
    events = [e for r in records for e in normalization_service.normalize(r)]
    event_store.add_events(events)
    print(f"[AGENT 1] Received: {len(records)} | Normalized: {len(events)} | "
          f"Stored: {len(event_store.get_all_events())}")
    return {"status": "success", "received": len(records), "normalized": len(events)}