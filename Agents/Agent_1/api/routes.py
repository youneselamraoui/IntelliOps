
from dataclasses import asdict

from fastapi import APIRouter, Request, HTTPException

from service.normalization_service import NormalizationService
from service.event_store import EventStore

router = APIRouter()

normalization_service = NormalizationService()
event_store = EventStore()


def serialize_event(event):
    event_data = asdict(event)
    event_data["timestamp"] = event.timestamp.isoformat()
    return event_data


@router.get("/health")
async def health():
    return {
        "status": "healthy",
        "agent": "Agent 1"
    }


@router.post("/ingest")
async def ingest(request: Request):

    try:
        payload = await request.json()
    except ValueError:
        raise HTTPException(
            status_code=400,
            detail="Invalid JSON payload"
        )

    records = payload if isinstance(payload, list) else [payload]

    if not all(isinstance(record, dict) for record in records):
        raise HTTPException(
            status_code=400,
            detail="Each record must be a JSON object"
        )

    normalized_events = []

    for record in records:
        events = normalization_service.normalize(record)
        normalized_events.extend(events)

    event_store.add_events(normalized_events)

    serialized_events = [
        serialize_event(event)
        for event in normalized_events
    ]

    print(
        f"[AGENT 1] Received: {len(records)} | "
        f"Normalized: {len(serialized_events)} | "
        f"Stored: {event_store.get_events_count()}"
    )

    return {
        "status": "success",
        "received": len(records),
        "normalized": len(serialized_events),
        "total_stored": event_store.get_events_count(),
        "events": serialized_events
    }


@router.get("/events")
async def get_events():

    events = event_store.get_all_events()

    return {
        "status": "success",
        "total_events": len(events),
        "events": [
            serialize_event(event)
            for event in events
        ]
    }


@router.get("/events/stats")
async def get_event_stats():

    events = event_store.get_all_events()

    severity_distribution = {}

    for event in events:
        severity_distribution[event.severity] = (
            severity_distribution.get(event.severity, 0) + 1
        )

    source_distribution = {}

    for event in events:
        source_distribution[event.source] = (
            source_distribution.get(event.source, 0) + 1
        )

    return {
        "total_events": len(events),
        "severity_distribution": severity_distribution,
        "source_distribution": source_distribution
    }
