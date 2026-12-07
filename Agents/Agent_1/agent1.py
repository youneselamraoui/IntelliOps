# from collections import Counter
# from service.extraction_service import ExtractionService

# def main():
#     service = ExtractionService()
#     events = service.extract()
#     print("\n========== INTELLIOPS - AGENT 1 ==========")
#     print(f"Nombre d'événements détectés : {len(events)}")

#     if not events:
#         print("\nAucun nouvel événement détecté.")
#         return

#     # Répartition des événements par sévérité
#     severity_counts = Counter(event.severity for event in events)

#     print("\n--- Répartition par sévérité ---")
#     for severity, count in sorted(severity_counts.items()):
#         print(f"{severity} : {count}")

#     # Affichage des événements
#     for event in events:
#         print("\n========================================")
#         print("ID         :", event.id)
#         print("Source     :", event.source)
#         print("Composant  :", event.component)
#         print("Type       :", event.event_type)
#         print("Sévérité   :", event.severity)
#         print("Message    :", event.message)
#         print("Statut     :", event.status)

#         if event.details:
#             print("\n--- Informations techniques ---")
        
#             important_fields = [
#                 # Trivy
#                 "target",
#                 "vulnerability_id",
#                 "package",
#                 "installed_version",
#                 "fixed_version",
        
#                 # SonarQube
#                 "client_id",
#                 "project_key",
#                 "issue_key",
#                 "rule",
#                 "type",
#                 "issue_status",
#                 "line",
#                 "text_range",
#                 "effort",
                
#                 # Prometheus
#                 # "platform",
#                 # "query_name",
#                 # "category",
#                 # "promql",
#                 # "metric_labels",
#                 # "instance",
#                 # "metric_value",
#                 # "unit",
#                 # "threshold",
#                 # "operator",
#                 # "result_type",
#                 # "collected_at",
#             ]
        
#             for key in important_fields:
#                 if key in event.details:
#                     print(f"{key} : {event.details[key]}")


# if __name__ == "__main__":
#     main()




from collections import Counter
from dataclasses import asdict

from fastapi import FastAPI, HTTPException
import uvicorn

from api.routes import router
from service.extraction_service import ExtractionService


app = FastAPI(
    title="IntelliOps - Agent 1",
    description="Agent responsible for receiving and processing monitoring events",
    version="1.0.0"
)

app.include_router(router)

# Le service sera initialisé uniquement lors du premier appel à /extract
extraction_service = None


@app.get("/")
async def root():
    return {"message": "IntelliOps Agent 1 is running"}


@app.get("/extract")
def extract_events():
    global extraction_service

    try:
        if extraction_service is None:
            extraction_service = ExtractionService()

        events = extraction_service.extract()

        severity_counts = Counter(
            event.severity for event in events
        )

        serialized_events = []

        for event in events:
            event_data = asdict(event)
            event_data["timestamp"] = event.timestamp.isoformat()
            serialized_events.append(event_data)

        return {
            "status": "success",
            "total_events": len(events),
            "severity_distribution": dict(severity_counts),
            "events": serialized_events
        }

    except Exception as error:
        print(f"[AGENT 1] Extraction error: {error}")
        raise HTTPException(
            status_code=500,
            detail="Event extraction failed"
        )


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8000)
