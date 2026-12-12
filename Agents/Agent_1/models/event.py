from dataclasses import dataclass, field
from datetime import datetime
from typing import Any


@dataclass
class Event:
    id: str
    timestamp: datetime
    source: str
    component: str
    environment: str
    event_type: str
    severity: str
    message: str
    status: str

    details: dict[str, Any] = field(default_factory=dict)

    # Renseignés par le collecteur (sessions de monitoring et multi-projets)
    project_id: str | None = None
    session_id: str | None = None
    
def to_dict(self) -> dict[str, Any]:
    return {
        "id": self.id,
        "timestamp": self.timestamp.isoformat(),
        "source": self.source,
        "component": self.component,
        "environment": self.environment,
        "event_type": self.event_type,
        "severity": self.severity,
        "message": self.message,
        "status": self.status,
        "details": self.details
    }