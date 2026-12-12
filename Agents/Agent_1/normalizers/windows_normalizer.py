from datetime import datetime, timezone
from models.event import Event

class WindowsNormalizer:

    def normalize(self, record):
        """
        Transforme les métriques Windows en Event standard.
        """

        try:
            # 1. Vérifier le type de métrique
            if record.get("metric_type") != "host_resource_usage":
                return []

            # 2. Récupérer le timestamp
            timestamp_value = record.get("timestamp")

            if timestamp_value:
                timestamp = datetime.fromisoformat(
                    timestamp_value.replace("Z", "+00:00")
                )
            else:
                timestamp = datetime.now(timezone.utc)

            # Linux ou Windows ?
            is_linux = record.get("source") == "linux_host"
            host_os = "Linux" if is_linux else "Windows"

            # 3. Récupérer les métriques
            cpu_percent = record.get("cpu_percent")
            memory_percent = record.get("memory_percent")

            disks = record.get("disks", {})
            network = record.get("network", {})

            # 4. Construire le message
            message = (
                f"{host_os} host resource metrics collected. "
                f"CPU: {cpu_percent}%, "
                f"Memory: {memory_percent}%."
            )

            # 5. Construire l'événement standard
            event = Event(
                id=record.get("event_id") or f"{host_os.lower()}-host-{int(timestamp.timestamp() * 1000000)}",

                timestamp=timestamp,
                source=host_os.upper(),
                component="HOST",
                environment="unknown",
                event_type="HOST_RESOURCE_USAGE",
                severity="INFO",
                message=message,
                status="NEW",
                project_id=record.get("project_id"),
                session_id=record.get("session_id"),

                details={
                    "cpu_percent": cpu_percent,
                    "memory_total_bytes": record.get(
                        "memory_total_bytes"
                    ),
                    "memory_available_bytes": record.get(
                        "memory_available_bytes"
                    ),
                    "memory_used_bytes": record.get(
                        "memory_used_bytes"
                    ),
                    "memory_percent": memory_percent,
                    "disks": disks,
                    "network": network
                }
            )

            return [event]

        except (ValueError, TypeError) as error:
            print(
                f"[WINDOWS NORMALIZER] Metrics parsing failed: {error}"
            )
            return []