import json
from datetime import datetime, timezone
from models.event import Event
class DockerNormalizer:

    def normalize(self, record):
        """
        Identifie le type de donnée Docker
        et appelle le normalizer correspondant.
        """

        if "message" in record:
            return self.normalize_docker_event(record)

        if "log" in record:
            return self.normalize_docker_log(record)

        if record.get("metric_type") == "container_resource_usage":
            return self.normalize_docker_metrics(record)

        return []

    
    def normalize_docker_event(self, record):
        """
        Transforme un événement brut Docker en Event standard.
        """

        try:
            # 1. Décoder le JSON imbriqué
            docker_event = json.loads(record["message"])
            # 2. Extraire les informations principales
            action = docker_event.get("Action", "unknown")
            event_object = docker_event.get("Type", "unknown")

            actor = docker_event.get("Actor", {})
            actor_id = actor.get("ID", "unknown")
            attributes = actor.get("Attributes", {})

            container_name = attributes.get("name", "unknown")
            service = attributes.get( "com.docker.compose.service", container_name )
            # 3. Déterminer la date de l'événement
            event_timestamp = docker_event.get("time")

            if event_timestamp is not None:
                timestamp = datetime.fromtimestamp(
                    event_timestamp,
                    tz=timezone.utc )
            else:
                timestamp = datetime.fromtimestamp(
                    float(record["timestamp"]),
                    tz=timezone.utc )
            # 4. Déterminer le type et la gravité
            action_name = action.split(":")[0]

            severity_mapping = {
                "start": "INFO",
                "stop": "MEDIUM",
                "die": "HIGH",
                "destroy": "MEDIUM",
                "oom": "CRITICAL",
                "kill": "HIGH",
                "create": "INFO",
                "restart": "MEDIUM"
            }

            severity = severity_mapping.get(  action_name, "INFO" )

            event_type = (
                f"DOCKER_{event_object.upper()}_"
                f"{action_name.upper()}" )

            # 5. Construire le message
            message = (
                f"Docker {event_object} '{container_name}' "
                f"triggered action '{action}'." )

            # 6. Construire l'événement standard
            event = Event(
                id=(
                    f"docker-{actor_id[:12]}-"
                    f"{action_name}-{event_timestamp or record['timestamp']}"
                ),

                timestamp=timestamp,
                source="DOCKER",
                component=service,
                environment="unknown",
                event_type=event_type,
                severity=severity,
                message=message,
                status="NEW",

                details={
                    "docker_object": event_object,
                    "action": action,
                    "container_id": actor_id,
                    "container_name": container_name,
                    "service": service,
                    "attributes": attributes,
                    "raw_event": docker_event
                }
            )

            return [event]

        except (ValueError, KeyError, TypeError) as error:
            print(f"[DOCKER NORMALIZER] Event parsing failed: {error}")
            return []


    
    def normalize_docker_log(self, record):
        """
        Transforme un log brut de conteneur en Event standard.
        """
        try:
            # 1. Récupérer les informations du log
            container_id = record.get("container_id", "unknown")
            container_name = record.get("container_name", "unknown")
            image = record.get("image", "unknown")
            stream = record.get("stream", "stdout")
            log_message = record.get("log", "").strip()

            if not log_message:
                return []

            # 2. Déterminer la date
            timestamp_value = record.get("timestamp")

            if timestamp_value:
                timestamp = datetime.fromisoformat(
                    timestamp_value.replace("Z", "+00:00")
                )
            else:
                timestamp = datetime.now(timezone.utc)

            # 3. Détecter les erreurs à partir du contenu
            log_lower = log_message.lower()

            if any(word in log_lower for word in [
                "critical", "fatal", "panic"
            ]):
                severity = "CRITICAL"

            elif any(word in log_lower for word in [
                "error", "exception", "traceback", "failed"
            ]):
                severity = "HIGH"

            elif any(word in log_lower for word in [
                "warning", "warn"
            ]):
                severity = "MEDIUM"

            else:
                severity = "INFO"

            # 4. Construire l'événement
            event = Event(
                id=(
                    f"docker-log-{container_id[:12]}-"
                    f"{int(timestamp.timestamp() * 1000000)}"
                ),

                timestamp=timestamp,
                source="DOCKER",
                component=container_name,
                environment="unknown",
                event_type="CONTAINER_LOG",
                severity=severity,
                message=log_message,
                status="NEW",

                details={
                    "container_id": container_id,
                    "container_name": container_name,
                    "image": image,
                    "stream": stream,
                    "log": log_message
                }
            )

            return [event]

        except (ValueError, TypeError) as error:
            print(f"[DOCKER NORMALIZER] Log parsing failed: {error}")
            return []

    
    def normalize_docker_metrics(self, record):
        """
        Transforme les métriques d'un conteneur en Event standard.
        """
        try:
            # 1. Récupérer les informations principales
            container_id = record.get("container_id", "unknown")
            container_name = record.get("container_name", "unknown")
            image = record.get("image", "unknown")

            cpu_percent = record.get("cpu_percent")
            memory_percent = record.get("memory_percent")

            # 2. Récupérer la date
            timestamp_value = record.get("timestamp")

            if timestamp_value:
                timestamp = datetime.fromisoformat(
                    timestamp_value.replace("Z", "+00:00")
                )
            else:
                timestamp = datetime.now(timezone.utc)

            # 3. Construire le message
            message = (
                f"Resource metrics collected for container "
                f"'{container_name}'. "
                f"CPU: {cpu_percent}%, "
                f"Memory: {memory_percent}%."
            )

            # 4. Construire l'événement standard
            event = Event(
                id=(
                    f"docker-metric-{container_id[:12]}-"
                    f"{int(timestamp.timestamp() * 1000000)}"
                ),

                timestamp=timestamp,
                source="DOCKER",
                component=container_name,
                environment="unknown",
                event_type="CONTAINER_RESOURCE_USAGE",
                severity="INFO",
                message=message,
                status="NEW",

                details={
                    "container_id": container_id,
                    "container_name": container_name,
                    "image": image,
                    "cpu_percent": cpu_percent,
                    "memory_usage_bytes": record.get(
                        "memory_usage_bytes"
                    ),
                    "memory_raw_usage_bytes": record.get(
                        "memory_raw_usage_bytes"
                    ),
                    "memory_limit_bytes": record.get(
                        "memory_limit_bytes"
                    ),
                    "memory_percent": memory_percent
                }
            )

            return [event]

        except (ValueError, TypeError) as error:
            print(
                f"[DOCKER NORMALIZER] Metrics parsing failed: {error}"
            )
            return []

