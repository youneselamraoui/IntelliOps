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

    
    @staticmethod
    def _split_json_objects(text):
        """
        Fluent Bit peut parfois regrouper plusieurs événements Docker dans
        un seul champ "message" (objets JSON collés les uns aux autres).
        On les décode un par un au lieu de tout rejeter ("Extra data").
        """
        decoder = json.JSONDecoder()
        text = text.strip()
        objects = []
        index = 0

        while index < len(text):
            obj, index = decoder.raw_decode(text, index)
            objects.append(obj)

            while index < len(text) and text[index].isspace():
                index += 1

        return objects

    def normalize_docker_event(self, record):
        """
        Transforme un ou plusieurs événements bruts Docker en Event standard.
        """

        try:
            docker_events = self._split_json_objects(record["message"])
        except (ValueError, KeyError, TypeError) as error:
            print(f"[DOCKER NORMALIZER] Event parsing failed: {error}")
            return []

        events = []

        for docker_event in docker_events:

            if not isinstance(docker_event, dict):
                continue

            try:
                events.append(
                    self._build_docker_event(docker_event, record)
                )
            except (ValueError, KeyError, TypeError) as error:
                print(f"[DOCKER NORMALIZER] Event parsing failed: {error}")

        return events

    def _build_docker_event(self, docker_event, record):

        action = docker_event.get("Action", "unknown")
        event_object = docker_event.get("Type", "unknown")

        actor = docker_event.get("Actor", {})
        actor_id = actor.get("ID", "unknown")
        attributes = actor.get("Attributes", {})

        container_name = attributes.get("name", "unknown")
        service = attributes.get(
            "com.docker.compose.service", container_name
        )

        # Date de l'événement
        event_timestamp = docker_event.get("time")

        if event_timestamp is not None:
            timestamp = datetime.fromtimestamp(
                event_timestamp, tz=timezone.utc
            )
        else:
            timestamp = datetime.fromtimestamp(
                float(record["timestamp"]), tz=timezone.utc
            )

        # Type et gravité
        action_name = action.split(":")[0].strip()
        exit_code = attributes.get("exitCode")
        signal = attributes.get("signal")

        severity_mapping = {
            "start": "INFO",
            "stop": "MEDIUM",
            "destroy": "MEDIUM",
            "oom": "CRITICAL",
            "create": "INFO",
            "restart": "MEDIUM"
        }

        if action_name == "die":
            # code 0 = arrêt normal
            severity = "INFO" if exit_code == "0" else "HIGH"
        elif action_name == "kill":
            # signal 3 (SIGQUIT) / 15 (SIGTERM) = arrêt propre demandé
            severity = "INFO" if signal in ("3", "15") else "HIGH"
        elif action_name == "health_status":
            severity = "HIGH" if "unhealthy" in action else "INFO"
        else:
            severity = severity_mapping.get(action_name, "INFO")

        event_type = (
            f"DOCKER_{event_object.upper()}_"
            f"{action_name.upper()}"
        )

        message = (
            f"Docker {event_object} '{container_name}' "
            f"triggered action '{action}'."
        )

        return Event(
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
                id=record.get("event_id") or (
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
                project_id=record.get("project_id"),
                session_id=record.get("session_id"),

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
                id=record.get("event_id") or (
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
                project_id=record.get("project_id"),
                session_id=record.get("session_id"),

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