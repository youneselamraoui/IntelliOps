import hashlib
import logging
from datetime import datetime, timezone
from typing import Any
# Adapter cet import au chemin réel de ton contrat Event
from models.event import Event

logger = logging.getLogger(__name__)
class PrometheusNormalizer:
    """
    Transforme les résultats Prometheus en événements IntelliOps.

    Responsabilités :
    - Vérifier les résultats de collecte.
    - Détecter les anomalies selon les seuils.
    - Construire des événements normalisés.
    - Conserver les informations techniques utiles à Agent 2.
    """

    DEFAULT_RULES = {
        "cpu_usage": {
            "threshold": 85,
            "operator": ">=",
            "severity": "HIGH",
            "unit": "%"
        },
        "memory_usage": {
            "threshold": 90,
            "operator": ">=",
            "severity": "HIGH",
            "unit": "%"
        },
        "disk_usage": {
            "threshold": 90,
            "operator": ">=",
            "severity": "CRITICAL",
            "unit": "%"
        },
        "target_availability": {
            "threshold": 0,
            "operator": "==",
            "severity": "CRITICAL",
            "unit": ""
        },
        "container_cpu_usage": {
            "threshold": 85,
            "operator": ">=",
            "severity": "HIGH",
            "unit": "%"
        }
    }

    def __init__(
        self,
        rules: dict[str, Any] | None = None
    ):

        self.rules = {
            **self.DEFAULT_RULES,
            **(rules or {})
        }

    # --------------------------------------------------
    # 1. Convertir une valeur Prometheus en float
    # --------------------------------------------------

    @staticmethod
    def _convert_value(value: Any) -> float | None:

        try:
            number = float(value)

            if not float("-inf") < number < float("inf"):
                return None

            return number

        except (TypeError, ValueError):
            return None

    # --------------------------------------------------
    # 2. Extraire les échantillons Prometheus
    # --------------------------------------------------

    @staticmethod
    def _extract_samples(
        result: dict[str, Any],
        result_type: str
    ) -> list[tuple[float, float]]:

        samples = []

        if result_type == "vector":

            value = result.get("value")

            if value and len(value) >= 2:
                samples.append((value[0], value[1]))

        elif result_type == "matrix":

            values = result.get("values", [])

            for value in values:

                if len(value) >= 2:
                    samples.append((value[0], value[1]))

        return samples

    # --------------------------------------------------
    # 3. Vérifier si une valeur dépasse un seuil
    # --------------------------------------------------

    @staticmethod
    def _evaluate_rule(
        value: float,
        rule: dict[str, Any]
    ) -> bool:

        threshold = rule["threshold"]
        operator = rule["operator"]

        if operator == ">=":
            return value >= threshold

        if operator == ">":
            return value > threshold

        if operator == "<=":
            return value <= threshold

        if operator == "<":
            return value < threshold

        if operator == "==":
            return value == threshold

        if operator == "!=":
            return value != threshold

        raise ValueError(
            f"Opérateur non supporté : {operator}"
        )

    # --------------------------------------------------
    # 4. Générer un identifiant stable pour l'anomalie
    # --------------------------------------------------

    @staticmethod
    def _generate_event_id(
        client_id: str,
        query_name: str,
        labels: dict[str, Any]
    ) -> str:

        identity = (
            f"{client_id}|{query_name}|"
            f"{sorted(labels.items())}"
        )

        digest = hashlib.sha256(
            identity.encode("utf-8")
        ).hexdigest()[:16]

        return f"prometheus-{digest}"

    # --------------------------------------------------
    # 5. Construire un événement IntelliOps
    # --------------------------------------------------

    def _build_event(
        self,
        collection: dict[str, Any],
        result: dict[str, Any],
        value: float,
        timestamp: float,
        rule: dict[str, Any]
    ) -> Event:

        client_id = collection["client_id"]
        query_name = collection["query_name"]
        category = collection["category"]

        labels = result.get("metric", {})

        instance = labels.get(
            "instance",
            collection.get("client_name", "unknown")
        )

        component = labels.get(
            "container",
            labels.get("job", instance)
        )

        unit = rule.get("unit", "")

        severity = rule["severity"]

        metric_value = f"{value:.2f}"

        message = (
            f"Prometheus detected an anomaly on "
            f"{component}: {category} is "
            f"{metric_value}{unit}. "
            f"Configured threshold: "
            f"{rule['operator']} {rule['threshold']}{unit}."
        )

        event_id = self._generate_event_id(
            client_id,
            query_name,
            labels
        )

        event_timestamp = datetime.fromtimestamp(
            timestamp,
            tz=timezone.utc
        )

        details = {
            "client_id": client_id,
            "client_name": collection["client_name"],
            "platform": collection.get("platform", "unknown"),
            "source": "PROMETHEUS",
            "query_name": query_name,
            "category": category,
            "promql": collection.get("promql"),
            "metric_labels": labels,
            "instance": instance,
            "metric_value": value,
            "unit": unit,
            "threshold": rule["threshold"],
            "operator": rule["operator"],
            "result_type": collection.get("result_type"),
            "collected_at": collection.get("collected_at")
        }

        return Event(
            id=event_id,
            timestamp=event_timestamp,
            source="PROMETHEUS",
            component=component,
            environment=collection.get(
                "environment",
                "unknown"
            ),
            event_type=f"METRIC_ANOMALY_{category.upper()}",
            severity=severity,
            message=message,
            status="NEW",
            details=details
        )

    # --------------------------------------------------
    # 6. Normaliser une collecte
    # --------------------------------------------------

    def normalize_collection(
        self,
        collection: dict[str, Any]
    ) -> list[Event]:

        events = []

        if not collection.get("success", False):

            logger.warning(
                "Collecte Prometheus échouée pour %s : %s",
                collection.get("client_id", "unknown"),
                collection.get("error")
            )

            return events

        query_name = collection.get("query_name")

        rule = self.rules.get(query_name)

        if not rule:
            logger.debug(
                "Aucune règle configurée pour %s",
                query_name
            )
            return events

        results = collection.get("result", [])
        result_type = collection.get("result_type")

        for result in results:

            samples = self._extract_samples(
                result,
                result_type
            )

            for timestamp, raw_value in samples:

                value = self._convert_value(raw_value)

                if value is None:
                    continue

                if not self._evaluate_rule(value, rule):
                    continue

                try:

                    event = self._build_event(
                        collection,
                        result,
                        value,
                        float(timestamp),
                        rule
                    )

                    events.append(event)

                except (ValueError, TypeError, KeyError):

                    logger.exception(
                        "Impossible de construire un événement "
                        "Prometheus pour %s",
                        collection.get("client_id", "unknown")
                    )

        return events

    # --------------------------------------------------
    # 7. Normaliser toutes les collectes
    # --------------------------------------------------

    def normalize(
        self,
        collections: list[dict[str, Any]]
    ) -> list[Event]:

        all_events = []

        for collection in collections:

            events = self.normalize_collection(collection)

            all_events.extend(events)

        return all_events
