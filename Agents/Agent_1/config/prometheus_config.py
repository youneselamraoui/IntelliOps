
import json
from pathlib import Path


def load_prometheus_clients():

    config_path = (
        Path(__file__).resolve().parent
        / "prometheus_clients.json"
    )

    if not config_path.exists():
        raise FileNotFoundError(
            f"Prometheus configuration not found: {config_path}"
        )

    with config_path.open("r", encoding="utf-8") as file:
        config = json.load(file)

    clients = config.get("clients")

    if not isinstance(clients, list):
        raise ValueError(
            "Prometheus configuration must contain a clients list"
        )

    client_ids = set()

    for client in clients:

        for field in ("client_id", "name", "url", "platform"):
            if not client.get(field):
                raise ValueError(
                    f"Missing field '{field}' in Prometheus client"
                )

        if client["client_id"] in client_ids:
            raise ValueError(
                f"Duplicate Prometheus client ID: {client['client_id']}"
            )

        client_ids.add(client["client_id"])

        if not isinstance(client.get("exporters", []), list):
            raise ValueError(
                f"Invalid exporters configuration for {client['client_id']}"
            )

        if not isinstance(client.get("auth", {}), dict):
            raise ValueError(
                f"Invalid auth configuration for {client['client_id']}"
            )

    return clients
