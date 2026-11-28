import json
from pathlib import Path

def load_sonarqube_clients():
    config_path = Path(__file__).parent / "sonarqube_clients.json"
    with open(config_path, "r", encoding="utf-8") as file:
        config = json.load(file)

    clients = config.get("clients", [])
    return clients
