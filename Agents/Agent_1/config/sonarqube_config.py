import json , os , re
from pathlib import Path
from dotenv import load_dotenv

# Charger le fichier .env situé à la racine de Agent_1
BASE_DIR = Path(__file__).resolve().parent.parent
ENV_FILE = BASE_DIR / ".env"

load_dotenv(dotenv_path=ENV_FILE)


def replace_env_variables(value):
    """
    Remplace les références ${VARIABLE}
    par les valeurs des variables d'environnement.
    """

    if isinstance(value, dict):
        return { key: replace_env_variables(item)
                for key, item in value.items()
                }

    if isinstance(value, list):
        return [ replace_env_variables(item)
                for item in value
                ]

    if isinstance(value, str):
        pattern = r"\$\{([^}]+)\}"
        def replace(match):
            variable_name = match.group(1)
            variable_value = os.getenv(variable_name)

            if variable_value is None:
                raise ValueError(
                    f"Variable d'environnement manquante : {variable_name}"
                )

            return variable_value

        return re.sub(pattern, replace, value)

    return value


def load_sonarqube_clients():
    config_path = Path(__file__).parent / "sonarqube_clients.json"
    with open(config_path, "r", encoding="utf-8") as file:
        config = json.load(file)

    clients = replace_env_variables(config).get("clients", [])
    if not clients:
        raise ValueError("Aucun client SonarQube configuré.")

    for client in clients:
        required_fields = [
            "client_id",
            "platform",
            "url",
            "token",
            "projects"
        ]

        for field in required_fields:
            if not client.get(field):
                raise ValueError(
                    f"Champ obligatoire manquant : {field}"
                )

        if not isinstance(client["projects"], list):
            raise ValueError( f"Les projets du client {client['client_id']} "
                             "doivent être une liste."
                            )

    return clients
