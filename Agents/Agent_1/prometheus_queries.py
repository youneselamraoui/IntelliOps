
from typing import Any


# ==================================================
# 1. Requêtes communes à tous les clients
# ==================================================

COMMON_QUERIES = {
    "target_availability": {
        "type": "instant",
        "category": "availability",
        "promql": "up"
    }
}


# ==================================================
# 2. Requêtes pour les serveurs Linux
#    Exporter requis : Node Exporter
# ==================================================

LINUX_QUERIES = {

    "cpu_usage": {
        "type": "instant",
        "category": "cpu",
        "promql": (
            '100 * (1 - avg by (instance) '
            '(rate(node_cpu_seconds_total{mode="idle"}[5m])))'
        )
    },

    "memory_usage": {
        "type": "instant",
        "category": "memory",
        "promql": (
            "100 * (1 - "
            "node_memory_MemAvailable_bytes / "
            "node_memory_MemTotal_bytes) "
            "* 1"
        )
    },

    "disk_usage": {
        "type": "instant",
        "category": "disk",
        "promql": (
            '100 * (1 - '
            'node_filesystem_avail_bytes{fstype!~"tmpfs|overlay|squashfs"} '
            '/ '
            'node_filesystem_size_bytes{fstype!~"tmpfs|overlay|squashfs"})'
        )
    },

    "network_received": {
        "type": "instant",
        "category": "network",
        "promql": (
            'rate(node_network_receive_bytes_total{device!="lo"}[5m])'
        )
    },

    "network_sent": {
        "type": "instant",
        "category": "network",
        "promql": (
            'rate(node_network_transmit_bytes_total{device!="lo"}[5m])'
        )
    }
}


# ==================================================
# 3. Requêtes pour les serveurs Windows
#    Exporter requis : windows_exporter
# ==================================================

WINDOWS_QUERIES = {

    "cpu_usage": {
        "type": "instant",
        "category": "cpu",
        "promql": (
            '100 * (1 - avg by (instance) '
            '(rate(windows_cpu_time_seconds_total{mode="idle"}[5m])))'
        )
    },

    "memory_usage": {
        "type": "instant",
        "category": "memory",
        "promql": (
            '100 * (1 - '
            'windows_memory_available_bytes / '
            'windows_memory_physical_total_bytes)'
        )
    },
    
    "memory_total": {
        "type": "instant",
        "category": "memory",
        "promql": (
            'windows_memory_physical_total_bytes'
        )
    },

    "memory_available": {
        "type": "instant",
        "category": "memory",
        "promql": (
            'windows_memory_available_bytes'
        )
    },

    "disk_usage": {
        "type": "instant",
        "category": "disk",
        "promql": (
            '100 * (1 - '
            'windows_logical_disk_free_bytes{volume!~"HarddiskVolume.*"} '
            '/ '
            'windows_logical_disk_size_bytes{volume!~"HarddiskVolume.*"})'
        )
    },
    
    "disk_total": {
        "type": "instant",
        "category": "disk",
        "promql": (
            'windows_logical_disk_size_bytes{volume!~"HarddiskVolume.*"}'
        )
    },
    
    "disk_free": {
        "type": "instant",
        "category": "disk",
        "promql": (
            'windows_logical_disk_free_bytes{volume!~"HarddiskVolume.*"}'
        )
    },
    
    "network_received": {
        "type": "instant",
        "category": "network",
        "promql": (
            'rate(windows_net_bytes_received_total[5m])'
        )
    },

    "network_sent": {
        "type": "instant",
        "category": "network",
        "promql": (
            'rate(windows_net_bytes_sent_total[5m])'
        )
    }
}


# ==================================================
# 4. Requêtes Docker
#    Exporter requis : cAdvisor
# ==================================================

DOCKER_QUERIES = {

    "container_cpu_usage": {
        "type": "instant",
        "category": "docker",
        "promql": (
            'rate(container_cpu_usage_seconds_total'
            '{image!=""}[5m]) * 100'
        )
    },

    "container_memory_usage": {
        "type": "instant",
        "category": "docker",
        "promql": (
            'container_memory_working_set_bytes{image!=""}'
        )
    }
}


# ==================================================
# 5. Registre des requêtes par plateforme
# ==================================================

PLATFORM_QUERIES = {
    "linux": LINUX_QUERIES,
    "windows": WINDOWS_QUERIES
}


# ==================================================
# 6. Sélection des requêtes pour un client
# ==================================================

def get_queries_for_client(
    client: dict[str, Any]
) -> dict[str, dict[str, Any]]:

    platform = client.get("platform", "").lower()

    if platform not in PLATFORM_QUERIES:
        raise ValueError(
            f"Plateforme non supportée : {platform}"
        )

    # Commencer par les requêtes communes
    queries = dict(COMMON_QUERIES)

    # Ajouter les requêtes adaptées à la plateforme
    queries.update(PLATFORM_QUERIES[platform])

    # Ajouter les requêtes Docker uniquement si cAdvisor est installé
    exporters = client.get("exporters", [])

    if "cadvisor" in exporters:
        queries.update(DOCKER_QUERIES)

    # Ajouter les requêtes personnalisées du client
    custom_queries = client.get("custom_queries", {})

    if not isinstance(custom_queries, dict):
        raise ValueError(
            "custom_queries doit être un dictionnaire"
        )

    for query_name, query_config in custom_queries.items():

        if not isinstance(query_config, dict):
            raise ValueError(
                f"Configuration invalide pour {query_name}"
            )

        if not query_config.get("promql"):
            raise ValueError(
                f"Requête PromQL manquante : {query_name}"
            )

        queries[query_name] = query_config

    return queries


# ==================================================
# 7. Préparer les requêtes pour tous les clients
# ==================================================

def get_queries_for_all_clients(
    clients: list[dict[str, Any]]
) -> dict[str, dict[str, dict[str, Any]]]:

    client_queries = {}

    for client in clients:

        client_id = client["client_id"]

        client_queries[client_id] = get_queries_for_client(
            client
        )

    return client_queries
