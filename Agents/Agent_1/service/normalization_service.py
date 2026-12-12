from normalizers.docker_normalizer import DockerNormalizer
from normalizers.windows_normalizer import WindowsNormalizer

class NormalizationService:

    def __init__(self):
        self.docker_normalizer = DockerNormalizer()
        self.windows_normalizer = WindowsNormalizer()

    def normalize(self, record):
        """
        Identifie la source et appelle le normalizer approprié.
        """
        source = record.get("source")
        metric_type = record.get("metric_type")

        # Windows host metrics
        if (
            source in ("windows_host", "linux_host")
            or metric_type == "host_resource_usage"
        ):
            return self.windows_normalizer.normalize(record)

        # Docker events, logs and metrics
        if (
            "message" in record
            or "log" in record
            or metric_type == "container_resource_usage"
        ):
            return self.docker_normalizer.normalize(record)

        # Source non reconnue
        print(
            f"[NORMALIZATION] Unknown record format: "
            f"{list(record.keys())}" )

        return []