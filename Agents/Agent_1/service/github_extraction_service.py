from collectors.github_collector import GitHubCollector
from collectors.trivy_collector import TrivyCollector
from collectors.zap_collector import ZapCollector
from normalizers.github_normalizer import GitHubNormalizer
from normalizers.trivy_normalizer import TrivyNormalizer
from normalizers.zap_normalizer import ZapNormalizer
from service.extraction_service import ExtractionService
from state.github_state import GitHubState
from state.trivy_state import TrivyState
from state.zap_state import ZapState


class GitHubExtractionService(ExtractionService):
    """Extraction limitée à GitHub Actions.

    Réutilise les méthodes extract_github, extract_zap et
    extract_trivy_github de ExtractionService, sans exiger la
    configuration GitLab ni Docker.
    """

    def __init__(self):
        # Lève ValueError si GITHUB_TOKEN / GITHUB_OWNER / GITHUB_REPO manquent
        self.github_collector = GitHubCollector()
        self.github_normalizer = GitHubNormalizer()
        self.github_state = GitHubState()

        self.zap_collector = ZapCollector()
        self.zap_normalizer = ZapNormalizer()
        self.zap_state = ZapState()

        # Nécessaires à l'extraction Trivy via les artifacts GitHub
        self.trivy_collector = TrivyCollector()
        self.trivy_normalizer = TrivyNormalizer()
        self.trivy_state = TrivyState()

        self.github_enabled = True

    def reset_state(self):
        """Oublie les runs déjà traités pour tout ré-importer."""

        self.github_state.processed_events = []
        self.github_state.save_state()

        self.zap_state.processed_events = []
        self.zap_state.save_state()

    def extract(self):

        events = []

        # Workflow runs : état des pipelines et jobs en échec
        events.extend(self.extract_github())

        # OWASP ZAP : état, alertes et artifact (détection automatique)
        events.extend(self.extract_zap())

        # Trivy via artifacts GitHub (si TRIVY_GITHUB_WORKFLOW est défini)
        events.extend(self.extract_trivy_github())

        return events