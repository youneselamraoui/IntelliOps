import json
import sys
from pathlib import Path

import pytest

AGENT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(AGENT_DIR))

FIXTURES = Path(__file__).parent / "fixtures"

from config.gitlab_config import GitLabClient  # noqa: E402

SIGNING_TOKEN = "whsec_" + "MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"  # base64 de 24 octets, test uniquement
SECRET_TOKEN = "legacy-secret-token-for-tests"


def load_fixture(name):
    path = FIXTURES / name
    return json.loads(path.read_text()) if name.endswith(".json") else path.read_text()


@pytest.fixture
def signed_client():
    return GitLabClient(
        client_id="acme",
        gitlab_url="https://gitlab.example.com",
        projects=frozenset({"89112860"}),
        signing_tokens=(SIGNING_TOKEN,),
        api_token="glpat-test-token-xxxxxxxx",
        environment="staging",
    )


@pytest.fixture
def legacy_client():
    return GitLabClient(
        client_id="legacy",
        gitlab_url="https://gitlab.example.com",
        projects=frozenset({"89112860"}),
        secret_tokens=(SECRET_TOKEN,),
        environment="production",
    )
