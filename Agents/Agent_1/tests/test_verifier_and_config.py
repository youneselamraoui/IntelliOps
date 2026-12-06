import json
import time

import pytest

from config.gitlab_config import load_gitlab_clients
from security.webhook_verifier import compute_signature, verify_request
from tests.conftest import SECRET_TOKEN, SIGNING_TOKEN

BODY = b'{"object_kind":"pipeline"}'


def signed_headers(body=BODY, token=SIGNING_TOKEN, ts=None, msg_id="msg_1"):
    ts = str(int(ts if ts is not None else time.time()))
    return {
        "webhook-id": msg_id,
        "webhook-timestamp": ts,
        "webhook-signature": compute_signature(token, msg_id, ts, body),
    }


def test_valid_signature(signed_client):
    result = verify_request(signed_client, signed_headers(), BODY)
    assert result.ok and result.method == "signature"


def test_multiple_signatures_in_header_one_valid(signed_client):
    headers = signed_headers()
    headers["webhook-signature"] = "v1,AAAA " + headers["webhook-signature"]
    assert verify_request(signed_client, headers, BODY).ok


def test_tampered_body_rejected(signed_client):
    result = verify_request(signed_client, signed_headers(), BODY.replace(b"pipeline", b"build"))
    assert not result.ok and result.reason == "bad_signature"


def test_old_timestamp_rejected(signed_client):
    result = verify_request(signed_client, signed_headers(ts=time.time() - 3600), BODY)
    assert result.reason == "timestamp_out_of_tolerance"


def test_no_downgrade_to_secret_token(signed_client):
    # Client configuré avec signing token : un X-Gitlab-Token seul est refusé
    result = verify_request(signed_client, {"x-gitlab-token": "anything"}, BODY)
    assert not result.ok and result.reason == "missing_signature_headers"


def test_secret_token(legacy_client):
    assert verify_request(legacy_client, {"x-gitlab-token": SECRET_TOKEN}, BODY).ok
    assert not verify_request(legacy_client, {"x-gitlab-token": "wrong"}, BODY).ok
    assert not verify_request(legacy_client, {}, BODY).ok


def test_config_resolves_env_and_rejects_unauthenticated(tmp_path, monkeypatch):
    monkeypatch.setenv("SIGN_A", SIGNING_TOKEN)
    monkeypatch.setenv("PROJ_A", "123")
    monkeypatch.delenv("API_A", raising=False)
    path = tmp_path / "clients.json"
    path.write_text(json.dumps({"clients": [{
        "client_id": "a", "gitlab_url": "https://gitlab.com/",
        "signing_tokens": ["${SIGN_A}"], "api_token": "${API_A:-}",
        "projects": ["${PROJ_A}", 456],
    }]}))
    clients = load_gitlab_clients(path)
    client = clients["a"]
    assert client.gitlab_url == "https://gitlab.com"
    assert client.projects == {"123", "456"}
    assert client.api_token is None and not client.can_call_api
    assert SIGNING_TOKEN not in repr(client)

    path.write_text(json.dumps({"clients": [{
        "client_id": "b", "gitlab_url": "https://gitlab.com", "projects": [1],
    }]}))
    with pytest.raises(ValueError, match="signing token ou un secret token"):
        load_gitlab_clients(path)


def test_config_missing_variable(tmp_path, monkeypatch):
    monkeypatch.delenv("NOPE", raising=False)
    path = tmp_path / "clients.json"
    path.write_text(json.dumps({"clients": [{
        "client_id": "a", "gitlab_url": "https://gitlab.com",
        "secret_tokens": ["${NOPE}"], "projects": [1],
    }]}))
    with pytest.raises(ValueError, match="NOPE"):
        load_gitlab_clients(path)
