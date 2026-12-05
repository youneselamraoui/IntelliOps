"""
Envoie un webhook GitLab de test, signé comme le ferait GitLab, à l'agent.

Exemples (depuis Agent_1) :
  python tools/send_test_webhook.py --client client_test --event job \
      --token "$GITLAB_WEBHOOK_SIGNING_TOKEN_CLIENT_TEST"
  python tools/send_test_webhook.py --event pipeline --secret-token mon-secret \
      --url https://xxxx.trycloudflare.com

Les payloads d'exemple sont dans tests/fixtures/. Utilisez --project-id pour
remplacer l'identifiant du projet par celui déclaré pour votre client.
"""

import argparse
import json
import time
import uuid
from pathlib import Path

import requests

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from security.webhook_verifier import compute_signature  # noqa: E402

FIXTURES = Path(__file__).resolve().parent.parent / "tests" / "fixtures"
EVENTS = {
    "pipeline": ("Pipeline Hook", "pipeline_failed.json"),
    "job": ("Job Hook", "job_failed.json"),
}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", default="http://localhost:8000")
    parser.add_argument("--client", default="client_test")
    parser.add_argument("--event", choices=EVENTS, default="job")
    parser.add_argument("--payload", help="fichier JSON à envoyer (sinon fixture)")
    parser.add_argument("--project-id", type=int)
    auth = parser.add_mutually_exclusive_group(required=True)
    auth.add_argument("--token", help="signing token whsec_...")
    auth.add_argument("--secret-token", help="ancien secret token (X-Gitlab-Token)")
    parser.add_argument("--message-id", default=None, help="réutiliser un id pour tester les doublons")
    args = parser.parse_args()

    header_event, fixture = EVENTS[args.event]
    payload = json.loads(Path(args.payload or FIXTURES / fixture).read_text())
    if args.project_id:
        payload.setdefault("project", {})["id"] = args.project_id
        if "project_id" in payload:
            payload["project_id"] = args.project_id

    body = json.dumps(payload).encode()
    message_id = args.message_id or f"msg_{uuid.uuid4().hex}"
    headers = {
        "Content-Type": "application/json",
        "User-Agent": "GitLab/test",
        "X-Gitlab-Event": header_event,
        "Idempotency-Key": message_id,
        "webhook-id": message_id,
        "webhook-timestamp": str(int(time.time())),
    }
    if args.token:
        headers["webhook-signature"] = compute_signature(
            args.token, message_id, headers["webhook-timestamp"], body
        )
    else:
        headers["X-Gitlab-Token"] = args.secret_token

    url = f"{args.url.rstrip('/')}/webhooks/gitlab/{args.client}"
    response = requests.post(url, data=body, headers=headers, timeout=15)
    print(response.status_code, response.text)


if __name__ == "__main__":
    main()
