"""
Vérification de l'authenticité des webhooks GitLab.

Deux mécanismes existent côté GitLab :

1. Signing token (recommandé, GitLab 19.0+) — spécification Standard Webhooks.
   GitLab envoie les en-têtes webhook-id, webhook-timestamp et
   webhook-signature ("v1,<base64>" ; plusieurs valeurs séparées par des
   espaces sont possibles). La signature est un HMAC-SHA256 calculé sur
   "{webhook-id}.{webhook-timestamp}.{corps brut}" avec la clé obtenue en
   décodant en base64 le token sans son préfixe "whsec_".
   -> garantit l'authenticité ET l'intégrité du corps, et limite le rejeu
      grâce à l'horodatage.

2. Secret token (ancien mécanisme) — valeur en clair dans X-Gitlab-Token.
   -> authentifie l'expéditeur mais ne protège pas le corps.

Règle anti-rétrogradation : si un client a un signing token configuré, une
requête sans signature valide est refusée, même si elle porte un
X-Gitlab-Token correct.

Plusieurs tokens peuvent être configurés par client pour permettre une
rotation sans coupure.
"""

import base64
import binascii
import hashlib
import hmac
import time
from dataclasses import dataclass

from config.gitlab_config import GitLabClient

DEFAULT_TOLERANCE_SECONDS = 300


@dataclass(frozen=True)
class VerificationResult:
    ok: bool
    method: str | None = None  # "signature" | "secret_token"
    reason: str | None = None


def _signing_key(token: str) -> bytes:
    raw = token.removeprefix("whsec_")
    try:
        return base64.b64decode(raw, validate=True)
    except (binascii.Error, ValueError):
        # Token non encodé en base64 : on l'utilise tel quel
        return raw.encode("utf-8")


def compute_signature(token: str, message_id: str, timestamp: str, body: bytes) -> str:
    signed = message_id.encode() + b"." + timestamp.encode() + b"." + body
    digest = hmac.new(_signing_key(token), signed, hashlib.sha256).digest()
    return "v1," + base64.b64encode(digest).decode()


def _verify_signature(
    client: GitLabClient,
    headers,
    body: bytes,
    tolerance: int,
    now: float | None,
) -> VerificationResult:
    message_id = headers.get("webhook-id")
    timestamp = headers.get("webhook-timestamp")
    signature_header = headers.get("webhook-signature")

    if not (message_id and timestamp and signature_header):
        return VerificationResult(False, reason="missing_signature_headers")

    try:
        ts = int(timestamp)
    except ValueError:
        return VerificationResult(False, reason="invalid_timestamp")

    current = time.time() if now is None else now
    if abs(current - ts) > tolerance:
        return VerificationResult(False, reason="timestamp_out_of_tolerance")

    received = [
        part.split(",", 1)[1]
        for part in signature_header.split()
        if part.startswith("v1,") and "," in part
    ]
    if not received:
        return VerificationResult(False, reason="unsupported_signature_version")

    for token in client.signing_tokens:
        expected = compute_signature(token, message_id, timestamp, body).split(",", 1)[1]
        for candidate in received:
            if hmac.compare_digest(expected.encode(), candidate.encode()):
                return VerificationResult(True, method="signature")

    return VerificationResult(False, reason="bad_signature")


def _verify_secret_token(client: GitLabClient, headers) -> VerificationResult:
    provided = headers.get("x-gitlab-token")
    if not provided:
        return VerificationResult(False, reason="missing_token")

    matched = False
    for token in client.secret_tokens:
        # compare_digest sur tous les tokens : temps constant
        matched |= hmac.compare_digest(token.encode(), provided.encode())

    if matched:
        return VerificationResult(True, method="secret_token")
    return VerificationResult(False, reason="bad_token")


def verify_request(
    client: GitLabClient,
    headers,
    body: bytes,
    tolerance: int = DEFAULT_TOLERANCE_SECONDS,
    now: float | None = None,
) -> VerificationResult:
    """`headers` doit être insensible à la casse (Starlette Headers ou dict en minuscules)."""
    if client.signing_tokens:
        return _verify_signature(client, headers, body, tolerance, now)
    return _verify_secret_token(client, headers)
