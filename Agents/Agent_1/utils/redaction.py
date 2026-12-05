"""
Masquage des secrets avant stockage ou transmission.

Un log de job CI contient souvent des secrets (tokens, mots de passe,
clés). L'agent ne doit jamais les recopier tels quels dans un Event qui
partira ensuite vers l'agent d'analyse, un LLM ou une base RAG.
"""

import re

MASK = "[MASKED]"

# Ordre important : les motifs les plus spécifiques d'abord.
_PATTERNS: list[tuple[re.Pattern, str]] = [
    # Blocs de clés privées PEM
    (
        re.compile(
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
            re.DOTALL,
        ),
        f"-----BEGIN PRIVATE KEY-----{MASK}-----END PRIVATE KEY-----",
    ),
    # Tokens GitLab (personnels, projet, déploiement, runner, pipeline trigger, webhooks)
    (re.compile(r"\b(glpat|gldt|glrt|glptt|glcbt|gloas|glsoat|glft|glimt|glagent)-[A-Za-z0-9_\-.]{10,}"), rf"\1-{MASK}"),
    (re.compile(r"\bwhsec_[A-Za-z0-9+/=]{10,}"), f"whsec_{MASK}"),
    # GitHub, Slack, npm, Stripe-like, Google API key
    (re.compile(r"\b(ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}"), rf"\1_{MASK}"),
    (re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"), f"xox-{MASK}"),
    (re.compile(r"\bnpm_[A-Za-z0-9]{30,}"), f"npm_{MASK}"),
    (re.compile(r"\b(sk|rk|pk)_(live|test)_[A-Za-z0-9]{16,}"), rf"\1_\2_{MASK}"),
    (re.compile(r"\bAIza[0-9A-Za-z_\-]{35}"), MASK),
    # AWS
    (re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"), f"\\1{MASK}"),
    # JWT
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"), f"jwt:{MASK}"),
    # En-têtes Authorization / PRIVATE-TOKEN / X-Gitlab-Token
    (re.compile(r"(?i)\b(authorization\s*[:=]\s*(?:bearer|basic|token)\s+)\S+"), rf"\1{MASK}"),
    (re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9_\-.=+/]{8,}"), rf"\1{MASK}"),
    (re.compile(r"(?i)\b((?:private|job)-token|x-gitlab-token)(\s*[:=]\s*)\S+"), rf"\1\2{MASK}"),
    # Identifiants dans une URL : https://user:password@host
    (re.compile(r"(?i)\b([a-z][a-z0-9+.\-]*://[^\s:/@]+:)[^\s@/]+@"), rf"\1{MASK}@"),
    # Affectations du type PASSWORD=..., api_key: "...", --password ...
    (
        re.compile(
            r"(?i)\b([A-Z0-9_]*(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret)[A-Z0-9_]*)"
            r"(\s*[:=]\s*)(['\"]?)([^\s'\"&,;]{4,})\3"
        ),
        rf"\1\2\3{MASK}\3",
    ),
    # Options en ligne de commande : --password xxx, -p=xxx n'est pas couvert volontairement
    (
        re.compile(r"(?i)(\s--?[a-z\-]*(?:password|passwd|token|secret)[a-z\-]*)(\s+)(?!-)(\S+)"),
        rf"\1\2{MASK}",
    ),
]


def redact(text: str | None) -> str | None:
    if not text:
        return text
    for pattern, replacement in _PATTERNS:
        text = pattern.sub(replacement, text)
    return text


def redact_mapping(data):
    """Masque récursivement les chaînes d'une structure dict/list."""
    if isinstance(data, dict):
        return {key: redact_mapping(value) for key, value in data.items()}
    if isinstance(data, list):
        return [redact_mapping(value) for value in data]
    if isinstance(data, str):
        return redact(data)
    return data
