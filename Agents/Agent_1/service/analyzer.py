import re

CATEGORIES = [
    ("lint", r"lint|hadolint"), ("sonarqube", r"sonar"), ("trivy", r"trivy|quality gate"), ("owasp_zap", r"\bzap\b|dast"),
    ("docker_push", r"push"), ("docker_build", r"docker|image"),
    ("test", r"test|junit|pytest|jest|coverage"), ("deploy", r"deploy|run|release"),
    ("build", r"build|compile|package"),
]
ERROR = re.compile(r"\w*error\b|exception|\bfatal\b|\bFAILED\b|Traceback|denied|CRITICAL|exit code [1-9]", re.I)
STAMP = re.compile(r"^\d{4}-\d\d-\d\dT[\d:.]+Z\s?")
SECRET = re.compile(r"(glpat-|ghp_|github_pat_)[\w-]+|((password|token|secret)\s*[=:]\s*)\S+|(Bearer\s+)\S+", re.I)
ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def classify(job_name):
    name = job_name.lower().replace("_", " ")
    return next((c for c, p in CATEGORIES if re.search(p, name)), "other")


def failure_window(log, before=40):
    """GitHub : lignes qui précèdent la première erreur (l'étape qui a échoué)."""
    lines = clean(log)
    first = next((i for i, line in enumerate(lines) if "##[error]" in line), None)
    return lines if first is None else lines[max(0, first - before):first + 1]


def error_lines(log):
    lines = failure_window(log)
    found = [l for l in lines if ERROR.search(l) and "##[command]" not in l] or lines
    return [mask(l) for l in found[-20:]]


def clean(log):
    lines = [STAMP.sub("", ANSI.sub("", line)).strip() for line in log.splitlines()]
    return [line for line in lines if line]


def mask(line):
    return SECRET.sub(lambda m: (m.group(2) or m.group(4) or "") + "***", line)[:400]


def tail(log, n=30):
    return [mask(line) for line in failure_window(log)[-n:]]