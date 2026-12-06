"""
Extraction de la cause d'un échec à partir du log d'un job CI.

Principe :
  1. Nettoyer le log (codes ANSI, marqueurs de section GitLab, \r).
  2. Lancer un extracteur par écosystème (Python, Java/Kotlin, Go,
     JavaScript/TypeScript, Docker, shell). Chaque extracteur n'agit que
     sur des motifs ancrés en début de ligne, pour éviter les faux
     positifs (une commande `echo "ValueError"` affichée par le runner
     commence par "$ " et n'est donc pas retenue).
  3. Garder l'erreur la plus proche de la fin du log : c'est en général
     celle qui a provoqué l'arrêt du job.
  4. À défaut, se rabattre sur le code de sortie donné par le runner.
"""

import re
from dataclasses import asdict, dataclass

_ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_SECTION = re.compile(r"section_(?:start|end):\d+:[^\r\n]*?(?:\r|\x1b\[0K|$)")


@dataclass
class ErrorInfo:
    error_type: str = "UnknownError"
    error_message: str = "No error message extracted"
    test_name: str | None = None
    file: str | None = None
    line: int | None = None
    language: str | None = None
    position: int = -1  # offset dans le log, pour départager les extracteurs

    def to_dict(self) -> dict:
        data = asdict(self)
        data.pop("position")
        return data


# GitLab 19+ préfixe chaque ligne : "2026-12-06T08:45:12.748094Z 00O " (ou "01E ", "00O+")
_LINE_PREFIX = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z \d{2}[OE][ +]", re.M)


def clean_log(log: str) -> str:
    log = _LINE_PREFIX.sub("", log)
    log = _ANSI.sub("", log)
    log = _SECTION.sub("", log)
    # Le runner réécrit parfois une ligne avec \r : on garde la dernière version
    return "\n".join(raw.rstrip("\r").split("\r")[-1] for raw in log.split("\n"))


def _last(pattern: re.Pattern, text: str):
    match = None
    for match in pattern.finditer(text):
        pass
    return match


def _short(message: str | None, limit: int = 500) -> str:
    message = (message or "").strip()
    return message if len(message) <= limit else message[: limit - 3] + "..."


# ---------------------------------------------------------------- Python
_PY_EXC = re.compile(
    r"^(?:E\s+)?([A-Za-z_][\w.]*(?:Error|Exception|Exit|Interrupt|Failure))(?::[ \t]*(.*))?$",
    re.M,
)
_PY_FILE = re.compile(r'^\s*File "([^"]+)", line (\d+)', re.M)
_PY_PYTEST_LOC = re.compile(r"^([\w./\\-]+\.py):(\d+): ", re.M)
_PY_PYTEST_FAILED = re.compile(r"^FAILED ([\w./\\-]+\.py::[^\s]+)(?: - (.*))?$", re.M)
_PY_UNITTEST = re.compile(r"^(?:FAIL|ERROR): (\S+) \(([\w.]+)\)", re.M)
_PY_MARKERS = re.compile(r"Traceback \(most recent call last\)|^=+ .*(?:FAILURES|ERRORS|short test summary)|\.py:\d+", re.M)


def _python(log: str) -> ErrorInfo | None:
    if not _PY_MARKERS.search(log):
        return None

    info = ErrorInfo(language="python")
    exc = _last(_PY_EXC, log)
    failed = _last(_PY_PYTEST_FAILED, log)

    if exc:
        info.error_type = exc.group(1)
        info.error_message = _short(exc.group(2) or "")
        info.position = exc.start()

    if failed:
        info.test_name = failed.group(1)
        if failed.group(2) and not exc:
            parts = failed.group(2).split(":", 1)
            info.error_type = parts[0].strip() or "TestFailure"
            info.error_message = _short(parts[1] if len(parts) > 1 else failed.group(2))
        info.position = max(info.position, failed.start())
    else:
        unit = _last(_PY_UNITTEST, log)
        if unit:
            info.test_name = f"{unit.group(2)}.{unit.group(1)}"
            info.position = max(info.position, unit.start())

    loc = _last(_PY_FILE, log)
    pytest_loc = _last(_PY_PYTEST_LOC, log)
    if pytest_loc and (not loc or pytest_loc.start() > loc.start()):
        loc = pytest_loc
    if loc:
        info.file, info.line = loc.group(1), int(loc.group(2))

    return info if info.position >= 0 else None


# ---------------------------------------------------------------- Java / Kotlin
_JAVA_EXC = re.compile(
    r"^(?:Exception in thread \"[^\"]*\" |Caused by: )?((?:[a-z_][\w$]*\.)+[A-Z][\w$]*(?:Exception|Error))(?::[ \t]*(.*))?$",
    re.M,
)
_JAVA_AT = re.compile(r"^\s+at [\w.$<>]+\(([\w$]+\.(?:java|kt|scala)):(\d+)\)", re.M)
_MVN_COMPILE = re.compile(r"^\[ERROR\] (\S+\.(?:java|kt)):\[(\d+),\d+\] (.*)$", re.M)
_MVN_TEST = re.compile(r"^\[ERROR\]\s+([\w.$]+(?:\.[\w$]+)?)(?::\d+)?\s+(?:Time elapsed.*)?<<< (?:FAILURE|ERROR)!", re.M)
_MVN_TEST2 = re.compile(r"^\[ERROR\]\s+([\w$]+\.[\w$]+):(\d+) (.*)$", re.M)
_MVN_BUILD_FAIL = re.compile(r"^\[ERROR\] Failed to execute goal (\S+)(.*)$", re.M)
_GRADLE_TASK = re.compile(r"^> Task (\S+) FAILED$", re.M)
_GRADLE_WRONG = re.compile(r"^\* What went wrong:\n(.+)(?:\n> (.+))?", re.M)
_KOTLIN_COMPILE = re.compile(r"^e: (?:file://)?(\S+\.kt):(\d+):\d+ (.*)$", re.M)


def _java(log: str) -> ErrorInfo | None:
    info = ErrorInfo(language="java")

    compile_err = _last(_MVN_COMPILE, log) or _last(_KOTLIN_COMPILE, log)
    if compile_err:
        info.error_type = "CompilationError"
        info.file, info.line = compile_err.group(1), int(compile_err.group(2))
        info.error_message = _short(compile_err.group(3))
        info.position = compile_err.start()

    exc = _last(_JAVA_EXC, log)
    if exc and exc.start() > info.position:
        info.error_type = exc.group(1).rsplit(".", 1)[-1]
        info.error_message = _short(exc.group(2) or exc.group(1))
        info.position = exc.start()
        at = _JAVA_AT.search(log, exc.end())
        if at:
            info.file, info.line = at.group(1), int(at.group(2))

    test = _last(_MVN_TEST2, log) or _last(_MVN_TEST, log)
    if test:
        info.test_name = test.group(1)
        if info.position < 0:
            info.error_type = "TestFailure"
            info.error_message = _short(test.group(3) if test.re is _MVN_TEST2 else "Test failed")
            info.position = test.start()

    if info.position < 0:
        wrong = _last(_GRADLE_WRONG, log)
        task = _last(_GRADLE_TASK, log)
        goal = _last(_MVN_BUILD_FAIL, log)
        if wrong:
            info.error_type = "GradleBuildFailure"
            info.error_message = _short(" ".join(filter(None, [wrong.group(1), wrong.group(2)])))
            info.position = wrong.start()
        elif task:
            info.error_type = "GradleBuildFailure"
            info.error_message = f"Task {task.group(1)} failed"
            info.position = task.start()
        elif goal:
            info.error_type = "MavenBuildFailure"
            info.error_message = _short(goal.group(1) + goal.group(2))
            info.position = goal.start()

    return info if info.position >= 0 else None


# ---------------------------------------------------------------- Go
_GO_FAIL = re.compile(r"^\s*--- FAIL: (\S+)", re.M)
_GO_LOC = re.compile(r"^\s+([\w./-]+\.go):(\d+): (.*)$", re.M)
_GO_BUILD = re.compile(r"^(?:\./)?([\w./-]+\.go):(\d+):\d+: (.*)$", re.M)
_GO_PANIC = re.compile(r"^panic: (.*)$", re.M)


def _go(log: str) -> ErrorInfo | None:
    info = ErrorInfo(language="go")
    panic = _last(_GO_PANIC, log)
    fail = _last(_GO_FAIL, log)
    build = _last(_GO_BUILD, log)

    if build:
        info.error_type = "CompilationError"
        info.file, info.line = build.group(1), int(build.group(2))
        info.error_message = _short(build.group(3))
        info.position = build.start()
    if fail and fail.start() > info.position:
        info.test_name = fail.group(1)
        info.error_type = "TestFailure"
        loc = _last(_GO_LOC, log[: fail.start()]) or _GO_LOC.search(log, fail.end())
        if loc:
            info.file, info.line = loc.group(1), int(loc.group(2))
            info.error_message = _short(loc.group(3))
        else:
            info.error_message = f"Test {fail.group(1)} failed"
        info.position = fail.start()
    if panic and panic.start() > info.position:
        info.error_type = "Panic"
        info.error_message = _short(panic.group(1))
        info.position = panic.start()

    return info if info.position >= 0 else None


# ---------------------------------------------------------------- JavaScript / TypeScript
_JS_EXC = re.compile(r"^(?:Uncaught )?((?:[A-Z][a-zA-Z]*)?Error|AssertionError \[[A-Z_]+\]): (.*)$", re.M)
_JS_AT = re.compile(r"^\s+at (?:.+? \()?((?:/|\.\.?/|[A-Za-z]:\\)?[\w./\\@-]+\.(?:[cm]?[jt]sx?)):(\d+):\d+\)?$", re.M)
_TS_ERR = re.compile(r"^([\w./@-]+\.tsx?)(?:\((\d+),\d+\)|:(\d+):\d+)(?::| -) error (TS\d+): (.*)$", re.M)
_JEST_TEST = re.compile(r"^\s*● (.+?) › (.+)$", re.M)
_NPM_ERR = re.compile(r"^npm (?:ERR!|error) (?:code |errno )?(.+)$", re.M)
_ESLINT = re.compile(r"^\s+(\d+):\d+\s+error\s+(.+?)\s{2,}([\w@/-]+)$", re.M)


def _javascript(log: str) -> ErrorInfo | None:
    info = ErrorInfo(language="javascript")

    ts = _last(_TS_ERR, log)
    if ts:
        info.language = "typescript"
        info.error_type = ts.group(4)
        info.file = ts.group(1)
        info.line = int(ts.group(2) or ts.group(3))
        info.error_message = _short(ts.group(5))
        info.position = ts.start()

    exc = _last(_JS_EXC, log)
    if exc and exc.start() > info.position:
        info.error_type = exc.group(1)
        info.error_message = _short(exc.group(2))
        info.position = exc.start()
        at = _JS_AT.search(log, exc.end())
        if at and "node_modules" not in at.group(1) and not at.group(1).startswith("node:"):
            info.file, info.line = at.group(1), int(at.group(2))

    jest = _last(_JEST_TEST, log)
    if jest:
        info.test_name = f"{jest.group(1)} › {jest.group(2)}"
        if info.position < 0:
            info.error_type = "TestFailure"
            info.error_message = f"Test failed: {info.test_name}"
            info.position = jest.start()

    if info.position < 0:
        lint = _last(_ESLINT, log)
        if lint:
            info.error_type = "LintError"
            info.line = int(lint.group(1))
            info.error_message = _short(f"{lint.group(2)} ({lint.group(3)})")
            info.position = lint.start()

    if info.position < 0:
        npm_errs = list(_NPM_ERR.finditer(log))
        if npm_errs:
            first = npm_errs[0]
            info.error_type = "NpmError"
            info.error_message = _short(first.group(1))
            info.position = npm_errs[-1].start()

    return info if info.position >= 0 else None


# ---------------------------------------------------------------- Docker
_DOCKER_SOLVE = re.compile(r"^(?:ERROR: |error: )?failed to (?:solve|build)(?: with frontend dockerfile\.v0)?: (.*)$", re.M | re.I)
_DOCKER_STEP = re.compile(r"^ERROR \[[^\]]+\] (.*)$", re.M)
_DOCKER_PULL = re.compile(r"^(?:Error response from daemon: |ERROR: )?(?:.*?)(toomanyrequests|pull access denied|manifest unknown|unauthorized: .*|denied: .*)$", re.M)


def _docker(log: str) -> ErrorInfo | None:
    match = _last(_DOCKER_SOLVE, log)
    if match:
        step = _last(_DOCKER_STEP, log[: match.start()])
        message = match.group(1) if not step else f"{step.group(1)} -> {match.group(1)}"
        return ErrorInfo(
            error_type="DockerBuildError",
            error_message=_short(message),
            language="docker",
            position=match.start(),
        )
    match = _last(_DOCKER_PULL, log)
    if match:
        return ErrorInfo(
            error_type="DockerRegistryError",
            error_message=_short(match.group(0)),
            language="docker",
            position=match.start(),
        )
    return None


# ---------------------------------------------------------------- Shell
_SH_NOT_FOUND = re.compile(r"^(?:[^\n]*?: )?([\w.\-/]+): (?:command )?not found$", re.M)
_SH_NO_FILE = re.compile(r"^(.+?): (?:No such file or directory|Permission denied)$", re.M)


def _shell(log: str) -> ErrorInfo | None:
    match = _last(_SH_NOT_FOUND, log)
    if match:
        return ErrorInfo(
            error_type="CommandNotFound",
            error_message=f"Command not found: {match.group(1)}",
            language="shell",
            position=match.start(),
        )
    match = _last(_SH_NO_FILE, log)
    if match:
        return ErrorInfo(
            error_type="ShellError",
            error_message=_short(match.group(0)),
            language="shell",
            position=match.start(),
        )
    return None


# ---------------------------------------------------------------- Runner
_EXIT = re.compile(r"^ERROR: Job failed: exit code (\d+)", re.M)
_TIMEOUT = re.compile(r"^ERROR: Job failed: execution took longer than (.+?)(?: seconds)?$", re.M)
_SYSTEM = re.compile(r"^ERROR: Job failed \(system failure\): (.*)$", re.M)

_EXTRACTORS = (_python, _java, _go, _javascript, _docker, _shell)


def extract_error_info(log: str | None) -> dict:
    if not log:
        return ErrorInfo().to_dict()

    text = clean_log(log)

    candidates = [info for info in (extract(text) for extract in _EXTRACTORS) if info]
    if candidates:
        return max(candidates, key=lambda info: info.position).to_dict()

    for pattern, error_type, fmt in (
        (_TIMEOUT, "JobTimeout", "Job exceeded its timeout ({})."),
        (_SYSTEM, "RunnerSystemFailure", "Runner system failure: {}"),
        (_EXIT, "JobExitCode", "Job terminated with exit code {}. Underlying cause not identified."),
    ):
        match = _last(pattern, text)
        if match:
            return ErrorInfo(error_type=error_type, error_message=_short(fmt.format(match.group(1)))).to_dict()

    return ErrorInfo().to_dict()
