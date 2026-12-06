import copy
from datetime import datetime, timezone

from normalizers.error_patterns import extract_error_info
from normalizers.gitlab_normalizer import GitLabNormalizer, parse_gitlab_time, pipeline_hook_from_api
from tests.conftest import load_fixture
from utils.redaction import redact

N = GitLabNormalizer()


def test_parse_both_timestamp_formats():
    expected = datetime(2026, 12, 5, 10, 0, tzinfo=timezone.utc)
    assert parse_gitlab_time("2026-12-05 10:00:00 UTC") == expected
    assert parse_gitlab_time("2026-12-05T10:00:00Z") == expected
    assert parse_gitlab_time("2026-12-05T10:00:00.000+00:00") == expected
    assert parse_gitlab_time("2026-12-05 12:00:00 +0200") == expected
    assert parse_gitlab_time(None) is None
    assert parse_gitlab_time("garbage") is None


def test_pipeline_failed_produces_job_events_only():
    events = N.normalize_pipeline_hook(load_fixture("pipeline_failed.json"), "acme", "staging")
    by_job = {e.details["job_name"]: e for e in events}
    assert set(by_job) == {"unit-tests", "lint"}  # pas d'évènement pour le job réussi
    assert by_job["unit-tests"].severity == "HIGH"
    assert by_job["unit-tests"].event_type == "JOB_FAILURE"
    assert by_job["unit-tests"].id == "gitlab:acme:89112860:job:9002:failed"
    assert by_job["lint"].severity == "LOW"  # allow_failure -> pas une alerte HIGH
    assert by_job["lint"].event_type == "JOB_FAILURE_ALLOWED"
    assert "The pipeline failed." in by_job["unit-tests"].message
    assert by_job["unit-tests"].details["job_url"] == "https://gitlab.com/intelliops/demo-app/-/jobs/9002"
    assert by_job["unit-tests"].timestamp == datetime(2026, 12, 5, 10, 3, 40, tzinfo=timezone.utc)


def test_pipeline_failed_without_failed_job_gives_pipeline_event():
    payload = load_fixture("pipeline_failed.json")
    payload["builds"] = []
    events = N.normalize_pipeline_hook(payload, "acme")
    assert len(events) == 1
    assert events[0].event_type == "PIPELINE_FAILURE"
    assert events[0].id == "gitlab:acme:89112860:pipeline:3100000001:failed"


def test_pipeline_failed_with_only_allowed_failures_still_reports_pipeline():
    payload = load_fixture("pipeline_failed.json")
    payload["builds"] = [b for b in payload["builds"] if b["name"] != "unit-tests"]
    types = sorted(e.event_type for e in N.normalize_pipeline_hook(payload, "acme"))
    assert types == ["JOB_FAILURE_ALLOWED", "PIPELINE_FAILURE"]


def test_non_terminal_and_success_rules():
    payload = load_fixture("pipeline_failed.json")
    for status in ("created", "pending", "running", "manual"):
        p = copy.deepcopy(payload)
        p["object_attributes"]["status"] = status
        assert N.normalize_pipeline_hook(p, "acme") == []

    p = copy.deepcopy(payload)
    p["object_attributes"]["status"] = "success"
    p["builds"] = [b for b in p["builds"] if b["status"] == "success"]
    events = N.normalize_pipeline_hook(p, "acme")
    assert [e.event_type for e in events] == ["PIPELINE_SUCCESS"]
    assert events[0].severity == "INFO"
    assert N.normalize_pipeline_hook(p, "acme", emit_success=False) == []


def test_job_hook_same_id_as_pipeline_hook_and_uses_log():
    log = load_fixture("trace_python.txt")
    events = N.normalize_job_hook(load_fixture("job_failed.json"), "acme", "staging", job_log=log)
    assert len(events) == 1
    event = events[0]
    assert event.id == "gitlab:acme:89112860:job:9002:failed"
    assert event.details["pipeline_status"] is None
    assert "The pipeline failed." not in event.message  # le pipeline tourne peut-être encore
    assert event.details["error_type"] == "KeyError"
    assert event.details["file"] == "app/parser.py" and event.details["line"] == 7
    assert event.details["test_name"] == "tests/test_parser.py::test_parse_empty_payload"
    # Secrets masqués dans le log stocké
    assert "SuperSecret123" not in event.details["error_log"]
    assert "glpat-AbCdEfGhIjKlMnOpQrSt" not in event.details["error_log"]


def test_job_hook_success_is_ignored():
    payload = load_fixture("job_failed.json")
    payload["build_status"] = "success"
    assert N.normalize_job_hook(payload, "acme") == []


def test_infra_failure_reason():
    payload = load_fixture("job_failed.json")
    payload["build_failure_reason"] = "stuck_or_timeout_failure"
    event = N.normalize_job_hook(payload, "acme")[0]
    assert event.event_type == "CI_INFRA_FAILURE"
    assert event.details["error_type"] == "stuck_or_timeout_failure"


def test_api_adapter_matches_webhook_ids():
    api_pipeline = {
        "id": 3100000001, "iid": 42, "project_id": 89112860, "status": "failed", "ref": "main",
        "sha": "abc", "source": "push", "created_at": "2026-12-05T10:00:00.000Z",
        "updated_at": "2026-12-05T10:04:31.000Z",
        "web_url": "https://gitlab.com/intelliops/demo-app/-/pipelines/3100000001",
    }
    jobs = [{"id": 9002, "name": "unit-tests", "stage": "test", "status": "failed",
             "failure_reason": "script_failure", "allow_failure": False,
             "created_at": "2026-12-05T10:00:00.000Z", "finished_at": "2026-12-05T10:03:40.000Z"}]
    payload = pipeline_hook_from_api(api_pipeline, jobs)
    events = N.normalize_pipeline_hook(payload, "acme", origin="reconcile")
    assert [e.id for e in events] == ["gitlab:acme:89112860:job:9002:failed"]
    assert events[0].details["job_url"] == "https://gitlab.com/intelliops/demo-app/-/jobs/9002"
    assert events[0].details["origin"] == "reconcile"


# ------------------------------------------------------------ motifs d'erreur

def test_python_echo_is_not_a_false_positive():
    info = extract_error_info("$ echo ValueError: fake\nValueError fake\nERROR: Job failed: exit code 2\n")
    assert info["error_type"] == "JobExitCode"
    assert "exit code 2" in info["error_message"]


def test_python_traceback():
    log = (
        "Traceback (most recent call last):\n"
        '  File "/app/main.py", line 12, in <module>\n'
        "    run()\n"
        '  File "/app/service.py", line 40, in run\n'
        "    raise ConnectionError('db down')\n"
        "ConnectionError: db down\n"
        "ERROR: Job failed: exit code 1\n"
    )
    info = extract_error_info(log)
    assert (info["error_type"], info["file"], info["line"], info["language"]) == (
        "ConnectionError", "/app/service.py", 40, "python")


def test_javascript_jest_and_node():
    log = (
        "FAIL src/sum.test.js\n"
        "  ● math › adds numbers\n\n"
        "    TypeError: Cannot read properties of undefined (reading 'x')\n\n"
        "      at Object.<anonymous> (src/sum.test.js:5:20)\n"
        "TypeError: Cannot read properties of undefined (reading 'x')\n"
        "    at sum (/builds/app/src/sum.js:3:15)\n"
        "    at Object.<anonymous> (/builds/app/node_modules/jest/x.js:1:1)\n"
        "npm error code 1\n"
    )
    info = extract_error_info(log)
    assert info["error_type"] == "TypeError"
    assert info["file"] == "/builds/app/src/sum.js" and info["line"] == 3
    assert info["test_name"] == "math › adds numbers"


def test_typescript_compiler():
    info = extract_error_info("src/app.ts(10,5): error TS2322: Type 'string' is not assignable to type 'number'.\n")
    assert (info["error_type"], info["file"], info["line"], info["language"]) == (
        "TS2322", "src/app.ts", 10, "typescript")


def test_java_maven():
    log = (
        "[INFO] Running com.acme.AppTest\n"
        "[ERROR] AppTest.testAdd:14 expected:<2> but was:<3>\n"
        "Exception in thread \"main\" java.lang.IllegalStateException: boom\n"
        "\tat com.acme.App.main(App.java:21)\n"
        "[ERROR] Failed to execute goal org.apache.maven.plugins:maven-surefire-plugin:3.0:test\n"
    )
    info = extract_error_info(log)
    assert info["error_type"] == "IllegalStateException"
    assert info["file"] == "App.java" and info["line"] == 21
    assert info["test_name"] == "AppTest.testAdd"


def test_java_compilation():
    info = extract_error_info("[ERROR] /builds/app/src/main/java/App.java:[7,9] cannot find symbol\n")
    assert info["error_type"] == "CompilationError" and info["line"] == 7


def test_go_test_failure_and_panic():
    log = "=== RUN   TestSum\n    sum_test.go:12: got 3, want 2\n--- FAIL: TestSum (0.00s)\nFAIL\n"
    info = extract_error_info(log)
    assert (info["test_name"], info["file"], info["line"]) == ("TestSum", "sum_test.go", 12)
    assert extract_error_info("panic: runtime error: index out of range\n")["error_type"] == "Panic"


def test_docker_and_shell():
    docker = extract_error_info(
        "#8 ERROR: process \"/bin/sh -c pip install -r req.txt\" did not complete\n"
        "ERROR [build 4/6] RUN pip install -r req.txt\n"
        "ERROR: failed to solve: process \"/bin/sh -c pip install\" did not complete successfully: exit code: 1\n"
    )
    assert docker["error_type"] == "DockerBuildError"
    assert extract_error_info("/bin/sh: eval: line 140: kubectl: not found\n")["error_type"] == "CommandNotFound"


def test_runner_timeout():
    info = extract_error_info("ERROR: Job failed: execution took longer than 1h0m0s seconds\n")
    assert info["error_type"] == "JobTimeout"


# ------------------------------------------------------------ masquage

def test_redaction():
    text = (
        "PRIVATE-TOKEN: glpat-abcdefghijklmnop1234\n"
        "export DB_PASSWORD=hunter2hunter\n"
        "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJlX19f\n"
        "curl https://user:s3cr3tpass@registry.example.com/v2/\n"
        "docker login --password mypassword123 registry\n"
        "AKIAABCDEFGHIJKLMNOP\n"
        "Error: invalid token provided\n"
    )
    out = redact(text)
    for secret in ("glpat-abcdefghijklmnop1234", "hunter2hunter", "c2lnbmF0dXJlX19f",
                   "s3cr3tpass", "mypassword123", "ABCDEFGHIJKLMNOP"):
        assert secret not in out, secret
    assert "Error: invalid token provided" in out  # pas de masquage abusif de la prose


def test_gitlab19_prefixed_log():
    log = (
        "2026-12-06T08:45:12.308670Z 01O \x1b[32;1m$ exit 1\x1b[0;m\n"
        "2026-12-06T08:45:12.415986Z 00O section_end:1796546712:step_script\r\x1b[0K\n"
        "2026-12-06T08:45:12.748094Z 00O \x1b[31;1mERROR: Job failed: exit code 1\x1b[0;m\n"
    )
    assert extract_error_info(log)["error_type"] == "JobExitCode"
    py = (
        "2026-12-06T08:45:12.1Z 01E Traceback (most recent call last):\n"
        '2026-12-06T08:45:12.2Z 01E   File "/app/a.py", line 3, in <module>\n'
        "2026-12-06T08:45:12.3Z 01E ValueError: bad\n"
    )
    info = extract_error_info(py)
    assert (info["error_type"], info["file"], info["line"]) == ("ValueError", "/app/a.py", 3)
