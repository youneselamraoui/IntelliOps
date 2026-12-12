import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

from service.analyzer import classify, error_lines, tail
from service.ci_client import CIClient
from service.sonar import sonar_events
from service.trivy import trivy_events, trivy_report
from service.zap import zap_events, zap_report
from storage import repository

FINISHED = {"success", "failed", "canceled"}


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


STATUS = {"failure": "failed", "timed_out": "failed", "cancelled": "canceled"}


def seconds(start, end):
    total = round((parse(end) - parse(start)).total_seconds()) if start and end else None
    return total if total is None or total >= 0 else None


def process_run(pid, project, client, run):
    github = project["platform"] == "github"
    events, jobs = [], []
    for job in client.get_jobs(run["id"]):
        raw = job.get("conclusion") if github else job.get("status")
        status = STATUS.get(raw, raw)
        if status not in ("success", "failed", "skipped", "canceled"):
            continue
        failed = status == "failed"
        steps = [{"name": s["name"], "status": STATUS.get(s.get("conclusion"), s.get("conclusion")),
                  "duration_s": seconds(s.get("started_at"), s.get("completed_at"))}
                 for s in job.get("steps") or []]
        step = next((s["name"] for s in steps if s["status"] == "failed"), None)
        category = classify(step or job["name"])
        log = client.get_logs(job["id"]) if failed else ""
        errors, finished = error_lines(log) if failed else [], job.get("completed_at" if github else "finished_at")
        url = job.get("html_url" if github else "web_url")
        jobs.append({
            "id": job["id"], "name": job["name"], "stage": job.get("stage"), "status": status,
            "category": category if failed else None, "failed_step": step,
            "failure_reason": job.get("failure_reason"), "allow_failure": job.get("allow_failure"),
            "started_at": job.get("started_at"), "finished_at": finished,
            "duration_s": job.get("duration") and round(job["duration"]) or seconds(job.get("started_at"), finished),
            "url": url, "steps": steps, "errors": errors, "log_tail": tail(log) if failed else []})
        if status in ("success", "failed"):
            events.append({
                "id": f"{pid}-job-{job['id']}", "timestamp": finished or now(),
                "source": project["platform"], "component": job["name"], "environment": "ci",
                "event_type": f"{category}_{'failure' if failed else 'success'}",
                "severity": "high" if failed else "info",
                "message": f"Job {job['name']} : {'échec' if failed else 'réussi'}" + (f" (étape : {step})" if step else ""),
                "status": "open" if failed else "closed",
                "details": {"project_id": pid, "branch": run.get("head_branch" if github else "ref"),
                            "run_id": run["id"], "url": url, "error_lines": errors}})
    return events, jobs


def build_record(pid, project, run, detail, jobs, sonar, trivy=None, zap=None):
    github = project["platform"] == "github"
    status = STATUS.get(run.get("conclusion") if github else run["status"], run.get("conclusion") or run["status"])
    failed = [j for j in jobs if j["status"] == "failed"]
    commit = (run.get("head_commit") or {}) if github else {}
    user = (run.get("actor") or {}).get("login") if github else (detail.get("user") or {}).get("name")
    return {
        "project_id": pid, "platform": project["platform"], "repo_url": project["repo_url"],
        "run_id": run["id"], "attempt": run.get("run_attempt", 1), "name": run.get("name"),
        "branch": run.get("head_branch" if github else "ref"),
        "commit_sha": run.get("head_sha" if github else "sha"), "commit_message": commit.get("message"),
        "author": user, "trigger": run.get("event" if github else "source"),
        "status": status, "url": run.get("html_url" if github else "web_url"),
        "created_at": run.get("created_at"), "started_at": run.get("run_started_at") or detail.get("started_at"),
        "finished_at": run.get("updated_at") if github else detail.get("finished_at"),
        "duration_s": round(detail["duration"]) if detail.get("duration") else seconds(run.get("run_started_at"), run.get("updated_at")),
        "collected_at": now(),
        "summary": {"jobs_total": len(jobs), "jobs_failed": len(failed),
                    "failed_categories": sorted({j["category"] for j in failed}),
                    "sonarqube_findings": len(sonar),
                    "trivy_critical": (trivy or {}).get("counts", {}).get("CRITICAL"),
                    "trivy_high": (trivy or {}).get("counts", {}).get("HIGH"),
                    "zap_high": (zap or {}).get("counts", {}).get("HIGH"),
                    "zap_medium": (zap or {}).get("counts", {}).get("MEDIUM")},
        "jobs": jobs, "sonarqube": sonar, "trivy": trivy, "zap": zap}


def check_project(pid, project):
    started = now()
    try:
        client = CIClient(project)
        since = (parse(project["cursor"]) - timedelta(minutes=5)).isoformat()
        done = set(project["processed_runs"])
        for run in client.list_runs(project["registered_at"], since):
            github = project["platform"] == "github"
            branch = run.get("head_branch" if github else "ref")
            finished = (run["status"] == "completed") if github else run["status"] in FINISHED
            key = f"{run['id']}:{run.get('run_attempt') if github else run['updated_at']}"
            if (not finished or key in done
                    or parse(run["created_at"]) < parse(project["registered_at"])
                    or (project["branches"] and branch not in project["branches"])):
                continue
            events, jobs = process_run(pid, project, client, run)
            trivy = trivy_report(client, run["id"], jobs)  # None sans artefact
            events += trivy_events(pid, branch, run["id"], trivy)
            zap = zap_report(client, run["id"], jobs)  # None sans artefact
            events += zap_events(pid, branch, run["id"], zap)
            repository.update(pid, events)  # jobs gardés même si SonarQube échoue
            try:
                sonar, sonar_error = sonar_events(pid, project, branch, run["id"]), None  # [] sans clé
            except Exception as error:  # SonarQube mal configuré : le reste du run est gardé
                sonar, sonar_error = [], str(error)[:200]
            record = build_record(pid, project, run, client.get_run(run), jobs, sonar, trivy, zap)
            record["sonarqube_error"] = sonar_error
            repository.save_run(record)
            repository.update(pid, sonar, [key])
        # Le curseur n'avance que si tout le cycle a réussi
        repository.update(pid, cursor=started, last_check=started, last_error=None)
    except Exception as error:
        print(f"[{pid}] {error}")
        repository.update(pid, last_check=started, last_error=str(error)[:300])


def start(stop: threading.Event, interval=60):
    def loop():
        running = {}
        with ThreadPoolExecutor(max_workers=5) as pool:
            while not stop.is_set():
                try:
                    for pid, project in repository.projects().items():
                        if pid not in running or running[pid].done():
                            running[pid] = pool.submit(check_project, pid, project)
                except Exception as error:
                    print(f"[scheduler] {error}")
                stop.wait(interval)

    threading.Thread(target=loop, daemon=True).start()