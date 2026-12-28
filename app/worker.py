import argparse
import json
import logging
import os
import threading
import time
import traceback
from datetime import datetime, timezone

from . import actions, agent, chat, config, db, ingest, jobctx, runner, session_agent

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("dfir.worker")


def process_job(job):
    case_id = job["case_id"]
    dz_id = job["dropzone_id"]
    token = jobctx.current_job_id.set(job["id"])
    try:
        if job["type"] == "ingest":
            ingest.ingest_dropzone(case_id, dz_id)
            payload = {}
            try:
                payload = json.loads(job.get("payload_json") or "{}")
            except Exception:
                payload = {}
            if payload.get("auto_analyze") and case_id and dz_id:
                case = db.get_case(case_id)
                active = db.one(
                    "SELECT id FROM jobs WHERE case_id=? AND type='analysis' AND status IN ('queued','running')",
                    (case_id,),
                )
                if case and case.get("status") == "ready" and not active:
                    steps = payload.get("analysis_max_steps") or case.get("analysis_max_steps")
                    analysis_payload = {"max_steps": int(steps)} if steps else {}
                    db.enqueue_job(case_id, dz_id, "analysis", analysis_payload)
        elif job["type"] == "analysis":
            payload = {}
            try:
                payload = json.loads(job.get("payload_json") or "{}")
            except Exception:
                payload = {}
            agent.run_analysis(case_id, dz_id, max_steps=payload.get("max_steps"))
        elif job["type"] == "session_build":
            session_agent.run_freeform_session_build(case_id, dz_id)
        elif job["type"] == "action_build":
            actions.build_actions(case_id, dz_id)
        elif job["type"] == "action_narrate":
            actions.narrate_actions(case_id, dz_id)
        elif job["type"] == "knowledge_refresh":
            payload = {}
            try:
                payload = json.loads(job.get("payload_json") or "{}")
            except Exception:
                payload = {}
            runner.refresh_knowledge_db(force=bool(payload.get("force")), case_id=case_id, dropzone_id=dz_id, job_id=job["id"])
        elif job["type"] == "chat_turn":
            payload = {}
            try:
                payload = json.loads(job.get("payload_json") or "{}")
            except Exception:
                payload = {}
            chat.run_chat_turn(int(payload.get("chat_id") or 0))
        else:
            raise RuntimeError(f"Unknown job type: {job['type']}")
    finally:
        jobctx.current_job_id.reset(token)


class JobHeartbeat(threading.Thread):
    def __init__(self, job_id, worker_id, lease_seconds):
        super().__init__(name=f"heartbeat-job-{job_id}", daemon=True)
        self.job_id = int(job_id)
        self.worker_id = str(worker_id)
        self.lease_seconds = int(lease_seconds)
        self.stop_event = threading.Event()

    def run(self):
        interval = max(1.0, float(getattr(config, "JOB_HEARTBEAT_SECONDS", 10) or 10))
        while not self.stop_event.wait(interval):
            try:
                ok = db.heartbeat_job(self.job_id, self.worker_id, self.lease_seconds)
                if not ok:
                    return
            except Exception:
                log.warning("heartbeat failed for job %s:\n%s", self.job_id, traceback.format_exc())

    def stop(self):
        self.stop_event.set()


def _stop_job_containers(job_id):
    try:
        cli = runner.client().api
        for c in cli.containers(filters={"label": f"dfir.job={job_id}"}, all=True) or []:
            try:
                cli.remove_container(c["Id"], force=True)
            except Exception:
                pass
    except Exception:
        pass


def reap_stale_jobs_with_cleanup():
    stale = db.reap_stale_jobs()
    for job in stale:
        log.warning("job %s lease expired; marking error and cleaning its tool runs", job.get("id"))
        _stop_job_containers(job["id"])
        rows = db.query("SELECT id FROM runs WHERE job_id=? AND status IN ('queued','running')", (job["id"],))
        for row in rows:
            try:
                cli = runner.client().api
                for c in cli.containers(filters={"label": f"dfir.run={row['id']}"}, all=True) or []:
                    try:
                        cli.remove_container(c["Id"], force=True)
                    except Exception:
                        pass
            except Exception:
                pass
        db.execute(
            "UPDATE runs SET status='error', error=?, ended_at=?, duration_s=0 "
            "WHERE job_id=? AND status IN ('queued','running')",
            ("Parent job lease expired", db.now(), job["id"]),
        )
        if job.get("case_id") and job.get("type") in ("ingest", "analysis"):
            db.update_case(job["case_id"], status="error")
    return len(stale)


def run_once(worker_id=None):
    reap_stale_jobs_with_cleanup()
    worker_id = str(worker_id or os.environ.get("DFIR_WORKER_ID") or f"worker-{os.getpid()}")
    job = db.claim_job(worker_id, lease_seconds=getattr(config, "JOB_LEASE_SECONDS", 90))
    if not job:
        return False
    heartbeat = JobHeartbeat(job["id"], worker_id, getattr(config, "JOB_LEASE_SECONDS", 90))
    heartbeat.start()
    try:
        process_job(job)
        if job.get("type") == "analysis" and job.get("case_id"):
            # Completion safeguard: a successfully finished analysis job always
            # leaves the case in the analyzed state, even if an internal
            # post-processing path returned before updating the case row.
            db.update_case(job["case_id"], status="analyzed")
        db.finish_job(job["id"], worker_id, "done")
    except Exception as exc:
        log.error("job %s failed: %s\n%s", job["id"], exc, traceback.format_exc())
        db.finish_job(job["id"], worker_id, "error", str(exc)[:2000])
        if job["case_id"] and job.get("type") in ("ingest", "analysis"):
            db.update_case(job["case_id"], status="error")
    finally:
        heartbeat.stop()
        heartbeat.join(timeout=1.0)
    return True


def reconcile_interrupted_runs(kill_containers=True):
    """Clean up runs left 'running' by a previous worker process.

    The worker owns container lifecycle; after a restart, a running run has no
    parent to collect its result. Mark it interrupted and, when possible, stop
    its still-running Docker container so it does not continue as an orphan.
    """
    rows = db.query("SELECT id, started_at FROM runs WHERE status='running'")
    if not rows:
        return 0
    now = db.now()
    cleaned = 0
    for row in rows:
        if kill_containers:
            try:
                cli = runner.client().api
                containers = cli.containers(filters={"label": f"dfir.run={row['id']}"})
                for c in containers or []:
                    try:
                        cli.remove_container(c["Id"], force=True)
                    except Exception:
                        pass
            except Exception:
                pass
        duration = None
        try:
            started = datetime.fromisoformat(str(row.get("started_at") or "").replace("Z", "+00:00"))
            if started.tzinfo is None:
                started = started.replace(tzinfo=timezone.utc)
            duration = round(max(0.0, (datetime.now(timezone.utc) - started).total_seconds()), 2)
        except Exception:
            pass
        db.execute(
            "UPDATE runs SET status='error', error=?, ended_at=?, duration_s=? WHERE id=? AND status='running'",
            ("Interrupted: worker restarted", now, duration, row["id"]),
        )
        cleaned += 1
    if cleaned:
        log.warning("marked %s orphaned running tool run(s) as interrupted", cleaned)
    return cleaned


def reset_runtime_state():
    """Initialize DB and recover work left behind by a full-stack shutdown."""
    db.init_db()
    now = db.now()
    db.execute(
        "UPDATE runs SET status='error', error=?, ended_at=?, duration_s=0 WHERE status='queued'",
        ("Interrupted: stack restarted", now),
    )
    cleaned = reconcile_interrupted_runs(kill_containers=True)
    db.execute(
        "UPDATE jobs SET status='queued', started_at=NULL, worker_id=NULL, heartbeat_at=NULL, lease_expires_at=NULL "
        "WHERE status='running'"
    )
    db.execute("UPDATE runs SET status='error', error=?, ended_at=?, duration_s=0 WHERE status='running'",
               ("Interrupted: stack restarted", now))
    return cleaned


def main():
    parser = argparse.ArgumentParser(description="DFIR job worker")
    parser.add_argument("--init-only", action="store_true", help="initialize DB/recover stack and exit")
    parser.add_argument("--worker-id", default=None, help="unique worker id")
    args = parser.parse_args()
    if args.init_only:
        reset_runtime_state()
        log.info("worker supervisor initialization complete")
        return
    worker_id = args.worker_id
    if worker_id:
        db.init_db()
    else:
        reset_runtime_state()
        worker_id = os.environ.get("DFIR_WORKER_ID") or f"worker-{os.getpid()}"
    log.info("worker started: %s", worker_id)
    while True:
        try:
            did = run_once(worker_id)
        except Exception:
            log.error("worker loop error:\n%s", traceback.format_exc())
            did = False
        if not did:
            time.sleep(0.75)


if __name__ == "__main__":
    main()
