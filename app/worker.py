import json
import logging
import time
import traceback
from datetime import datetime, timezone

from . import actions, agent, chat, db, ingest, jobctx, runner, session_agent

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


def run_once():
    job = db.one("SELECT * FROM jobs WHERE status='queued' ORDER BY id LIMIT 1")
    if not job:
        return False
    db.execute(
        "UPDATE jobs SET status='running', started_at=? WHERE id=?",
        (db.now(), job["id"]),
    )
    try:
        process_job(job)
        if job.get("type") == "analysis" and job.get("case_id"):
            # Completion safeguard: a successfully finished analysis job always
            # leaves the case in the analyzed state, even if an internal
            # post-processing path returned before updating the case row.
            db.update_case(job["case_id"], status="analyzed")
        db.execute("UPDATE jobs SET status='done', ended_at=? WHERE id=?", (db.now(), job["id"]))
    except Exception as exc:
        log.error("job %s failed: %s\n%s", job["id"], exc, traceback.format_exc())
        db.execute(
            "UPDATE jobs SET status='error', ended_at=?, error=? WHERE id=?",
            (db.now(), str(exc)[:2000], job["id"]),
        )
        if job["case_id"] and job.get("type") in ("ingest", "analysis"):
            db.update_case(job["case_id"], status="error")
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


def main():
    db.init_db()
    db.execute("UPDATE jobs SET status='queued', started_at=NULL WHERE status='running'")
    reconcile_interrupted_runs()
    log.info("worker started")
    while True:
        try:
            did = run_once()
        except Exception:
            log.error("worker loop error:\n%s", traceback.format_exc())
            did = False
        if not did:
            time.sleep(1.5)


if __name__ == "__main__":
    main()
