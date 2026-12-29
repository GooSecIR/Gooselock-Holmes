import json
import logging
import os
import threading
import time
import traceback

from . import config, db, jobctx, runner

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("dfir.tool_worker")
CLAIM_RETRY_SECONDS = float(os.environ.get("DFIR_TOOL_CLAIM_RETRY_SECONDS", "1.0"))


def tool_lane_workers():
    return (
        ("light", max(1, int(getattr(config, "TOOL_LIGHT_WORKERS", 2) or 2))),
        ("normal", max(1, int(getattr(config, "TOOL_NORMAL_WORKERS", 1) or 1))),
        ("io-heavy", max(1, int(getattr(config, "TOOL_IO_HEAVY_WORKERS", 1) or 1))),
    )


def _claim_lane_run(resource_class, lane_name):
    return db.claim_eligible_run(resource_class, worker_id=lane_name)


def lane_loop(resource_class, lane_name, stop_event=None):
    log.info("tool worker lane started: %s", lane_name)
    while not (stop_event and stop_event.is_set()):
        try:
            run = _claim_lane_run(resource_class, lane_name)
        except Exception:
            log.error("tool worker lane %s failed to claim a run (will retry):\n%s",
                      lane_name, traceback.format_exc())
            if stop_event is not None and stop_event.is_set():
                break
            time.sleep(max(0.05, float(CLAIM_RETRY_SECONDS)))
            continue
        if not run:
            time.sleep(0.25)
            continue
        token = jobctx.current_job_id.set(run.get("job_id"))
        try:
            log.info("run %s start tool=%s class=%s memory_mb=%s job=%s",
                     run["id"], run.get("tool"), resource_class,
                     run.get("memory_mb"), run.get("job_id"))
            runner.execute_queued_run(run["id"], worker_id=lane_name)
            log.info("run %s finished", run["id"])
        except Exception:
            log.error("run %s crashed:\n%s", run["id"], traceback.format_exc())
            try:
                runner._error_result(run["id"], run.get("tool") or "", run.get("case_id"),
                                     "Tool worker crashed", run.get("evidence_id"))
            except Exception:
                pass
        finally:
            jobctx.current_job_id.reset(token)


def publish_heartbeat(threads):
    lanes = []
    for thread, lane_name, resource_class, slot in threads:
        lanes.append({
            "name": lane_name,
            "resource_class": resource_class,
            "slot": slot,
            "pid": os.getpid(),
            "alive": bool(thread.is_alive()),
        })
    try:
        db.set_meta("tool_worker_heartbeat", db.now())
        db.set_meta("tool_worker_lanes", json.dumps(lanes, default=str))
    except Exception:
        log.warning("failed to publish tool-worker heartbeat:\n%s", traceback.format_exc())


def main():
    db.init_db()
    stop_event = threading.Event()
    threads = []

    def start_lane(resource_class, slot):
        lane_name = f"tool-{resource_class}-{slot}-{os.getpid()}"
        thread = threading.Thread(
            target=lane_loop,
            args=(resource_class, lane_name, stop_event),
            name=f"tool-{resource_class}-{slot}",
            daemon=True,
        )
        thread.start()
        return thread, lane_name, resource_class, slot

    counts = []
    for resource_class, count in tool_lane_workers():
        counts.append(f"{resource_class}={count}")
        for slot in range(1, count + 1):
            threads.append(start_lane(resource_class, slot))
    log.info("tool worker started (queues: %s)", ", ".join(counts))
    last_heartbeat = 0.0
    try:
        while not stop_event.is_set():
            for idx, (thread, lane_name, resource_class, slot) in enumerate(threads):
                if thread.is_alive():
                    continue
                log.error("tool worker lane %s exited unexpectedly; restarting", lane_name)
                threads[idx] = start_lane(resource_class, slot)
                last_heartbeat = 0.0
            now_ts = time.time()
            if now_ts - last_heartbeat >= max(1, int(getattr(config, "TOOL_WORKER_HEARTBEAT_SECONDS", 5) or 5)):
                publish_heartbeat(threads)
                last_heartbeat = now_ts
            time.sleep(1.0)
    except KeyboardInterrupt:
        stop_event.set()


if __name__ == "__main__":
    main()
