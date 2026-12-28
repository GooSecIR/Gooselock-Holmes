import logging
import os
import threading
import time
import traceback

from . import config, db, jobctx, runner

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("dfir.tool_worker")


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
        run = _claim_lane_run(resource_class, lane_name)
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


def main():
    db.init_db()
    stop_event = threading.Event()
    threads = []
    counts = []
    for resource_class, count in tool_lane_workers():
        counts.append(f"{resource_class}={count}")
        for slot in range(1, count + 1):
            lane_name = f"tool-{resource_class}-{slot}-{os.getpid()}"
            thread = threading.Thread(
                target=lane_loop,
                args=(resource_class, lane_name, stop_event),
                name=f"tool-{resource_class}-{slot}",
                daemon=True,
            )
            thread.start()
            threads.append(thread)
    log.info("tool worker started (queues: %s)", ", ".join(counts))
    try:
        while any(thread.is_alive() for thread in threads):
            time.sleep(1.0)
    except KeyboardInterrupt:
        stop_event.set()


if __name__ == "__main__":
    main()
