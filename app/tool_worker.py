import logging
import os
import threading
import time
import traceback

from . import config, db, jobctx, runner

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("dfir.tool_worker")


class MemoryBudget:
    def __init__(self, budget_mb):
        self.budget_mb = max(1, int(budget_mb))
        self.lock = threading.Lock()
        self.active = {}

    def available_mb(self):
        with self.lock:
            return self.budget_mb - sum(self.active.values())

    def reserve(self, run_id, memory_mb):
        mem = max(0, int(memory_mb or 0))
        with self.lock:
            if sum(self.active.values()) + mem > self.budget_mb:
                return False
            self.active[int(run_id)] = mem
            return True

    def release(self, run_id):
        with self.lock:
            self.active.pop(int(run_id), None)


def _claim_lane_run(resource_class, budget, lane_name):
    with budget.lock:
        available = budget.budget_mb - sum(budget.active.values())
        if available < 0:
            return None
        run = db.claim_eligible_run(resource_class, available, worker_id=lane_name)
        if not run:
            return None
        budget.active[int(run["id"])] = max(0, int(run.get("memory_mb") or 0))
        return run


def lane_loop(resource_class, budget, stop_event=None):
    lane_name = f"tool-{resource_class}-{os.getpid()}"
    log.info("tool worker lane started: %s", lane_name)
    while not (stop_event and stop_event.is_set()):
        run = _claim_lane_run(resource_class, budget, lane_name)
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
            budget.release(run["id"])


def main():
    db.init_db()
    budget = MemoryBudget(getattr(config, "TOOL_MEMORY_BUDGET_MB", 4096))
    stop_event = threading.Event()
    light = threading.Thread(target=lane_loop, args=("light", budget, stop_event), name="tool-light", daemon=True)
    normal = threading.Thread(target=lane_loop, args=("normal", budget, stop_event), name="tool-normal", daemon=True)
    light.start()
    normal.start()
    log.info("tool worker started (memory budget=%s MiB)", budget.budget_mb)
    try:
        while light.is_alive() or normal.is_alive():
            time.sleep(1.0)
    except KeyboardInterrupt:
        stop_event.set()


if __name__ == "__main__":
    main()
