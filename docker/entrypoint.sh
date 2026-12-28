#!/usr/bin/env bash
set -euo pipefail

# The app container must be started with host paths bind-mounted at the SAME
# absolute paths because job tool runs are delegated to the host Docker daemon.
# Default matches this VM's current workspace layout; override with DFIR_ROOT.
: "${DFIR_ROOT:=/mnt/vm/forensics}"
export DFIR_ROOT
export DFIR_DATA="${DFIR_DATA:-$DFIR_ROOT/platform/data}"
export DFIR_TOOLS="${DFIR_TOOLS:-$DFIR_ROOT/platform/tools}"
export DFIR_KNOWLEDGE_DIR="${DFIR_KNOWLEDGE_DIR:-$DFIR_DATA/knowledge}"
export DFIR_HOST="${DFIR_HOST:-0.0.0.0}"
export DFIR_PORT="${DFIR_PORT:-8899}"
export PYTHONPATH="/app:${PYTHONPATH:-}"
export PYTHONUNBUFFERED=1
JOB_WORKERS="${DFIR_JOB_WORKERS:-3}"

mkdir -p "$DFIR_DATA" "$DFIR_DATA/cases" "$DFIR_KNOWLEDGE_DIR/raw"

PIDS=()
cleanup() {
  for pid in "${PIDS[@]:-}"; do
    kill "$pid" 2>/dev/null || true
  done
}
trap cleanup EXIT INT TERM

start_knowledge_update() {
  if [ "${DFIR_KNOWLEDGE_STARTUP_UPDATE:-1}" = "1" ]; then
    (
      python -c 'from app import runner; runner.update_knowledge_direct()' \
        > /tmp/knowledge_update.log 2>&1 || true
    ) &
  fi
}

start_worker_pool() {
  python -m app.worker --init-only
  for i in $(seq 1 "$JOB_WORKERS"); do
    python -m app.worker --worker-id "job-${HOSTNAME:-container}-$$-${i}" &
    PIDS+=("$!")
  done
  python -m app.tool_worker &
  PIDS+=("$!")
}

cmd="${1:-web}"
shift || true

case "$cmd" in
  web)
    start_knowledge_update
    start_worker_pool
    python -m uvicorn app.main:app --host "$DFIR_HOST" --port "$DFIR_PORT" --workers "${DFIR_WORKERS:-1}" "$@" &
    APP_PID=$!
    PIDS+=("$APP_PID")
    wait "$APP_PID"
    ;;
  server)
    start_knowledge_update
    python -m uvicorn app.main:app --host "$DFIR_HOST" --port "$DFIR_PORT" --workers "${DFIR_WORKERS:-1}" "$@" &
    APP_PID=$!
    PIDS+=("$APP_PID")
    wait "$APP_PID"
    ;;
  worker)
    start_worker_pool
    wait
    ;;
  test)
    exec pytest -q tests/test_platform.py "$@"
    ;;
  shell)
    exec bash "$@"
    ;;
  *)
    exec "$cmd" "$@"
    ;;
esac
