#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
export PYTHONPATH="$PWD${PYTHONPATH:+:$PYTHONPATH}"
HOST="${DFIR_HOST:-127.0.0.1}"
PORT="${DFIR_PORT:-8899}"
PY="../.venv/bin/python"
JOB_WORKERS="${DFIR_JOB_WORKERS:-3}"
mkdir -p data

"$PY" -m app.worker --init-only

PIDS=()
cleanup() {
  for pid in "${PIDS[@]:-}"; do
    kill "$pid" 2>/dev/null || true
  done
}
trap cleanup EXIT INT TERM

for i in $(seq 1 "$JOB_WORKERS"); do
  "$PY" -m app.worker --worker-id "job-${HOSTNAME:-host}-$$-${i}" &
  PIDS+=("$!")
done

"$PY" -m app.tool_worker &
PIDS+=("$!")

"$PY" -m uvicorn app.main:app --host "$HOST" --port "$PORT" &
SPID=$!
PIDS+=("$SPID")

wait "$SPID"
