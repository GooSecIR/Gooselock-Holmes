#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
export PYTHONPATH="$PWD${PYTHONPATH:+:$PYTHONPATH}"
HOST="${DFIR_HOST:-127.0.0.1}"
PORT="${DFIR_PORT:-8899}"
PY="../.venv/bin/python"
mkdir -p data
"$PY" -m app.worker &
WPID=$!
"$PY" -m uvicorn app.main:app --host "$HOST" --port "$PORT" &
SPID=$!
trap 'kill "$WPID" "$SPID" 2>/dev/null || true' EXIT INT TERM
wait "$SPID"
