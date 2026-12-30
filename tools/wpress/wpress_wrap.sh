#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -lt 1 ]; then
  echo "usage: wpress_wrap.sh <input.wpress> [output-dir]" >&2
  exit 2
fi

INPUT="$1"
OUTPUT="${2:-/output/extracted}"

if [ -n "${TOOL_PARAMS_JSON:-}" ]; then
  WPRESS_PASSWORD="$(node -e 'try { const p = JSON.parse(process.env.TOOL_PARAMS_JSON || "{}"); process.stdout.write(String(p.password || "")); } catch (e) {}')"
  export WPRESS_PASSWORD
fi

exec node /opt/wpress-explorer/bin/wpress-explorer.js extract "$INPUT" "$OUTPUT"
