#!/usr/bin/env bash
set -uo pipefail
source /tool/detect_target.sh
FUNC="${1:?function required}"
INPUT="${2:-/dz}"
if [ -f "$INPUT" ] && is_image_path "$INPUT"; then
  target-query -j -f "$FUNC" "$INPUT" 2>&1 | tee /output/output.txt
  exit 0
fi
TARGET="$(detect_target "$INPUT")"
target-query -L dir -j -f "$FUNC" "$TARGET" 2>&1 | tee /output/output.txt
