#!/usr/bin/env bash
set -uo pipefail
source /tool/detect_target.sh
INPUT="${1:-/dz}"
LOADER=(-L dir)
if [ -f "$INPUT" ] && is_image_path "$INPUT"; then
  TARGET="$INPUT"
  LOADER=()
else
  TARGET="$(detect_target "$INPUT")"
fi
echo "Dissect bundle target: $TARGET"
FUNCTIONS="osinfo hostname version users applications services runkeys startupinfo shimcache userassist prefetch mru.recentdocs powershell_history browser.history browser.downloads amcache.programs amcache.application_files webserver.logs"
for fn in $FUNCTIONS; do
  safe="$(printf '%s' "$fn" | tr '.:' '__')"
  out="/output/dissect_${safe}.jsonl"
  err="/tmp/dissect_${safe}.err"
  echo -n "Running $fn ... "
  target-query "${LOADER[@]}" -j -f "$fn" "$TARGET" > "$out" 2> "$err"
  rc=$?
  if [ $rc -ne 0 ] || [ ! -s "$out" ]; then
    msg="$(tail -c 300 "$err" 2>/dev/null | tr '\n' ' ')"
    echo "FAILED rc=$rc ${msg}"
    rm -f "$out"
  else
    lines="$(wc -l < "$out" | tr -d ' ')"
    echo "OK ($lines lines)"
  fi
  rm -f "$err"
done
echo "Dissect bundle finished."
