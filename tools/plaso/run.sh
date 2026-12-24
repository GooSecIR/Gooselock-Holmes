#!/usr/bin/env bash
set -uo pipefail
INPUT="${1:-/dz}"
OUT=/output
rm -f "${OUT}/plaso.plaso" "${OUT}/plaso.jsonl" \
      "${OUT}/_plaso_phase.txt" "${OUT}/_plaso_extract_status.txt" "${OUT}/_plaso_psort_status.txt"
# Be nice to the analyst's machine: low CPU scheduling priority + idle IO class when permitted.
IOCMD=""
if ionice -c 3 true 2>/dev/null; then
  IOCMD="ionice -c 3"
fi
NICECMD="nice -n 19"

PART_ARG=""
INPUT_LC="$(printf '%s' "$INPUT" | tr 'A-Z' 'a-z')"
case "$INPUT_LC" in
  *.e01|*.ex01|*.l01|*.lx01|*.s01|*.dd|*.raw|*.img|*.bin|*.dsk|*.001|*.vhd|*.vhdx|*.avhdx|*.vmdk|*.vdi|*.qcow|*.qcow2|*.hdd|*.aff|*.aff4|*.afd|*.ad1|*.dmg)
    if [ -f "$INPUT" ]; then
      PART_ARG="--partitions=all"
    fi
    ;;
esac

echo "extract" > "${OUT}/_plaso_phase.txt"
$IOCMD $NICECMD log2timeline.py -q --no_vss --logfile /tmp/log2timeline.log \
  $PART_ARG \
  --status_view file --status_view_file "${OUT}/_plaso_extract_status.txt" \
  --status_view_interval 5 \
  --storage_file "${OUT}/plaso.plaso" "${INPUT}" &
LPID=$!
wait "$LPID"
RC=$?
if [ "$RC" -ne 0 ]; then
  rm -f "${OUT}/_plaso_phase.txt" "${OUT}/_plaso_extract_status.txt"
  exit "$RC"
fi

rm -f "${OUT}/_plaso_extract_status.txt"
echo "psort" > "${OUT}/_plaso_phase.txt"
$IOCMD $NICECMD psort.py -q --logfile /tmp/psort.log \
  --status_view file --status_view_file "${OUT}/_plaso_psort_status.txt" \
  --status_view_interval 5 \
  -o json_line -w "${OUT}/plaso.jsonl" "${OUT}/plaso.plaso" &
PSORT_PID=$!
wait "$PSORT_PID"
RC=$?

rm -f "${OUT}/_plaso_phase.txt" "${OUT}/_plaso_psort_status.txt" "${OUT}/plaso.plaso"
exit "$RC"
