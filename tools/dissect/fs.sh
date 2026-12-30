#!/usr/bin/env bash
set -uo pipefail
source /tool/detect_target.sh

OP="${1:-list}"
OP="$(printf '%s' "$OP" | tr '[:upper:]' '[:lower:]')"
PATH_ARG="${2:-}"
INPUT="${3:-/dz}"

IS_IMAGE=0
IS_WINDOWS=0
if [ -f "$INPUT" ] && is_image_path "$INPUT"; then
  IS_IMAGE=1
  TARGET="$INPUT"
  case "${INPUT,,}" in
    *.ext2|*.ext3|*.ext4|*.xfs|*.btrfs|*.squashfs|*.jffs2|*.cramfs|*.apfs|*.qnx6|*.vmfs|*.fat|*.vfat|*.exfat)
      IS_WINDOWS=0
      ;;
    *)
      if target-fs -q "$TARGET" ls "c:*" >/dev/null 2>&1; then
        IS_WINDOWS=1
      else
        IS_WINDOWS=0
      fi
      ;;
  esac
else
  TARGET="$(detect_target "$INPUT")"
  if [ -d "$TARGET/Windows" ] || [ -d "$TARGET/windows" ] || [ -f "$TARGET/\$MFT" ]; then
    IS_WINDOWS=1
  fi
fi

normalize_path() {
  local p="$1"
  if [ -z "$p" ] || [ "$p" = "/" ] || [ "$p" = "." ]; then
    p="*"
  fi
  if [ "$IS_WINDOWS" = "1" ]; then
    case "$p" in
      '*') p="c:*" ;;
      'c:'*|'C:'*|[A-Za-z]:*) ;;
      *) p="c:/${p#/}" ;;
    esac
  fi
  printf '%s' "$p"
}

run_target_fs() {
  local sub="$1"; shift
  if [ "$IS_IMAGE" = "1" ]; then
    target-fs -q "$TARGET" "$sub" "$@"
  else
    target-fs -q -L dir "$TARGET" "$sub" "$@"
  fi
}

require_path() {
  if [ -z "$PATH_ARG" ] || [ "$PATH_ARG" = "*" ] || [ "$PATH_ARG" = "/" ] || [ "$PATH_ARG" = "." ]; then
    echo "ERROR: an explicit path or narrow glob is required for $OP (e.g. c:/Windows/System32/config/SAM or c:/USERS/Alice/Desktop/*)" >&2
    exit 2
  fi
}

case "$OP" in
  tree)
    exec python3 /tool/tree.py "$INPUT" /output/tree.json
    ;;
  list|ls)
    P="$(normalize_path "${PATH_ARG:-*}")"
    echo "target-fs $TARGET ls $P"
    run_target_fs ls "$P"
    ;;
  walk)
    require_path
    P="$(normalize_path "$PATH_ARG")"
    echo "target-fs $TARGET walk $P"
    run_target_fs walk "$P"
    ;;
  stat)
    require_path
    P="$(normalize_path "$PATH_ARG")"
    run_target_fs stat "$P"
    ;;
  cat)
    require_path
    P="$(normalize_path "$PATH_ARG")"
    run_target_fs cat "$P"
    ;;
  extract-all|extract_all)
    echo "Extracting entire filesystem from $TARGET -> /output/extracted"
    python3 /tool/extract_all.py "$INPUT" /output/extracted
    exit $?
    ;;
  extract|cp)
    require_path
    P="$(normalize_path "$PATH_ARG")"
    mkdir -p /output/extracted
    echo "Extracting $P from $TARGET -> /output/extracted"
    run_target_fs cp "$P" -o /output/extracted
    rc=$?
    echo "--- extracted files ---"
    find /output/extracted -type f -printf '%p (%s bytes)\n' 2>/dev/null | head -200
    exit $rc
    ;;
  *)
    echo "ERROR: unknown operation '$OP' (use tree, list, walk, stat, cat, extract-all, extract)" >&2
    exit 2
    ;;
esac
