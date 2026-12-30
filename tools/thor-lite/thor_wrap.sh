#!/usr/bin/env bash
set -euo pipefail

args=("$@")
target=""
target_idx=-1
for ((i=0; i<${#args[@]}; i++)); do
  if { [ "${args[$i]}" = "-p" ] || [ "${args[$i]}" = "--path" ]; } && [ $((i + 1)) -lt ${#args[@]} ]; then
    target="${args[$((i + 1))]}"
    target_idx=$((i + 1))
    break
  fi
done

is_image=0
if [ -n "$target" ] && [ -f "$target" ]; then
  lower="$(printf '%s' "$target" | tr 'A-Z' 'a-z')"
  case "$lower" in
    *.e01|*.ex01|*.l01|*.lx01|*.s01|*.aff|*.aff4|*.afd|*.ad1|\
    *.raw|*.dd|*.img|*.bin|*.dsk|*.001|\
    *.vmdk|*.vhd|*.vhdx|*.avhdx|*.vdi|*.qcow|*.qcow2|*.hdd|\
    *.iso|*.dmg|*.sparseimage|\
    *.ext2|*.ext3|*.ext4|*.xfs|*.btrfs|*.squashfs|*.jffs2|*.cramfs|*.apfs|*.qnx6|*.vmfs|*.fat|*.vfat|*.exfat|*.ntfs|*.fs)
      is_image=1
      ;;
  esac
fi

if [ -n "$target" ] && [ -f "$target" ] && [ "$is_image" = "0" ]; then
  lower_target="$(printf '%s' "$target" | tr 'A-Z' 'a-z')"
  case "$lower_target" in
    *.zip|*.7z|*.rar|*.tar|*.gz|*.tgz|*.bz|*.bz2|*.tbz|*.tbz2|*.xz|*.txz|*.cab|*.wpress)
      echo "[thor-wrap] $target is an archive, not a filesystem tree; extract it first with 7z/wpress and pass the extracted folder to THOR" >&2
      exit 2
      ;;
  esac
fi

if [ "$is_image" = "1" ] && [ "$target_idx" -ge 0 ]; then
  rm -rf /scratch/fs
  mkdir -p /scratch/fs
  echo "[thor-wrap] extracting filesystem from $target into ephemeral scratch"
  python3 /tool/extract_image.py "$target" /scratch/fs
  args[$target_idx]="/scratch/fs"
  echo "[thor-wrap] scanning temporary extracted tree; scratch is discarded when the container exits"
fi

THOR_BIN="${THOR_BIN:-}"
if [ -z "$THOR_BIN" ]; then
  for candidate in /opt/thor/thor-linux-64 /opt/thor/thor-lite-linux-64 /opt/thor/thor-linux-amd64 /opt/thor/thor; do
    if [ -x "$candidate" ]; then
      THOR_BIN="$candidate"
      break
    fi
  done
fi
if [ -z "$THOR_BIN" ] || [ ! -x "$THOR_BIN" ]; then
  echo "[thor-wrap] no executable THOR binary found in /opt/thor" >&2
  exit 127
fi
# Enforce thread/CPU settings from the container CPU limit. Remove any incoming
# overrides so manifest/caller flags cannot bypass the limit.
filtered_args=()
skip_next=0
for arg in "${args[@]}"; do
  if [ "$skip_next" = "1" ]; then
    skip_next=0
    continue
  fi
  case "$arg" in
    --threads|--cpu-limit|--cpulimit|-c)
      skip_next=1
      continue
      ;;
    --threads=*|--cpu-limit=*|--cpulimit=*)
      continue
      ;;
  esac
  filtered_args+=("$arg")
done
args=("${filtered_args[@]}")
THREADS="$(python3 -c 'import math, os; raw = os.environ.get("TOOL_CPUS", "2") or "2"; print(max(1, int(math.ceil(float(raw)))))')"
args+=(--threads "$THREADS" --cpu-limit 100)
echo "[thor-wrap] scanner: ${THOR_LABEL:-THOR} (${THOR_BIN}) threads=${THREADS} cpu-limit=100"
cd /opt/thor
exec "$THOR_BIN" "${args[@]}"
