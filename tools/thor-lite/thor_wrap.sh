#!/usr/bin/env bash
set -euo pipefail

args=("$@")
target=""
target_idx=-1
for ((i=0; i<${#args[@]}; i++)); do
  if [ "${args[$i]}" = "-p" ] && [ $((i + 1)) -lt ${#args[@]} ]; then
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
echo "[thor-wrap] scanner: ${THOR_LABEL:-THOR} (${THOR_BIN})"
cd /opt/thor
exec "$THOR_BIN" "${args[@]}"
