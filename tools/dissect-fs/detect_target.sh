#!/usr/bin/env bash

is_image_path() {
  local p="${1,,}"
  case "$p" in
    *.e01|*.ex01|*.l01|*.lx01|*.s01|*.aff|*.aff4|*.afd|*.ad1) return 0 ;;
    *.raw|*.dd|*.img|*.bin|*.dsk|*.001) return 0 ;;
    *.vmdk|*.vhd|*.vhdx|*.avhdx|*.vdi|*.qcow|*.qcow2|*.hdd) return 0 ;;
    *.iso|*.dmg|*.sparseimage) return 0 ;;
    *.ext2|*.ext3|*.ext4|*.xfs|*.btrfs|*.squashfs|*.jffs2|*.cramfs|*.apfs|*.qnx6|*.vmfs|*.fat|*.vfat|*.exfat|*.ntfs|*.fs) return 0 ;;
  esac
  return 1
}

detect_target() {
  local input="${1:-/dz}"
  if [ "$input" != "/dz" ]; then
    echo "$input"
    return
  fi
  local w root
  for w in $(find /dz -maxdepth 7 -type d -name Windows 2>/dev/null); do
    root="$(dirname "$w")"
    if [ -d "$root/Users" ] || [ -d "$w/System32" ]; then
      echo "$root"
      return
    fi
  done
  for ev in /dz/evidence/* /dz/evidence/*/* /dz/evidence/*/*/*; do
    [ -d "$ev" ] || continue
    if [ -d "$ev/Windows" ] || [ -f "$ev/\$MFT" ]; then
      echo "$ev"
      return
    fi
  done
  echo /dz
}
