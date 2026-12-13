#!/usr/bin/env bash
# Requires sudo mount on a disposable Linux runner. Never fills the host root.
set -euo pipefail
mount_dir=$(mktemp -d)
cleanup() {
  if mountpoint -q "$mount_dir"; then sudo umount "$mount_dir"; fi
  rmdir "$mount_dir"
}
trap cleanup EXIT
sudo mount -t tmpfs -o "size=64m,uid=$(id -u),gid=$(id -g),mode=0700" tmpfs "$mount_dir"
python3 tests/disk_full.py --mount "$mount_dir"
