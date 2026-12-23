#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

BASE_IMAGE="images/ubuntu-24.04-server-cloudimg-amd64.img"
DISK="disks/afterimage-intermediate-eventlog.qcow2"
SEED="seed/seed.img"
DISK_SIZE="10G"
FORCE=0
for arg in "$@"; do [ "$arg" = "--force" ] && FORCE=1; done

if [ ! -f "$BASE_IMAGE" ]; then
  echo "Missing $BASE_IMAGE. See README.md for where to get the base cloud image." >&2
  exit 1
fi

mkdir -p disks seed

if [ -f "$DISK" ] && [ "$FORCE" -ne 1 ]; then
  echo "Refusing to overwrite existing $DISK (pass --force to rebuild from scratch)." >&2
  exit 1
fi

echo "== Creating writable overlay disk ($DISK_SIZE) from base image =="
qemu-img create -f qcow2 -F qcow2 -b "$(pwd)/$BASE_IMAGE" "$DISK" "$DISK_SIZE"

echo "== Building cloud-init seed image =="
cloud-localds -N cloud-init/network-config.yaml "$SEED" cloud-init/user-data.yaml cloud-init/meta-data.yaml

echo "Done."
