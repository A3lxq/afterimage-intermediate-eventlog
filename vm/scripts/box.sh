#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

BASE_IMAGE="images/ubuntu-24.04-server-cloudimg-amd64.img"
KEY="keys/ctfbuilder_ed25519"
SECRET_FILE="../organizer/release-secret.txt"

if [ ! -f "$BASE_IMAGE" ]; then
  echo "Missing $BASE_IMAGE." >&2
  exit 1
fi
if [ ! -f "$KEY" ]; then
  echo "Missing $KEY." >&2
  exit 1
fi
if [ ! -f "$SECRET_FILE" ]; then
  echo "Missing $SECRET_FILE -- generate one: openssl rand -hex 32 > $SECRET_FILE" >&2
  exit 1
fi

echo "== [1/6] Creating VM disk =="
./scripts/create-disk.sh --force

echo "== [2/6] Booting VM =="
./scripts/boot-vm.sh

echo "== [3/6] Provisioning (waits for SSH + cloud-init internally) =="
./scripts/provision.sh

echo "== [4/6] Verifying all flags end-to-end =="
./scripts/verify.sh

echo "== [5/6] Exporting standalone qcow2 =="
./scripts/export-vm.sh

echo "== [6/6] Building the OVA =="
./scripts/export-ova.sh

echo
echo "Build complete: dist/*.ova"
