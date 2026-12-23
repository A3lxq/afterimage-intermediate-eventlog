#!/usr/bin/env bash
# provision.sh — runs ON THE HOST. Copies remote-provision.sh (plus
# the artifact generator + flag module it needs) into the VM and runs
# it there.
set -euo pipefail
cd "$(dirname "$0")/.."

KEY="keys/ctfbuilder_ed25519"
PORT=2272
HOST="ctfbuilder@127.0.0.1"
SSH_OPTS=(-i "$KEY" -p "$PORT" -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10)

echo "== Waiting for SSH =="
for i in $(seq 1 60); do
  if ssh "${SSH_OPTS[@]}" "$HOST" 'echo ok' >/dev/null 2>&1; then
    echo "SSH is up."
    break
  fi
  sleep 5
  [ "$i" -eq 60 ] && { echo "VM never came up over SSH after 5 minutes." >&2; exit 1; }
done

echo "== Waiting for cloud-init to fully finish =="
ssh "${SSH_OPTS[@]}" "$HOST" 'sudo cloud-init status --wait' || {
  rc=$?
  if [ "$rc" -ne 2 ]; then
    echo "cloud-init status --wait failed with unexpected exit code $rc" >&2
    exit 1
  fi
  echo "cloud-init reported degraded-done (exit 2) -- continuing."
}

RELEASE_SECRET=$(cat ../organizer/release-secret.txt)

echo "== Copying provisioning files =="
scp -i "$KEY" -P "$PORT" -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/dev/null \
  scripts/remote-provision.sh scripts/verify_artifacts.py \
  ../docker/generate_artifacts.py \
  ../docker/evtx_writer.py \
  ../docker/generate_flags.py \
  ../docker/templates/index.html \
  "$HOST:/tmp/"

echo "== Running remote-provision.sh =="
ssh "${SSH_OPTS[@]}" "$HOST" "RELEASE_SECRET='$RELEASE_SECRET' bash /tmp/remote-provision.sh"

echo "Done. Next: ./scripts/verify.sh"
