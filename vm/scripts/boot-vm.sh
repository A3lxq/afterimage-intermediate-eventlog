#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

DISK="$(pwd)/disks/afterimage-intermediate-eventlog.qcow2"
SEED="$(pwd)/seed/seed.img"
PIDFILE="$(pwd)/disks/vm.pid"
MONITOR="$(pwd)/disks/monitor.sock"
LOG="$(pwd)/logs/vm-console.log"
SSH_PORT=2272
HTTP_PORT=8272
export DISK SEED PIDFILE MONITOR LOG SSH_PORT HTTP_PORT

if [ ! -f "$DISK" ] || [ ! -f "$SEED" ]; then
  echo "Missing $DISK or $SEED. Run ./scripts/create-disk.sh first." >&2
  exit 1
fi

if [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; then
  echo "VM already running (pid $(cat "$PIDFILE"))." >&2
  exit 1
fi

mkdir -p logs

ACCEL="tcg"
if sg kvm -c 'test -r /dev/kvm -a -w /dev/kvm' 2>/dev/null; then
  ACCEL="kvm"
fi
export ACCEL
echo "Using acceleration: $ACCEL"

run_qemu() {
qemu-system-x86_64 \
  -name afterimage-intermediate-eventlog \
  -machine type=q35,accel=$ACCEL \
  -cpu max \
  -m 1536 \
  -smp 2 \
  -drive file="$DISK",if=virtio,format=qcow2,discard=unmap,detect-zeroes=unmap \
  -drive file="$SEED",if=virtio,format=raw \
  -netdev user,id=net0,hostfwd=tcp:127.0.0.1:$SSH_PORT-:22,hostfwd=tcp:127.0.0.1:$HTTP_PORT-:80 \
  -device virtio-net-pci,netdev=net0 \
  -display none \
  -serial file:"$LOG" \
  -monitor unix:"$MONITOR",server,nowait \
  -pidfile "$PIDFILE" \
  -daemonize
}

if [ "$ACCEL" = "kvm" ]; then
  sg kvm -c "$(declare -f run_qemu); run_qemu"
else
  run_qemu
fi

echo "VM starting (pid $(cat "$PIDFILE"))."
echo "SSH (build only): ssh -i keys/ctfbuilder_ed25519 -p $SSH_PORT ctfbuilder@127.0.0.1"
echo "Artifact web app: http://127.0.0.1:$HTTP_PORT/"
echo "Stop with: ./scripts/stop-vm.sh"
