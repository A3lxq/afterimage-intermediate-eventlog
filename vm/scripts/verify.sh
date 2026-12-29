#!/usr/bin/env bash
# verify.sh — proves all 10 flags are genuinely recoverable from the
# shipped security.evtx via a REAL, independent EVTX parser
# (python-evtx). Downloads the artifact exactly as a player would
# (over HTTP), then runs the extraction INSIDE the guest against that
# downloaded copy, then compares against the expected HMAC-derived
# flag values.
set -euo pipefail
cd "$(dirname "$0")/.."

KEY="keys/ctfbuilder_ed25519"
PORT=2272
HOST="ctfbuilder@127.0.0.1"
SSH_OPTS=(-i "$KEY" -p "$PORT" -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10)
RELEASE_SECRET=$(cat ../organizer/release-secret.txt)
FLAG_PREFIX="${FLAG_PREFIX:-HLC}"

SSH() { ssh "${SSH_OPTS[@]}" "$HOST" "$@"; }

echo "== Confirming the artifact web app is actually serving the file =="
HTTP_PORT=8272
curl -fsS "http://127.0.0.1:${HTTP_PORT}/artifacts/security.evtx" -o /tmp/ai-eventlog-verify.evtx
echo "Downloaded $(wc -c < /tmp/ai-eventlog-verify.evtx) bytes."

echo "== Installing python-evtx on the guest (independent, real, third-party EVTX parser) =="
SSH "pip3 install --quiet --break-system-packages python-evtx" || SSH "pip3 install --quiet python-evtx"

echo "== Running the real EVTX extraction, on the guest, against the downloaded copy =="
scp -i "$KEY" -P "$PORT" -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/dev/null \
  /tmp/ai-eventlog-verify.evtx "$HOST:/tmp/"
RESULT_JSON=$(SSH "FLAG_PREFIX=$FLAG_PREFIX python3 /tmp/verify_artifacts.py /tmp/ai-eventlog-verify.evtx")
echo "Extracted: $RESULT_JSON"

echo "== Checking every extracted flag against the HMAC-derived expected value =="
python3 - "$RELEASE_SECRET" "$RESULT_JSON" "$FLAG_PREFIX" <<'PYEOF'
import hmac, hashlib, json, sys

secret = sys.argv[1]
results = json.loads(sys.argv[2])
flag_prefix = sys.argv[3]

def flag_for(n):
    d = hmac.new(secret.encode(), f"afterimage-intermediate-eventlog:{n}".encode(), hashlib.sha256).hexdigest()
    return f"{flag_prefix}{{{d[:10]}}}"

ok = True
for n in range(1, 11):
    got = results.get(str(n))
    want = flag_for(n)
    if got == want:
        print(f"flag {n}: OK ({got})")
    else:
        print(f"flag {n}: MISMATCH got={got!r} want={want!r}", file=sys.stderr)
        ok = False

if not ok:
    sys.exit(1)
print()
print("All 10 flags verified end-to-end.")
PYEOF
