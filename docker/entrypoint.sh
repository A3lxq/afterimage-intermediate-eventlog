#!/bin/bash
set -e

: "${CTF_SECRET:?CTF_SECRET must be set}"
export CTF_SECRET

echo "[*] Generating this deployment's Windows Event Log artifact (security.evtx)..."
mkdir -p /opt/app/static/artifacts
python3 /opt/app/generate_artifacts.py /opt/app/static/artifacts
chmod -R a+rX /opt/app/static/artifacts

echo "[*] afterimage-intermediate-eventlog ready -- serving artifacts on :5000."
exec python3 /opt/app/app.py
