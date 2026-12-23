#!/usr/bin/env bash
# remote-provision.sh — runs INSIDE the guest (invoked by provision.sh
# over SSH as ctfbuilder, with sudo). Native build: the same
# generate_artifacts.py this box's Docker build uses, run directly on
# the guest, serving the resulting security.evtx via a plain nginx
# static site. No live target anywhere in this box.
#
# Flags are STATIC (release-secret-derived), same convention as every
# other Afterimage/Fathomline VM.
set -euo pipefail

: "${RELEASE_SECRET:?RELEASE_SECRET must be passed in (never hardcode it here -- this script is public)}"
export CTF_SECRET="$RELEASE_SECRET"

echo "== Generating the forensic artifact =="
sudo mkdir -p /srv/afterimage
sudo CTF_SECRET="$CTF_SECRET" python3 /tmp/generate_artifacts.py /srv/afterimage
sudo chmod -R a+rX /srv/afterimage
ls -la /srv/afterimage

echo "== Wiring up the static artifact-download site (nginx) =="
sudo mkdir -p /var/www/html/artifacts
sudo cp /srv/afterimage/security.evtx /var/www/html/artifacts/
sudo cp /tmp/index.html /var/www/html/index.html
sudo chmod -R a+rX /var/www/html
sudo systemctl enable nginx >/dev/null 2>&1 || true
sudo systemctl restart nginx

echo "Done."
