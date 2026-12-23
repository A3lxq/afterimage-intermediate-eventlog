# Afterimage -- Event Horizon

![banner](banner.jpeg)

**Difficulty: Intermediate tier.** The third of eight tiers in
**Afterimage**, a digital-forensics-and-incident-response game --
following Latchkey Forensics' consultants through one case file per
tier. Each box hands you artifacts to analyse, never a service to
break into.

**This box is forensics only -- there is no live target.** Download
`security.evtx`, a real, valid Windows Security event log export, and
reconstruct the full incident purely by analysing it: a brute-force
attack, the account it actually compromised, privilege use,
reconnaissance commands, lateral movement to a second host, a
persistence mechanism, and the attacker's own attempted cover-up.

> See [`STORY.md`](STORY.md) for the case file.

## The flag chain

All 10 flags are genuinely recoverable from the one shipped artifact
-- no decoys, nothing shaped like a flag is fake. Each sits inside one
specific, identifiable event:

1. **First failed logon.** The earliest Event ID 4625 in the
   brute-force burst against the targeted account.
2. **Threshold alert.** A monitoring-tool event (a different
   provider than the Security log itself) fired once the brute-force
   attempt count crosses a threshold.
3. **The compromised account.** The successful Event ID 4624 that
   ends the brute-force burst -- this is the account that actually
   got popped.
4. **Privilege use.** The Event ID 4672 ("special privileges
   assigned") immediately following that successful logon.
5. **Reconnaissance.** An Event ID 4688 (process creation) showing an
   attacker-run recon command.
6. **Lateral movement.** A second host's own Event ID 4624 using the
   *same* compromised account -- the pivot.
7. **Persistence.** An Event ID 4697 (new service installed) on that
   second host.
8. **Privilege use, second host.** Another Event ID 4672 there.
9. **Cover-up.** Event ID 1102 -- "The audit log was cleared."
10. **Last event.** The single chronologically final event in the
    whole log.

## Running it

This box is built and provisioned per-team by
[ctf-orchestrator](https://github.com/A3lxq/CTF-orchestrator) (Docker
or Kubernetes backend) -- this repo holds the box's own source, which
the orchestrator pulls in as a git submodule under its own
`boxes-src/afterimage-intermediate-eventlog/`.

To build and run it standalone for testing:
```bash
cd docker
docker build -t ctf-boxes/afterimage-intermediate-eventlog:latest -f Dockerfile ..
docker run -d -e CTF_SECRET=<any-string> -p 5000:5000 \
    ctf-boxes/afterimage-intermediate-eventlog:latest
```

Then just download and analyse (`python-evtx`, EvtxECmd, or
Get-WinEvent on a real Windows box all work):
```bash
curl -O http://<host>:5000/artifacts/security.evtx
pip install python-evtx
python3 -c "
import Evtx.Evtx as evtx, Evtx.Views as views
with evtx.Evtx('security.evtx') as log:
    for r in log.records():
        print(views.evtx_record_xml_view(r))
"
```

## A note on how this file was built

`security.evtx` is produced by a from-scratch EVTX writer
(`docker/evtx_writer.py`) written for this box, since no maintained
Python library can *write* this format (only read it). Every build of
this box round-trips its own output through `python-evtx` -- the same
independent, real, third-party reader a player would use -- to confirm
the file is genuinely valid, spec-correct EVTX before it's ever
shipped. See that module's own docstring for the handful of
deliberate, documented simplifications (no cross-record template
caching, no element attributes) that don't change what a reader sees
structurally.

## Flag format

`HLC{xxxxxxxxxx}` -- submit exactly as found.

## Rules

- No decoy flags: everything matching the flag format is real and counts.
- There is no live target in this box. Nothing here needs to be scanned,
  logged into, or attacked -- analyse `security.evtx`.

## More

- [`STORY.md`](STORY.md) -- the in-universe case file
- [`vm/README.md`](vm/README.md) -- native VM/OVA build details
