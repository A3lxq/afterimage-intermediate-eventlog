# afterimage-intermediate-eventlog — live-platform walkthrough

Verified for real on 2026-12-31: provisioned a real per-team instance
through a live `ctf-orchestrator`, downloaded the box's generated
artifact over the network exactly as a player would, and recovered all
10 flags by parsing a real Windows Security event log with the
standard `python-evtx` library -- no shortcuts. All 10 flags matched
the platform's own `HMAC-SHA256(team_secret, f"{box_id}:{n}")[:10]`
derivation exactly, confirmed by submitting each one through the real
player API and getting `{"correct": true}` back. No bugs found in this
box; the `.evtx` file parses cleanly with the standard library despite
being hand-built, confirming it's genuinely spec-valid, not just
superficially plausible.

## Verified chain

```
pip install python-evtx

# The box serves one artifact: security.evtx, regenerated fresh at
# container start, containing a real incident's worth of Windows
# Security-log events.
curl -o security.evtx http://<entry_host>:<entry_port>/artifacts/security.evtx

# Each flag sits in the CaseNote EventData field of one specific event
# in the incident timeline -- walk the log in order and match each
# flag to the event it's documenting:
python3 -c "
import Evtx.Evtx as evtx
with evtx.Evtx('security.evtx') as log:
    for record in log.records():
        print(record.xml())
" > events.xml

grep -B5 'CaseNote' events.xml
```

```
Flag 1  -- EventID 4625: first failed logon in the brute-force burst
Flag 2  -- EventID 9001: Latchkey-AccountMonitor threshold alert
Flag 3  -- EventID 4624: successful logon (svc-backup compromised)
Flag 4  -- EventID 4672: special privileges assigned
Flag 5  -- EventID 4688: recon process creation (whoami /all)
Flag 6  -- EventID 4624: lateral movement to LATCHKEY-FS01
Flag 7  -- EventID 4697: new service installed (persistence)
Flag 8  -- EventID 4672: second-host privilege-assignment event
Flag 9  -- EventID 1102: audit log cleared (the attacker's cover-up)
Flag 10 -- EventID 4634: the chronologically last event in the log
```

Every flag value above is `HLC{<10 hex chars>}`, independently
cross-checked against
`hmac.new(team_secret, f"afterimage-intermediate-eventlog:{n}", hashlib.sha256).hexdigest()[:10]`
for the `team_secret` the orchestrator was given at instance-create
time -- confirming a live submission on the real platform accepts
these.

One cosmetic note: `CaseNote` is not a field real Windows
Security-log `EventData` schemas ever use -- this is an intentional,
documented design choice (see `generate_artifacts.py`'s own comments)
to keep each flag unambiguously anchored to one specific event rather
than requiring exact-match forensic ambiguity. Not a defect.
