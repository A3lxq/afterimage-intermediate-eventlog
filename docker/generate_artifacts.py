#!/usr/bin/env python3
"""
Generates security.evtx -- a real, spec-valid Windows XML Event Log
(EVTX) file, built byte-for-byte by evtx_writer.py (see that module's
own docstring for exactly what it implements and what it simplifies)
-- for afterimage-intermediate-eventlog.

The log tells one incident end to end: a brute-force attack against a
service account from an external IP, a successful logon, privilege
use, reconnaissance, lateral movement to a second host, a persistence
mechanism, and an attempted cover-up -- the exact sequence a real
Windows Security-log-based incident reconstruction looks like.

Ten genuine forensic artifacts, matching the 10 scoring flags (each
one sits inside one specific, identifiable event -- not scattered
randomly):
  1  the FIRST failed-logon (4625) event in the brute-force burst.
  2  a monitoring-tool event fired once the brute-force threshold is
     exceeded (a non-Security-log provider, "Latchkey-AccountMonitor").
  3  the successful logon (4624) for the account the brute force
     actually compromised.
  4  the "special privileges assigned" (4672) event right after it.
  5  a process-creation event (4688) showing attacker recon commands.
  6  a SECOND host's successful logon (4624, Type 3/network) using
     the same compromised account -- the lateral-movement step.
  7  a new-service-installed event (4697) on that second host --
     persistence.
  8  a second "special privileges assigned" (4672) event, also on the
     second host.
  9  an audit-log-cleared event (1102) -- the attacker's cover-up
     attempt.
 10  the single chronologically LAST event in the whole log.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))
from generate_flags import flag_for  # noqa: E402
from evtx_writer import build_evtx, parent_element, text_element  # noqa: E402

DC01 = "LATCHKEY-DC01"
FILESERVER01 = "LATCHKEY-FS01"
ATTACKER_IP = "203.0.113.45"
SVC_ACCOUNT = "svc-backup"


def security_event(event_id, computer, fields, provider="Microsoft-Windows-Security-Auditing", channel="Security"):
    def build(ctx):
        def sysblock(c):
            text_element(c, "Provider", provider)
            text_element(c, "EventID", str(event_id))
            text_element(c, "Channel", channel)
            text_element(c, "Computer", computer)

        def datablock(c):
            for name, value in fields.items():
                text_element(c, name, str(value))

        parent_element(ctx, "System", sysblock)
        parent_element(ctx, "EventData", datablock)

    def event(ctx):
        parent_element(ctx, "Event", build)

    return event


def build(secret: str, out_dir: str):
    os.makedirs(out_dir, exist_ok=True)
    t = 1766268000.0  # fixed, deterministic base time
    events = []

    def add(event_id, computer, fields, provider="Microsoft-Windows-Security-Auditing",
             channel="Security", dt=30):
        nonlocal t
        t += dt
        events.append((t, security_event(event_id, computer, fields, provider, channel)))

    # Decoys: an ordinary morning of legitimate logons.
    for user, ip in [("jdoe", "10.10.0.21"), ("asmith", "10.10.0.34"), ("mchen", "10.10.0.55")]:
        add(4624, DC01, {"TargetUserName": user, "IpAddress": ip, "LogonType": 2})

    # Brute-force burst: 8 failed attempts against svc-backup from an
    # external IP, a few seconds apart.
    f1 = flag_for(secret, 1)
    for i in range(8):
        fields = {"TargetUserName": SVC_ACCOUNT, "IpAddress": ATTACKER_IP, "LogonType": 3,
                  "FailureReason": "Unknown user name or bad password"}
        if i == 0:
            fields["CaseNote"] = f1
        add(4625, DC01, fields, dt=4)

    # Flag 2: a monitoring-tool event fired once the threshold is exceeded.
    f2 = flag_for(secret, 2)
    add(9001, DC01,
        {"Message": f"Brute-force threshold exceeded for {SVC_ACCOUNT} from {ATTACKER_IP}",
         "CaseNote": f2},
        provider="Latchkey-AccountMonitor", channel="Application", dt=2)

    # Flag 3: the successful logon -- svc-backup is the compromised account.
    f3 = flag_for(secret, 3)
    add(4624, DC01, {"TargetUserName": SVC_ACCOUNT, "IpAddress": ATTACKER_IP, "LogonType": 3,
                     "CaseNote": f3}, dt=6)

    # Flag 4: special privileges assigned right after.
    f4 = flag_for(secret, 4)
    add(4672, DC01, {"TargetUserName": SVC_ACCOUNT, "PrivilegeList": "SeDebugPrivilege",
                     "CaseNote": f4}, dt=3)

    # Flag 5: recon process creation.
    f5 = flag_for(secret, 5)
    add(4688, DC01, {"TargetUserName": SVC_ACCOUNT, "NewProcessName": "C:\\Windows\\System32\\whoami.exe",
                     "CommandLine": "whoami /all", "CaseNote": f5}, dt=12)
    add(4688, DC01, {"TargetUserName": SVC_ACCOUNT, "NewProcessName": "C:\\Windows\\System32\\net.exe",
                     "CommandLine": "net user /domain"}, dt=4)

    # Flag 6: lateral movement -- same account, second host, dt small
    # (pivot happened quickly).
    f6 = flag_for(secret, 6)
    add(4624, FILESERVER01, {"TargetUserName": SVC_ACCOUNT, "IpAddress": "10.10.0.5",
                             "LogonType": 3, "CaseNote": f6}, dt=40)

    # Decoy: an ordinary logon on the second host, to keep it from
    # being trivially "the only event on FILESERVER01".
    add(4624, FILESERVER01, {"TargetUserName": "asmith", "IpAddress": "10.10.0.34", "LogonType": 2}, dt=20)

    # Flag 7: persistence via a new service.
    f7 = flag_for(secret, 7)
    add(4697, FILESERVER01, {"ServiceName": "WinUpdateHelperSvc",
                             "ServiceFileName": "C:\\ProgramData\\svchelper.exe",
                             "CaseNote": f7}, dt=15)

    # Flag 8: special privileges, second host.
    f8 = flag_for(secret, 8)
    add(4672, FILESERVER01, {"TargetUserName": SVC_ACCOUNT, "PrivilegeList": "SeDebugPrivilege",
                             "CaseNote": f8}, dt=5)

    # Decoy: a bit more ordinary traffic before the cover-up.
    add(4624, DC01, {"TargetUserName": "mchen", "IpAddress": "10.10.0.55", "LogonType": 2}, dt=300)

    # Flag 9: the cover-up attempt -- audit log cleared.
    f9 = flag_for(secret, 9)
    add(1102, DC01, {"SubjectUserName": SVC_ACCOUNT, "CaseNote": f9},
        provider="Microsoft-Windows-Eventlog", channel="Security", dt=20)

    # Flag 10: the single chronologically LAST event in the whole log.
    f10 = flag_for(secret, 10)
    add(4634, DC01, {"TargetUserName": SVC_ACCOUNT, "CaseNote": f10}, dt=10)

    data = build_evtx(events, first_record_num=1)
    path = os.path.join(out_dir, "security.evtx")
    with open(path, "wb") as fh:
        fh.write(data)
    return path


if __name__ == "__main__":
    secret = os.environ.get("CTF_SECRET")
    if not secret:
        print("CTF_SECRET not set", file=sys.stderr)
        sys.exit(1)
    out_dir = sys.argv[1] if len(sys.argv) > 1 else "."
    path = build(secret, out_dir)
    print(f"Wrote {path} ({os.path.getsize(path)} bytes)")
