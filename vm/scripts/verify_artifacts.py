#!/usr/bin/env python3
"""
Shared forensic-extraction core for afterimage-intermediate-eventlog.

Independently re-parses security.evtx using `python-evtx`
(https://github.com/williballenthin/python-evtx) -- a real,
independent, third-party EVTX reader -- rendering every record to
full XML and scanning it for a flag, exactly the way a real analyst
using python-evtx, EvtxECmd, or Get-WinEvent would read the log.
Never imports or calls anything from generate_artifacts.py /
evtx_writer.py (the generator).

Requires: pip install python-evtx

Usage: python3 verify_artifacts.py <path-to-security.evtx>
Prints a JSON object {"1": "<flag>", ..., "10": "<flag>"} to stdout,
keyed by the order flags are discovered (chronological record order
in this box, which happens to match the flag numbering -- see
generate_artifacts.py's own docstring for which event carries which
flag number).
"""
import json
import os
import re
import sys

import Evtx.Evtx as evtx
import Evtx.Views as e_views

FLAG_RE = re.compile(r"(" + re.escape(os.environ.get("FLAG_PREFIX", "HLC")) + r"\{[0-9a-f]{10}\})")


def main():
    path = sys.argv[1]
    found = []
    with evtx.Evtx(path) as log:
        for record in log.records():
            xml = e_views.evtx_record_xml_view(record)
            m = FLAG_RE.search(xml)
            if m:
                found.append(m.group(1))

    results = {str(i + 1): flag for i, flag in enumerate(found)}
    print(json.dumps(results))


if __name__ == "__main__":
    main()
