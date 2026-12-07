#!/usr/bin/env python3
"""Set up the LIVE-TARGET engagement for scanme.nmap.org.

Authorization basis (real, verifiable): https://nmap.org/scanme/ — nmap.org
publishes scanme.nmap.org explicitly for users to scan ("Go ahead and
ScanMe!"). Low-intensity HTTP probing against that one host is the intended
use. Nothing else is in scope.

Creates engagement/scanme_live/ with:
  * scanme_scope.txt   — the scope document the unattended freshness gate checks
  * scope.json         — the machine-readable ScopeRegistry (fail-closed guard)
  * a queued campaign  — via aobh.daemon.add_target (same API the dashboard uses)

Run after this script:
  ATAP_ALLOW_DIRECT=1 AOBH_CYCLE_RUNNER=zai \
      python -m aobh.daemon --once --engagement engagement/scanme_live
"""
from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from aobh.daemon import daemon  # noqa: E402

ENG = REPO / "engagement" / "scanme_live"
SCOPE_FILE = ENG / "scanme_scope.txt"

AUTH_REF = (
    "nmap.org/scanme published blanket scan authorization (https://nmap.org/scanme/, "
    "'Go ahead and ScanMe!') — operator-approved live sandbox run 2026-12-07, "
    "low-intensity HTTP only, single host, no port scanning beyond 80/tcp http"
)

SCOPE_DOC = f"""# Live-target scope — authorized sandbox run, 2026-12-07
# Target: scanme.nmap.org — the host nmap.org publishes explicitly for users
# to scan (https://nmap.org/scanme/, "Go ahead and ScanMe!").
# Authorization reference: {AUTH_REF}
# HTTP (80/tcp) probing of the single host scanme.nmap.org only.
# Port 443 is closed to this network path; no other ports, no third-party hosts.
in-scope: http://scanme.nmap.org
out-of-scope: everything else
"""


def main() -> None:
    ENG.mkdir(parents=True, exist_ok=True)
    SCOPE_FILE.write_text(SCOPE_DOC, encoding="utf-8")

    registry = ENG / "scope.json"
    if not registry.exists():
        registry.write_text(json.dumps({
            "entries": [{
                "prefix": "http://scanme.nmap.org",
                "added_from": AUTH_REF,
                "enabled": True,
                "added_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            }],
            "exclusions": [],
        }, indent=1) + "\n", encoding="utf-8")

    entry = daemon.add_target(
        ENG,
        target="http://scanme.nmap.org",
        program_url="https://nmap.org/scanme/",
        authorization_reference=AUTH_REF,
        scope_file=str(SCOPE_FILE),
        priority="P1",
        note="first live-target run (sandbox: bridge down, ATAP_ALLOW_DIRECT=1)",
    )
    print(f"queued: {entry['id']} -> {entry['target']}")
    print(f"scope file: {SCOPE_FILE} ({SCOPE_FILE.stat().st_size} bytes)")
    print(f"registry:   {registry}")
    print(json.dumps(json.loads(registry.read_text()), indent=1))


if __name__ == "__main__":
    main()
