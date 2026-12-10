#!/usr/bin/env python3
"""mailbox_check.py — one-command health check for connected Gmail identities.

    python3 scripts/mailbox_check.py            # or: python (Windows)
    python3 scripts/mailbox_check.py engagement # custom store directory

Prints one line per mailbox: label, email, status.
  OK              the grant works — you're connected
  REAUTH_REQUIRED Google expired/revoked the grant — re-run scripts/gmail_connect.py
  ERROR           something else failed — run scripts/gmail_connect.py again

Run it from the folder that contains the unzipped `aobh/` project.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from aobh.identity.mailbox_manager import MailboxManager


def main() -> int:
    d = sys.argv[1] if len(sys.argv) > 1 else "engagement"
    mgr = MailboxManager(d)
    data = mgr.list()
    rows = data["mailboxes"]
    if not rows:
        print("no mailboxes connected yet - run:")
        print("  python scripts/gmail_connect.py --label main --secrets-json")
        print("      /path/to/client_secret_XXXX.apps.googleusercontent.com.json")
        return 0
    print(f"{len(rows)} mailbox(es) in {d}/identity_store.json:")
    for r in rows:
        print(f"  [{r['status']:<15}] {r['gmail_label']:<14} {r['email']} "
              f"(connected {r.get('connected_at', '?')})")
    for r in rows:
        if r["status"] == "OK":
            h = mgr.health(r["gmail_label"])          # live probe = real profile() call
            print(f"  live check {r['gmail_label']}: {h.get('status', 'ERROR')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
