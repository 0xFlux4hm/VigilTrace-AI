#!/usr/bin/env python3
"""gmail_connect.py — connect a Gmail identity in one command (human-assisted
consent; everything else automatic, tokens stored encrypted).

Easiest: point it at the client_secret_*.json you downloaded from Google Cloud
Console (it contains both the client id and the secret — no copy-paste):

    python3 scripts/gmail_connect.py --label main \
        --secrets-json /path/to/client_secret_XXXX.apps.googleusercontent.com.json

Or paste the values directly:

    python3 scripts/gmail_connect.py --label researcher-a \
        --client-id 1234-abc.apps.googleusercontent.com \
        --client-secret GOCSPX-...

One-time prerequisites (Google Cloud Console, https://console.cloud.google.com):
  1. Create/select a project -> APIs & Services -> Library -> enable "Gmail API".
  2. OAuth consent screen: type External; add the Gmail address under "Test users"
     (a test-mode app only issues grants to declared test users).
  3. Credentials -> Create credentials -> OAuth client ID -> Web application ->
     Authorized redirect URI: http://127.0.0.1:8989/   (must match --redirect-uri).

Then run this script: it prints the consent URL, starts the loopback receiver,
you complete the consent screen in a browser (sign in as the Gmail account you
want connected), Google redirects to the loopback port, the code is exchanged,
the grant validated with a real profile() call, and the tokens stored ENCRYPTED
in <engagement-dir>/identity_store.json (AES-256-GCM). The client secret lives
only in that vault afterwards; nothing secret is printed.

Why the loopback dance: Google deprecated the out-of-band redirect (urn:ietf:wg:
oauth:2.0:oob) for new OAuth clients — a loopback redirect is now the required
human-consent path. Refresh tokens come from access_type=offline.
"""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from aobh.identity.gmail_client import (DEFAULT_REDIRECT_URI, GmailOAuthClient,
                                        LoopbackCodeReceiver, load_client_secrets)
from aobh.identity.mailbox_manager import MailboxManager


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Connect a Gmail identity via the official OAuth 2.0 loopback flow.")
    ap.add_argument("--label", required=True,
                    help="local identity label, e.g. researcher-a")
    ap.add_argument("--secrets-json", default="",
                    help="path to the client_secret_*.json downloaded from Google Cloud "
                         "Console (replaces --client-id/--client-secret)")
    ap.add_argument("--client-id", default="",
                    help="Google Cloud OAuth client id (...apps.googleusercontent.com)")
    ap.add_argument("--client-secret", default="",
                    help="Google Cloud OAuth client secret (stored encrypted, never printed)")
    ap.add_argument("--redirect-uri", default=DEFAULT_REDIRECT_URI,
                    help="must match an Authorized redirect URI on the OAuth client")
    ap.add_argument("--engagement-dir", default="engagement",
                    help="where identity_store.json lives (default ./engagement)")
    ap.add_argument("--timeout", type=int, default=300,
                    help="seconds to wait for the consent redirect (default 300)")
    args = ap.parse_args()

    if args.secrets_json:
        try:
            args.client_id, args.client_secret = load_client_secrets(args.secrets_json)
        except Exception as e:
            print(f"FAILED: {getattr(e, 'error', e)}", file=sys.stderr)
            if getattr(e, "hint", ""):
                print(f"hint: {e.hint}", file=sys.stderr)
            return 1
    if not (args.client_id and args.client_secret):
        ap.error("give --secrets-json <client_secret_*.json> (easiest) "
                 "or both --client-id and --client-secret")
        return 1

    mgr = MailboxManager(args.engagement_dir)
    oauth = GmailOAuthClient(args.client_id, args.client_secret,
                             redirect_uri=args.redirect_uri)
    receiver = LoopbackCodeReceiver.from_redirect_uri(args.redirect_uri).start()
    try:
        print("1) open this URL in a browser and complete the consent screen:\n")
        print(f"   {oauth.auth_url(state=f'vt-{args.label}')}\n")
        print(f"2) waiting for Google's redirect on {receiver.redirect_uri} "
              f"(timeout {args.timeout}s) ...")
        code = receiver.wait(timeout=args.timeout)
        print("3) authorization code received — exchanging and validating the grant ...")
        rec = mgr.connect(args.label, args.client_id, args.client_secret,
                          auth_code=code, redirect_uri=args.redirect_uri)
    except KeyboardInterrupt:
        receiver.stop()
        print("\naborted", file=sys.stderr)
        return 1
    except Exception as e:                              # MailboxError etc.
        print(f"\nFAILED: {getattr(e, 'error', e)}", file=sys.stderr)
        if getattr(e, "hint", ""):
            print(f"hint: {e.hint}", file=sys.stderr)
        return 1
    print(f"   connected: {rec['email']}  (label '{rec['gmail_label']}', "
          "tokens encrypted in identity_store.json)")
    print("4) verify anytime:  dispatch('identity_mailbox_list', {'health': True})")
    print("   use in a mission:   dispatch('identity_account_request', "
          "{'platform': ..., 'mission_id': ..., 'gmail_label': "
          f"'{rec['gmail_label']}'}})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
