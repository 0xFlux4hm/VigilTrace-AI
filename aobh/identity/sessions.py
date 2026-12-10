#!/usr/bin/env python3
"""sessions.py — Session Manager for identity accounts.

An identity account's "session" is whatever the platform issued at
registration/verification time (session cookies / bearer token captured by the
ATAP bridge flow) plus, for Gmail itself, the OAuth refresh grant (managed by
MailboxManager.health). This manager:

  * records session references captured at login/verify (into the encrypted
    registry record),
  * checks liveness with ONE cheap scoped authenticated GET through the bridge,
  * classifies: healthy | EXPIRED (401/403 -> status EXPIRED) |
    REAUTH_REQUIRED (the Gmail grant died -> MailboxManager.health),
  * never retries a dead session more than once (lockout law, same as ATAP).

One re-login/re-auth attempt per check, then an honest state.
"""
from __future__ import annotations

import time


class SessionError(Exception):
    def __init__(self, error: str, hint: str = ""):
        super().__init__(error)
        self.error, self.hint = error, hint


class SessionManager:
    def __init__(self, store, mailboxes, bridge):
        self.store = store          # IdentityAccountStore
        self.mailboxes = mailboxes  # MailboxManager
        self.bridge = bridge        # aobh.atap.manager.BridgeClient (scoped sends)

    def record(self, account_id: str, session_cookies: str = "",
               session_token: str = "") -> dict:
        refs = {}
        if session_cookies:
            refs["session_cookies"] = session_cookies
        if session_token:
            refs["session_token"] = session_token
        a = self.store.update(account_id, event="session-recorded", session_refs=refs)
        return {"account_id": account_id, "recorded": sorted(refs.keys()),
                "note": "session material stored encrypted; tool output stays redacted"}

    def check(self, account_id: str, check_endpoint: str = "",
              auto_recover: bool = True) -> dict:
        a = self.store.get(account_id)
        platform = str(a.get("platform", "")).rstrip("/")
        url = check_endpoint or f"{platform}/" if platform else ""
        if not url:
            raise SessionError("no check endpoint", "platform unknown — pass check_endpoint.")
        refs = a.get("session_refs") or {}
        hdrs = []
        if refs.get("session_cookies"):
            hdrs.append({"name": "Cookie", "value": refs["session_cookies"]})
        if refs.get("session_token"):
            hdrs.append({"name": "Authorization", "value": f"Bearer {refs['session_token']}"})
        if not hdrs:
            self.store.set_status(account_id, "EXPIRED", "no session refs recorded")
            return {"account_id": account_id, "healthy": False, "state": "EXPIRED",
                    "reason": "no session material recorded",
                    "next": "identity_account_request can re-provision if the policy allows"}
        try:
            resp = self.bridge.request("GET", url, headers=hdrs, note=f"identity session check {account_id}")
        except Exception as e:
            return {"account_id": account_id, "healthy": None, "state": "ERROR",
                    "reason": f"bridge/transport failure: {type(e).__name__}"[:200]}
        status = resp.get("status")
        if status in (401, 403):
            if auto_recover and refs.get("session_token") is None and a.get("gmail_label"):
                gh = self.mailboxes.health(a["gmail_label"])
                if gh.get("status") == "REAUTH_REQUIRED":
                    self.store.set_status(account_id, "REAUTH_REQUIRED",
                                          f"gmail grant expired: {gh.get('detail', '')[:150]}")
                    return {"account_id": account_id, "healthy": False,
                            "state": "REAUTH_REQUIRED",
                            "next": "reconnect the mailbox, then re-verify"}
            self.store.set_status(account_id, "EXPIRED", f"session check HTTP {status}")
            return {"account_id": account_id, "healthy": False, "state": "EXPIRED",
                    "status_code": status,
                    "next": "re-verify the account or re-provision (one attempt max — no lockout games)"}
        healthy = bool(status and 200 <= status < 400)
        if healthy and a.get("status") in ("EXPIRED", "REAUTH_REQUIRED"):
            self.store.set_status(account_id, "ACTIVE", "session recovered")
        self.store.update(account_id, event="session-check",
                          last_health=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()) + f" HTTP {status}")
        return {"account_id": account_id, "healthy": healthy, "state": "ACTIVE" if healthy else "UNVERIFIED",
                "status_code": status}
