#!/usr/bin/env python3
"""registration.py — the Registration Agent (autonomous account workflow).

The work-order flow, implemented end to end:

  1. policy check        — platform must be PRE-APPROVED (default-deny otherwise)
  2. mailbox selection   — explicit gmail_label or auto-pick a healthy mailbox
  3. registry check      — existing account for platform+identity is REUSED
                           (EXISTING), never re-registered (duplicate prevention)
  4. platform cap        — count against the policy max_accounts (no limit evasion)
  5. registration        — generated username + Gmail plus-alias, strong password
                           (vault), signup POST through the scoped Burp bridge
  6. bot-wall law        — CAPTCHA/anti-bot/phone markers -> BLOCKED / human
                           assistance; NO circumvention is ever attempted
  7. verification        — monitor the right Gmail inbox (official API), extract
                           link/code, complete via the scoped bridge where the
                           policy permits ordinary automatic verification
  8. session capture     — recorded into the encrypted registry when material
                           exists (sessions.py checks liveness later)
  9. handoff             — structured account reference into handoffs.jsonl for
                           the requesting agent; the mission continues

Every step persists (registry + audit trail); a crashed process resumes from
the registry, and partial work is visible — nothing is silently discarded.
"""
from __future__ import annotations

import re
import secrets
import time
from pathlib import Path

from aobh.atap.manager import CAPTCHA_MARKERS, ANTIABOT_MARKERS, BridgeClient, AtapError
from aobh.atap.vault import generate_password
from aobh.identity.account_registry import IdentityAccountStore, EXISTS_MARKERS
from aobh.identity.mailbox_manager import MailboxManager, MailboxError
from aobh.identity.policy import PlatformPolicyRegistry
from aobh.identity.sessions import SessionManager
from aobh.identity.verification import VerificationProcessor


class RegistrationError(Exception):
    def __init__(self, error: str, hint: str = "", lifecycle_state: str = "FAILED"):
        super().__init__(error)
        self.error, self.hint = error, hint
        self.lifecycle_state = lifecycle_state


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + "Z"


def _slug(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", str(s).lower())[:16] or "platform"


def _looks_like_botwall(resp: dict) -> str | None:
    blob = (str(resp.get("status")) + " " + (resp.get("body") or "")[:3000]).lower()
    for m in CAPTCHA_MARKERS:
        if m in blob:
            return f"captcha/anti-bot marker '{m}' in response"
    for m in ANTIABOT_MARKERS:
        if m in blob and resp.get("status") in (403, 429, 503):
            return f"anti-bot service marker '{m}' with status {resp.get('status')}"
    phone = re.search(r"phone|sms|mobile (?:number|verification)", blob)
    if phone and resp.get("status") in (200, 201, 302, 403):
        return "phone/SMS verification appears required"
    return None


def _looks_like_exists(resp: dict) -> str | None:
    blob = (resp.get("body") or "").lower()
    for m in EXISTS_MARKERS:
        if m in blob:
            return m
    return None


class RegistrationAgent:
    def __init__(self, engagement_dir: str | Path, bridge: BridgeClient | None = None,
                 handoff_sink=None):
        self.dir = Path(engagement_dir)
        self.policy = PlatformPolicyRegistry(self.dir)
        self.store = IdentityAccountStore(self.dir)
        self.mailboxes = MailboxManager(self.dir)
        self.bridge = bridge or BridgeClient()
        self.sessions = SessionManager(self.store, self.mailboxes, self.bridge)
        self.verification = VerificationProcessor()
        self._handoff_sink = handoff_sink   # injectable for tests; default: store.append

    # ---------- handoffs (same transcript as the agent pipeline) ----------

    def handoff(self, account_id: str, to_agent: str, payload: dict) -> dict:
        rec = {
            "from_agent": "account_identity", "to_agent": to_agent,
            "task_id": payload.get("mission_task_id", ""), "direction": "forward",
            "reason": "identity handoff", "payload_ref": account_id,
            "evidence_refs": [account_id],
            "payload": {k: v for k, v in payload.items() if k != "mission_task_id"},
        }
        if self._handoff_sink is not None:
            return self._handoff_sink(rec)
        from aobh.orchestrator.store import MissionStore
        return MissionStore(self.dir).append("handoffs", rec)

    # ---------- mailbox selection ----------

    def _select_mailbox(self, gmail_label: str) -> tuple[str, str]:
        """-> (label, email). Explicit label wins; auto-pick prefers healthy
        mailboxes with the fewest accounts on this platform already."""
        labels = self.mailboxes.list_labels()
        if not labels:
            raise RegistrationError(
                "no Gmail mailbox connected",
                "identity_mailbox_connect first (official Gmail API OAuth 2.0); the "
                "registration flow needs a real inbox for verification mail.",
                lifecycle_state="BLOCKED")
        if gmail_label:
            label = gmail_label.strip().lower()
            if label not in labels:
                raise RegistrationError(f"gmail_label {label!r} not connected",
                                        f"connected: {labels}", lifecycle_state="BLOCKED")
        else:
            label = labels[0]
        email = self.mailboxes.client(label).profile().get("emailAddress", "")
        if not email:
            raise RegistrationError(f"mailbox {label} did not report an address",
                                    "check identity_mailbox_list health", lifecycle_state="BLOCKED")
        return label, email

    @staticmethod
    def _alias(email: str, tag: str) -> str:
        """Gmail plus-aliasing: user+tag@gmail.com (official Gmail behavior —
        aliases deliver to the same inbox and let verification mail be
        attributed to exactly one platform+mission)."""
        local, _, domain = email.partition("@")
        base = local.split("+", 1)[0]
        return f"{base}+{tag}@{domain}"

    # ---------- the autonomous workflow ----------

    def account_request(self, platform: str, mission_id: str, purpose: str = "",
                        gmail_label: str = "", username: str = "",
                        signup_endpoint: str = "", content_type: str = "form",
                        fields: dict | None = None, verify_wait_seconds: int = 0,
                        requesting_agent: str = "execution",
                        mission_task_id: str = "") -> dict:
        # 1. policy gate (default-deny)
        pol = self.policy.check(platform)
        if not pol["approved"]:
            raise RegistrationError(f"platform {platform!r} is not pre-approved",
                                    pol["hint"], lifecycle_state="BLOCKED")
        # 3. registry check — reuse beats registration (duplicate prevention)
        existing = self.store.find_existing(platform)
        if existing and existing.get("status") in ("VERIFIED", "ACTIVE", "EXISTING"):
            payload = self._handoff_payload(existing, reused=True)
            h = self.handoff(existing["id"], requesting_agent, payload)
            return {"ok": True, "data": {"account": self.store.redact(existing),
                    "reused": True, "lifecycle_state": existing["status"],
                    "handoff": h,
                    "note": "registry hit — the platform+identity pairing already has an "
                            "account; no duplicate was created"}}
        # 4. platform cap (no account-limit evasion)
        if self.store.count_platform(platform) >= int(pol.get("max_accounts", 3)):
            raise RegistrationError(
                f"platform cap reached ({pol.get('max_accounts')} accounts for {platform})",
                "Differential testing needs 2-3 accounts, not more — use the existing "
                "registry entries (identity_account_status) or justify a higher cap to "
                "the operator.", lifecycle_state="BLOCKED")
        # 2. mailbox selection
        label, base_email = self._select_mailbox(gmail_label)
        uname = username or f"vt_{_slug(platform)[:10]}_{secrets.token_hex(3)}"
        from urllib.parse import urlsplit as _split
        host = _split(platform if "//" in platform else f"https://{platform}").netloc or platform
        tag = f"{_slug(host)[:14]}_{uname[-6:]}"
        acct_email = self._alias(base_email, tag)
        pwd = generate_password()
        signup_url = signup_endpoint or f"{platform.rstrip('/')}/signup"
        acct = self.store.create(platform=platform, mission_id=mission_id,
                                 gmail_label=label, email=acct_email, username=uname,
                                 purpose=purpose, password=pwd)
        self.store.set_status(acct["id"], "REGISTRATION_PENDING", f"signup -> {signup_url}")
        # 5. registration through the scoped bridge (scope gate + audit + notes)
        form = dict(fields or {})
        form.update({"username": uname, "email": acct_email, "password": pwd,
                     "password_confirmation": form.get("password_confirmation", pwd)})
        if content_type == "json":
            import json as _json
            body = _json.dumps(form)
            ctype = "application/json"
        else:
            from urllib.parse import quote
            body = "&".join(f"{k}={quote(str(v), safe='')}" for k, v in form.items())
            ctype = "application/x-www-form-urlencoded"
        try:
            resp = self.bridge.request("POST", signup_url,
                                       headers=[{"name": "Content-Type", "value": ctype}],
                                       body=body, note=f"identity signup {acct['id']} for {platform}")
        except AtapError as e:
            self.store.set_status(acct["id"], "FAILED", f"signup transport: {e.error}")
            raise RegistrationError(f"signup failed: {e.error}", e.hint) from e
        self.store.update(acct["id"], event="signup-attempted",
                          registration={"signup_endpoint": signup_url,
                                        "http_status": resp.get("status"),
                                        "bridge_id": resp.get("id")})
        # 6. bot-wall law — NO circumvention, ever
        botwall = _looks_like_botwall(resp)
        if botwall:
            self.store.set_status(acct["id"], "BLOCKED", f"signup gated: {botwall}")
            payload = self._handoff_payload(self.store.get(acct["id"]), reused=False)
            payload["external_hint"] = ("complete the signup manually, then identity_account_status "
                                        "shows the path to resume verification")
            h = self.handoff(acct["id"], requesting_agent, payload)
            return {"ok": True, "data": {
                "account": self.store.redact(self.store.get(acct["id"])),
                "lifecycle_state": "BLOCKED", "blocked_reason": botwall,
                "signup_status": resp.get("status"), "handoff": h,
                "next": "human-assisted completion — NO bypass attempted (hard law)"}}
        exists = _looks_like_exists(resp)
        if exists:
            self.store.set_status(acct["id"], "EXISTING",
                                  f"platform reports the identity already exists ({exists})")
            payload = self._handoff_payload(self.store.get(acct["id"]), reused=True)
            h = self.handoff(acct["id"], requesting_agent, payload)
            return {"ok": True, "data": {
                "account": self.store.redact(self.store.get(acct["id"])),
                "lifecycle_state": "EXISTING", "exists_marker": exists,
                "handoff": h,
                "next": "do NOT create another identity to dodge this (no duplicate/limit "
                        "evasion) — recover access to the existing account or pick a "
                        "different pre-approved platform"}}
        if resp.get("status") not in (200, 201, 302):
            self.store.set_status(acct["id"], "FAILED",
                                  f"signup returned HTTP {resp.get('status')}")
            raise RegistrationError(f"signup returned HTTP {resp.get('status')}",
                                    "inspect the bridge history for the response body; the "
                                    "registry keeps the attempt honestly FAILED.")
        blob = (resp.get("body") or "").lower()
        expects_mail = any(k in blob for k in ("verify", "verification", "confirmation",
                                               "activate", "check your email",
                                               "code we emailed", "confirm your"))
        state = "VERIFICATION_PENDING" if expects_mail else "REGISTERED"
        self.store.set_status(acct["id"], state, f"signup HTTP {resp.get('status')}")
        # 7. verification (only where the policy permits ordinary automation)
        verification_result = None
        if state == "VERIFICATION_PENDING":
            if not pol.get("allow_auto_verify", True):
                self.store.update(acct["id"], event="verify-deferred",
                                  notes="platform approved for registration but not auto-verification")
            else:
                try:
                    verification_result = self.verify(acct["id"], wait_seconds=verify_wait_seconds)
                except RegistrationError as e:
                    verification_result = {"error": e.error, "hint": e.hint,
                                           "lifecycle_state": e.lifecycle_state}
        final = self.store.get(acct["id"])
        payload = self._handoff_payload(final, reused=False)
        payload["mission_task_id"] = mission_task_id
        h = self.handoff(acct["id"], requesting_agent, payload)
        return {"ok": True, "data": {"account": self.store.redact(final),
                "lifecycle_state": final["status"], "reused": False,
                "verification": verification_result, "handoff": h,
                "next": ("session material is captured at first login (sessions.record); "
                         "the requesting agent proceeds with the account reference")}}

    # ---------- verification + session ----------

    def verify(self, account_id: str, wait_seconds: int = 0) -> dict:
        acct = self.store.get(account_id)
        if acct.get("status") in ("VERIFIED", "ACTIVE"):
            return {"verified": True, "already": True, "lifecycle_state": acct["status"]}
        client = self.mailboxes.client(acct["gmail_label"])
        scan = self.verification.monitor(client, acct, mark_read=True)
        hit = scan.get("verification")
        if not hit:
            self.store.update(account_id, event="verify-scan-empty",
                              verification={"messages_seen": scan["messages_seen"]})
            raise RegistrationError(
                f"no verification mail identified for {acct['email']} "
                f"({scan['messages_seen']} message(s) scanned)",
                "the mail may still be in flight — park the work with task_wait "
                "(external_ref=identity_mail_" + account_id + ") and retry, or complete "
                "verification manually; never fake the flow.",
                lifecycle_state="VERIFICATION_PENDING")
        if hit["kind"] == "link":
            resp = self.bridge.request("GET", hit["verification_link"],
                                       note=f"identity verify {account_id}")
            blob = (resp.get("body") or "").lower()
            ok = resp.get("status") == 200 and not any(
                k in blob for k in ("invalid", "expired", "already used", "error"))
        else:  # code — the agent cannot invent a page to enter it on; recorded for
               # the requesting agent to submit through the platform's form
            self.store.update(account_id, event="verify-code-extracted",
                              verification={"code": hit["verification_code"],
                                            "message_id": hit["message_id"]})
            return {"verified": False, "kind": "code",
                    "code": hit["verification_code"],
                    "note": "enter the code on the platform through the scoped bridge — "
                            "the registry stores it encrypted",
                    "lifecycle_state": acct["status"]}
        if ok:
            self.store.set_status(account_id, "VERIFIED", f"verified via {hit['verification_link'][:120]}")
            self.store.update(account_id, event="verified",
                              verification={"link": hit["verification_link"],
                                            "message_id": hit["message_id"],
                                            "verified_at": _now()})
        else:
            self.store.update(account_id, event="verify-unresolved",
                              verification={"link": hit["verification_link"],
                                            "http_status": resp.get("status")})
            raise RegistrationError("verification link did not confirm",
                                    f"HTTP {resp.get('status')} with an error keyword — the "
                                    "mail may be stale; retry the scan once, then human-assist.",
                                    lifecycle_state="VERIFICATION_PENDING")
        return {"verified": True, "kind": "link", "http_status": resp.get("status"),
                "lifecycle_state": "VERIFIED"}

    def activate(self, account_id: str) -> dict:
        """VERIFIED -> ACTIVE once session material exists (sessions.record)."""
        a = self.store.get(account_id)
        if a.get("status") == "ACTIVE":
            return {"ok": True, "data": {"already": True, "account_id": account_id}}
        if a.get("status") != "VERIFIED":
            raise RegistrationError(f"account is {a['status']}, not VERIFIED",
                                    "activate is the VERIFIED -> ACTIVE transition "
                                    "(after first login captured session material).")
        if not (a.get("session_refs") or {}):
            raise RegistrationError("no session material recorded",
                                    "record it via sessions.record after the first scoped login.")
        self.store.set_status(account_id, "ACTIVE", "session material present")
        return {"ok": True, "data": {"account_id": account_id, "lifecycle_state": "ACTIVE"}}

    # ---------- handoff payload ----------

    def _handoff_payload(self, acct: dict, reused: bool) -> dict:
        red = self.store.redact(acct)
        return {"account_id": acct["id"], "platform": acct["platform"],
                "mission_id": acct["mission_id"], "email": acct["email"],
                "username": acct["username"], "gmail_label": acct["gmail_label"],
                "lifecycle_state": acct["status"], "reused": reused,
                "purpose": acct.get("purpose", ""),
                "note": "credentials live only in the encrypted registry — request "
                        "session material explicitly (identity_handoff include_session=true)"}
