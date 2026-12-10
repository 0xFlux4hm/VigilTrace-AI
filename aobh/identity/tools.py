#!/usr/bin/env python3
"""tools.py — the 8 identity_* tool handlers (registry group "identity").

Same contract as the ATAP tools: handler(args: dict) -> {ok, data} envelope;
errors map to {ok: false, error, hint}; required args validated against the
schemas here, which register() cross-checks against the shipped manifest
(aobh/tools/tools.json, group "identity") exactly like the ATAP drift check.

Tool surface (work order Part 4 components -> registry handlers):
  identity_auth_url         consent-URL generator (step 1 of the OAuth loopback flow)
  identity_policy           Platform Policy Registry (approve/list/check)
  identity_mailbox_connect  Gmail OAuth Client (official API; vault-backed)
  identity_mailbox_list     Multi-Mailbox Manager (redacted view + health)
  identity_mail_read        authorized mailbox read (parsed messages)
  identity_account_request  Registration Agent autonomous workflow
  identity_account_status   Account Registry views (redacted)
  identity_handoff          structured identity-to-agent handoff
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Callable

from aobh.identity.account_registry import IdentityAccountStore, RegistryError
from aobh.identity.gmail_client import (DEFAULT_REDIRECT_URI, GoogleApiError,
                                        build_auth_url)
from aobh.identity.mailbox_manager import MailboxError, MailboxManager
from aobh.identity.policy import PolicyError, PlatformPolicyRegistry
from aobh.identity.registration import RegistrationAgent, RegistrationError
from aobh.identity.sessions import SessionError

IDENTITY_TOOLS = [
    {
        "name": "identity_auth_url",
        "description": "Step 1 of connecting a Gmail identity: generate the official Google "
                       "OAuth 2.0 consent URL (accounts.google.com, gmail.modify scope, offline "
                       "access -> refresh token, loopback redirect). Pure generator — no network "
                       "call, no secret needed. Open the URL in a browser, complete the consent "
                       "screen, and Google redirects to the loopback port with ?code=...; pass "
                       "that code to identity_mailbox_connect as auth_code — or run "
                       "scripts/gmail_connect.py, which does the whole dance in one command.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "client_id": {"type": "string", "description": "Google Cloud OAuth client id (....apps.googleusercontent.com)."},
                "redirect_uri": {"type": "string", "description": "Default http://127.0.0.1:8989/ — MUST match an Authorized redirect URI registered on the OAuth client."},
                "state": {"type": "string", "description": "Opaque state echoed back by Google (CSRF check); defaults to vt-<label>."}
            },
            "required": ["client_id"]
        },
        "example": {"name": "identity_auth_url", "arguments": {"client_id": "1234-abc.apps.googleusercontent.com", "state": "vt-researcher-a"}},
        "returns": "auth_url + redirect_uri + next-step hint."
    },
    {
        "name": "identity_policy",
        "description": "Platform Policy Registry: approve a platform for automated "
                       "account work (operator action, requires an authorization_reference), "
                       "list the pre-approved platforms, or check one. Default-deny: a "
                       "platform absent from the registry is BLOCKED for registration — "
                       "no probing, no signup attempts.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["approve", "list", "check"], "default": "list"},
                "platform": {"type": "string", "description": "approve/check: the platform base URL or host."},
                "rules": {"type": "object", "description": "approve: {allow_registration, allow_auto_verify, captcha_expected, phone_required, max_accounts, notes}."},
                "authorization_reference": {"type": "string", "description": "approve: required — where the pre-approval is written down."}
            }
        },
        "example": {"name": "identity_policy", "arguments": {"action": "approve", "platform": "https://app.example.com", "authorization_reference": "operator memo 2026-12-01: staging app pre-approved for test identities"}},
        "returns": "policy entry / platform list / check verdict."
    },
    {
        "name": "identity_mailbox_connect",
        "description": "Connect one Gmail identity via the OFFICIAL Google OAuth 2.0 flow "
                       "(gmail.modify scope): exchange an auth code or reuse a refresh token, "
                       "validate the grant with a real profile() call, and store the tokens "
                       "encrypted (identity_store.json, AES-256-GCM). Output is redacted — "
                       "tokens never leave the vault.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "gmail_label": {"type": "string", "description": "Local label for the identity, e.g. 'researcher-a'."},
                "client_id": {"type": "string", "description": "Google Cloud OAuth client id."},
                "client_secret": {"type": "string", "description": "Google Cloud OAuth client secret."},
                "auth_code": {"type": "string", "description": "First connect: the ?code= from Google's redirect after identity_auth_url (loopback flow)."},
                "refresh_token": {"type": "string", "description": "Reconnect: the stored refresh token (no auth code needed)."},
                "redirect_uri": {"type": "string", "description": "Must MATCH the auth request's redirect (default http://127.0.0.1:8989/) — Google answers redirect_uri_mismatch otherwise."}
            },
            "required": ["gmail_label", "client_id", "client_secret"]
        },
        "example": {"name": "identity_mailbox_connect", "arguments": {"gmail_label": "researcher-a", "client_id": "...apps.googleusercontent.com", "client_secret": "...", "auth_code": "..."}},
        "returns": "redacted mailbox record (label, email, status)."
    },
    {
        "name": "identity_mailbox_list",
        "description": "List connected Gmail identities (redacted) with per-mailbox health: "
                       "OK | REAUTH_REQUIRED (grant revoked/expired — reconnect) | ERROR "
                       "(transient — retry, do not reconnect on 5xx).",
        "inputSchema": {"type": "object", "properties": {"health": {"type": "boolean", "default": False}}},
        "example": {"name": "identity_mailbox_list", "arguments": {"health": True}},
        "returns": "mailboxes[] + count (+health when requested)."
    },
    {
        "name": "identity_mail_read",
        "description": "Read a connected Gmail mailbox through the official API: list "
                       "messages matching a query and return parsed forms (subject, from, "
                       "date, extracted links and verification codes). Marked read on scan "
                       "when requested. No tokens in output.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "gmail_label": {"type": "string"},
                "query": {"type": "string", "description": "Gmail search query, e.g. 'from:(example.com) newer_than:1d'."},
                "max_results": {"type": "integer", "default": 10, "maximum": 50},
                "full": {"type": "boolean", "default": True, "description": "false = ids only (cheap listing)."}
            },
            "required": ["gmail_label"]
        },
        "example": {"name": "identity_mail_read", "arguments": {"gmail_label": "researcher-a", "query": "newer_than:1d"}},
        "returns": "messages[] (parsed) or ids."
    },
    {
        "name": "identity_account_request",
        "description": "The Account & Identity Agent's autonomous workflow for one platform: "
                       "policy gate (default-deny) -> registry reuse check (EXISTING beats "
                       "registration; no duplicate accounts) -> platform cap -> select Gmail "
                       "identity -> register with a generated username + plus-alias through "
                       "the scoped bridge -> monitor the inbox for verification mail -> "
                       "complete ordinary verification where the policy permits -> record "
                       "state -> structured handoff. CAPTCHA/anti-bot/phone gates park the "
                       "account BLOCKED for human assistance — NO circumvention, ever.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "platform": {"type": "string", "description": "Pre-approved platform base URL."},
                "mission_id": {"type": "string", "description": "Mission the account serves (identity-to-mission mapping)."},
                "purpose": {"type": "string", "description": "Why the mission needs this identity (audit trail)."},
                "gmail_label": {"type": "string", "description": "Explicit identity; empty = auto-select."},
                "username": {"type": "string", "description": "Override the generated username."},
                "signup_endpoint": {"type": "string", "description": "Default {platform}/signup."},
                "content_type": {"type": "string", "enum": ["form", "json"], "default": "form"},
                "fields": {"type": "object", "description": "Extra signup form fields."},
                "verify_wait_seconds": {"type": "integer", "default": 0, "description": "0 = single scan; >0 = polite retry window."},
                "requesting_agent": {"type": "string", "default": "execution", "description": "Pipeline agent that receives the handoff."},
                "mission_task_id": {"type": "string", "description": "Queue task the handoff binds to."}
            },
            "required": ["platform", "mission_id"]
        },
        "example": {"name": "identity_account_request", "arguments": {"platform": "https://app.example.com", "mission_id": "M-20261210-A1B2", "purpose": "role-B canary for differential testing"}},
        "returns": "redacted account + lifecycle_state + handoff record (+verification when attempted)."
    },
    {
        "name": "identity_account_status",
        "description": "Account Registry views: one account by id, or filter by "
                       "platform/mission_id/gmail_label; full lifecycle status with the audit "
                       "trail tail. Redacted — credentials stay in the vault.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "account_id": {"type": "string"},
                "platform": {"type": "string"}, "mission_id": {"type": "string"},
                "gmail_label": {"type": "string"},
                "include_audit": {"type": "boolean", "default": False}
            }
        },
        "example": {"name": "identity_account_status", "arguments": {"platform": "app.example.com", "include_audit": True}},
        "returns": "accounts[] (redacted) + counts_by_status (+audit_tail)."
    },
    {
        "name": "identity_handoff",
        "description": "Structured identity-to-agent handoff: emit the account reference "
                       "(platform, identity, lifecycle state, session availability) into the "
                       "pipeline's handoffs.jsonl transcript for the requesting agent, and "
                       "return the payload. include_session=true additionally returns ready-"
                       "to-use session headers when material exists.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "account_id": {"type": "string"},
                "to_agent": {"type": "string", "default": "execution"},
                "include_session": {"type": "boolean", "default": False}
            },
            "required": ["account_id"]
        },
        "example": {"name": "identity_handoff", "arguments": {"account_id": "IDN-01", "to_agent": "validation"}},
        "returns": "handoff record + payload (+session headers when available)."
    },
]

_HANDLERS = {t["name"] for t in IDENTITY_TOOLS}

_MANIFEST_VERIFIED = False


def _manifest_path() -> Path:
    return Path(__file__).resolve().parent.parent / "tools" / "tools.json"


def _verify_manifest() -> None:
    """Drift check identical in spirit to the ATAP one: schemas here must match
    the shipped manifest (required args + property names + default/enum)."""
    global _MANIFEST_VERIFIED
    if _MANIFEST_VERIFIED:
        return
    manifest = json.loads(_manifest_path().read_text(encoding="utf-8"))
    by_name = {t["name"]: t for t in manifest.get("tools", []) if t.get("group") == "identity"}
    engine_names = {t["name"] for t in IDENTITY_TOOLS}
    if set(by_name) != engine_names:
        raise RuntimeError(f"manifest drift: identity engine tools {sorted(engine_names)} != "
                           f"manifest tools {sorted(by_name)}")
    for t in IDENTITY_TOOLS:
        m = by_name[t["name"]]
        if t["inputSchema"].get("required", []) != m["inputSchema"].get("required", []):
            raise RuntimeError(f"manifest drift for {t['name']}: required mismatch")
        want = t["inputSchema"].get("properties", {})
        got = m["inputSchema"].get("properties", {})
        if set(want) != set(got):
            raise RuntimeError(f"manifest drift for {t['name']}: properties mismatch")
        for prop, es in want.items():
            ms = got[prop]
            for key in ("default", "enum"):
                if es.get(key) != ms.get(key):
                    raise RuntimeError(f"manifest drift for {t['name']}.{prop}: {key} mismatch")
    _MANIFEST_VERIFIED = True


def _check_required(name: str, args: dict) -> None:
    schema = next(t["inputSchema"] for t in IDENTITY_TOOLS if t["name"] == name)
    for req in schema.get("required", []):
        if req not in args:
            raise KeyError(f"'{req}'")


# ---------------------------------------------------------------------------
# handlers
# ---------------------------------------------------------------------------

def _engagement_dir() -> Path:
    d = os.environ.get("IDENTITY_ENGAGEMENT_DIR") or os.environ.get("ATAP_ENGAGEMENT_DIR") \
        or str(Path.cwd() / "engagement")
    return Path(d)


def _agent() -> RegistrationAgent:
    return RegistrationAgent(_engagement_dir())


def run_tool(name: str, args: dict) -> dict:
    try:
        args = args or {}
        _check_required(name, args)
        if name == "identity_policy":
            pol = PlatformPolicyRegistry(_engagement_dir())
            action = args.get("action", "list")
            if action == "approve":
                entry = pol.approve(args.get("platform", ""), args.get("rules"),
                                    args.get("authorization_reference", ""))
                return {"ok": True, "data": {"policy": entry}}
            if action == "check":
                return {"ok": True, "data": pol.check(args.get("platform", ""))}
            return {"ok": True, "data": pol.list()}
        if name == "identity_auth_url":
            url, redirect = build_auth_url(
                args.get("client_id", ""),
                redirect_uri=args.get("redirect_uri", "") or DEFAULT_REDIRECT_URI,
                state=args.get("state", f"vt-{args.get('gmail_label', '') or 'identity'}"))
            return {"ok": True, "data": {"auth_url": url, "redirect_uri": redirect,
                    "next": "open auth_url in a browser, complete the consent screen — "
                            "Google redirects to redirect_uri with ?code=...; pass that code to "
                            "identity_mailbox_connect as auth_code, or run "
                            "scripts/gmail_connect.py for the one-command flow"}}
        if name == "identity_mailbox_connect":
            mgr = MailboxManager(_engagement_dir())
            rec = mgr.connect(args.get("gmail_label", ""), args.get("client_id", ""),
                              args.get("client_secret", ""),
                              auth_code=args.get("auth_code", ""),
                              refresh_token=args.get("refresh_token", ""),
                              redirect_uri=args.get("redirect_uri", ""))
            return {"ok": True, "data": rec}
        if name == "identity_mailbox_list":
            mgr = MailboxManager(_engagement_dir())
            out = mgr.list()
            if args.get("health"):
                out["health"] = [mgr.health(lbl) for lbl in mgr.list_labels()]
            return {"ok": True, "data": out}
        if name == "identity_mail_read":
            mgr = MailboxManager(_engagement_dir())
            client = mgr.client(args.get("gmail_label", ""))
            msgs = client.list_messages(query=args.get("query", ""),
                                        max_results=int(args.get("max_results", 10)))
            if not args.get("full", True):
                return {"ok": True, "data": {"messages": msgs, "count": len(msgs)}}
            parsed = [client.get_message(m["id"]) for m in msgs]
            if args.get("mark_read", True):
                for m in msgs:
                    try:
                        client.mark_read(m["id"])
                    except Exception:
                        pass
            return {"ok": True, "data": {"messages": parsed, "count": len(parsed)}}
        if name == "identity_account_request":
            agent = _agent()
            return agent.account_request(
                platform=args.get("platform", ""), mission_id=args.get("mission_id", ""),
                purpose=args.get("purpose", ""), gmail_label=args.get("gmail_label", ""),
                username=args.get("username", ""),
                signup_endpoint=args.get("signup_endpoint", ""),
                content_type=args.get("content_type", "form"), fields=args.get("fields"),
                verify_wait_seconds=int(args.get("verify_wait_seconds", 0)),
                requesting_agent=args.get("requesting_agent", "execution"),
                mission_task_id=args.get("mission_task_id", ""))
        if name == "identity_account_status":
            store = IdentityAccountStore(_engagement_dir())
            if args.get("account_id"):
                acct = store.get(args["account_id"])
                rows = [store.redact(acct)]
            else:
                rows = [store.redact(a) for a in store.find(
                    platform=args.get("platform", ""), mission_id=args.get("mission_id", ""),
                    gmail_label=args.get("gmail_label", ""))]
            out = {"accounts": rows, "counts_by_status": store.counts_by_status()}
            if args.get("include_audit"):
                out["audit_tail"] = store.audit_tail(30)
            return {"ok": True, "data": out}
        if name == "identity_handoff":
            agent = _agent()
            acct = agent.store.get(args.get("account_id", ""))
            payload = agent._handoff_payload(acct, reused=acct.get("status") == "EXISTING")
            h = agent.handoff(acct["id"], args.get("to_agent", "execution"), payload)
            if args.get("include_session"):
                refs = acct.get("session_refs") or {}
                payload["session"] = {
                    "cookie_header": refs.get("session_cookies"),
                    "authorization": f"Bearer {refs['session_token']}" if refs.get("session_token") else None,
                    "note": "session material from the encrypted registry"}
            return {"ok": True, "data": {"handoff": h, "payload": payload}}
        raise RuntimeError(f"unhandled identity tool {name}")
    except (RegistrationError,) as e:
        return {"ok": False, "error": e.error, "hint": e.hint,
                "lifecycle_state": e.lifecycle_state}
    except (PolicyError, MailboxError, RegistryError, SessionError) as e:
        return {"ok": False, "error": e.error, "hint": e.hint}
    except GoogleApiError as e:
        return {"ok": False, "error": e.error, "hint": e.hint}
    except KeyError as e:
        return {"ok": False, "error": f"missing required argument {e}",
                "hint": f"Schema: {json.dumps([t['inputSchema'] for t in IDENTITY_TOOLS if t['name']==name])}"[:400]}
    except TypeError as e:
        return {"ok": False, "error": f"bad arguments for {name}: {e}",
                "hint": f"Schema: {json.dumps([t['inputSchema'] for t in IDENTITY_TOOLS if t['name']==name])}"[:400]}


def _make_handler(name: str) -> Callable[[dict], dict]:
    def handler(args: dict) -> dict:
        return run_tool(name, args)
    handler.__name__ = name
    handler.__doc__ = next(t["description"] for t in IDENTITY_TOOLS if t["name"] == name)
    return handler


def register(config: dict | None = None) -> dict[str, Callable]:
    if config:
        for key, value in config.items():
            os.environ[{"engagement_dir": "IDENTITY_ENGAGEMENT_DIR"}.get(key, key)] = str(value)
    _verify_manifest()
    return {name: _make_handler(name) for name in _HANDLERS}
