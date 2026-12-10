#!/usr/bin/env python3
"""account_registry.py — the Account Registry: identity accounts + mission mapping.

Lifecycle (work order Part 4):
    UNREGISTERED -> REGISTRATION_PENDING -> REGISTERED -> VERIFICATION_PENDING
                 -> VERIFIED -> ACTIVE
    side states:  EXISTING (reused, not re-registered) | BLOCKED (policy/human
                  gate) | EXPIRED (session dead) | FAILED | REAUTH_REQUIRED

Records live in the encrypted vault (identity_store.json, AES-256-GCM) next to
the mailbox tokens; every transition appends an audit event. Identity-to-mission
mapping is a first-class field (mission_id) so handoffs can prove which account
serves which mission, and the registry answers "does this platform+identity
already have an account?" BEFORE any registration is attempted (duplicate
prevention is a hard rule, not a nicety).
"""
from __future__ import annotations

import time
from pathlib import Path

from aobh.identity.mailbox_manager import _open_vault
from aobh.atap.vault import VaultError

LIFECYCLE = ["UNREGISTERED", "REGISTRATION_PENDING", "REGISTERED",
             "VERIFICATION_PENDING", "VERIFIED", "ACTIVE"]
SIDE_STATES = ["EXISTING", "BLOCKED", "EXPIRED", "FAILED", "REAUTH_REQUIRED"]
VALID_STATES = LIFECYCLE + SIDE_STATES

SECRET_FIELDS = {"password", "session_cookies", "session_token", "refresh_token"}

# signup responses that mean "this email already has an account" (existing-account
# detection alongside the registry lookup — the registry is authoritative, the
# platform response is corroboration)
EXISTS_MARKERS = ["already registered", "already exists", "email has already been taken",
                  "account already", "username already taken", "email is already",
                  "an account with this email", "already have an account"]


class RegistryError(Exception):
    def __init__(self, error: str, hint: str = ""):
        super().__init__(error)
        self.error, self.hint = error, hint


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + "Z"


class IdentityAccountStore:
    def __init__(self, engagement_dir: str | Path):
        self.dir = Path(engagement_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.vault = _open_vault(self.dir)

    def _load(self) -> dict:
        try:
            data = self.vault.load()
        except VaultError:
            data = {}
        # the vault file is SHARED with the mailbox manager (one key, one file):
        # merge section defaults so either store can read what the other wrote
        data.setdefault("accounts", [])
        data.setdefault("audit", [])
        return data

    def _save(self, data: dict) -> None:
        self.vault.save(data)

    def _audit(self, account_id: str, event: str, detail: str = "") -> None:
        data = self._load()
        data.setdefault("audit", []).append(
            {"ts": _now(), "account": account_id, "event": event, "detail": detail[:500]})
        self._save(data)

    # ---------- CRUD ----------

    def next_id(self) -> str:
        items = self._load().get("accounts", [])
        n = 1 + max([int(a["id"].split("-")[-1]) for a in items
                     if str(a.get("id", "")).startswith("IDN-")
                     and a["id"].split("-")[-1].isdigit()] or [0])
        return f"IDN-{n:02d}"

    def create(self, platform: str, mission_id: str, gmail_label: str, email: str,
               username: str = "", purpose: str = "", password: str = "") -> dict:
        data = self._load()
        acct = {
            "id": self.next_id(), "platform": platform.lower(), "mission_id": mission_id,
            "gmail_label": gmail_label, "email": email, "username": username,
            "purpose": purpose[:300], "password": password,
            "status": "UNREGISTERED", "verification": {}, "session_refs": {},
            "registration": {}, "notes": "",
            "created_at": _now(), "updated_at": _now(),
        }
        data.setdefault("accounts", []).append(acct)
        self._save(data)
        self._audit(acct["id"], "created", f"platform={platform} mission={mission_id} gmail={gmail_label}")
        return acct

    def get(self, account_id: str) -> dict:
        for a in self._load().get("accounts", []):
            if a["id"] == account_id:
                return a
        raise RegistryError(f"unknown identity account {account_id}",
                            "identity_account_status lists the registry.")

    def update(self, account_id: str, event: str = "", **fields) -> dict:
        data = self._load()
        for a in data.get("accounts", []):
            if a["id"] == account_id:
                for k, v in fields.items():
                    a[k] = v
                a["updated_at"] = _now()
                self._save(data)
                if event:
                    self._audit(account_id, event, "; ".join(f"{k}={str(fields[k])[:80]}" for k in fields))
                return a
        raise RegistryError(f"unknown identity account {account_id}", "")

    def set_status(self, account_id: str, status: str, detail: str = "") -> dict:
        if status not in VALID_STATES:
            raise RegistryError(f"invalid identity status {status}",
                                f"lifecycle: {LIFECYCLE} + side states {SIDE_STATES}")
        a = self.update(account_id, event=f"status->{status}", status=status,
                        status_detail=detail[:300])
        return a

    # ---------- queries ----------

    def find(self, platform: str = "", mission_id: str = "", gmail_label: str = "",
             email: str = "") -> list[dict]:
        rows = []
        for a in self._load().get("accounts", []):
            if platform and a.get("platform") != platform.lower():
                continue
            if mission_id and a.get("mission_id") != mission_id:
                continue
            if gmail_label and a.get("gmail_label") != gmail_label.lower():
                continue
            if email and a.get("email") != email:
                continue
            rows.append(a)
        return rows

    def find_existing(self, platform: str, gmail_label: str = "", email: str = "") -> dict | None:
        """Duplicate prevention: an OPEN (non-failed/cleaned) account for this
        platform+identity is REUSED (EXISTING), never re-registered."""
        for a in self.find(platform=platform, gmail_label=gmail_label, email=email):
            if a.get("status") not in ("FAILED",) and not str(a.get("notes", "")).startswith("cleaned"):
                return a
        return None

    def count_platform(self, platform: str) -> int:
        return len([a for a in self.find(platform=platform)
                    if a.get("status") not in ("FAILED",)])

    # ---------- views ----------

    @staticmethod
    def redact(acct: dict, include_password: bool = False) -> dict:
        out = {k: v for k, v in acct.items() if k not in SECRET_FIELDS}
        # verification codes are short-lived secrets — masked in tool output
        # (the encrypted record keeps the real value for the verification flow)
        ver = out.get("verification")
        if isinstance(ver, dict) and ver.get("code"):
            ver = dict(ver)
            ver["code"] = ver["code"][:2] + "…"
            out["verification"] = ver
        if include_password and acct.get("password"):
            out["password"] = acct["password"]
        return out

    def list(self, redact: bool = True) -> list[dict]:
        return [self.redact(a) if redact else a for a in self._load().get("accounts", [])]

    def audit_tail(self, n: int = 30) -> list[dict]:
        return self._load().get("audit", [])[-n:]

    def counts_by_status(self) -> dict[str, int]:
        c: dict[str, int] = {}
        for a in self._load().get("accounts", []):
            c[a.get("status", "?")] = c.get(a.get("status", "?"), 0) + 1
        return c
