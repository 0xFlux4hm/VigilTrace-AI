#!/usr/bin/env python3
"""mailbox_manager.py — Multi-Mailbox Manager: N independent Gmail identities.

Each mailbox: {gmail_label, email, client_id, client_secret, refresh_token,
access_token, expires_at, connected_at, status}. Secrets live ONLY in the
encrypted identity vault (same AES-256-GCM Vault primitives as ATAP; separate
file identity_store.json, same .vault_key / ATAP_VAULT_KEY key resolution).

Manager contract:
  connect(label, client_id, client_secret, code|refresh_token)
      -> validates the grant with a real profile() call, stores tokens encrypted
  client(label)        -> an authorized GmailClient (auto-refreshing)
  list()               -> REDACTED view (no tokens ever leave the vault)
  health(label)        -> OK | REAUTH_REQUIRED | ERROR (probe = profile call)
Disconnect/reconnect on REAUTH_REQUIRED is the sanctioned recovery path — an
expired grant is never silently treated as healthy.
"""
from __future__ import annotations

import time
from pathlib import Path

from aobh.atap.vault import Vault, VaultError
from aobh.identity.gmail_client import (DEFAULT_REDIRECT_URI, GmailClient,
                                        GmailOAuthClient, GoogleApiError)


class MailboxError(Exception):
    def __init__(self, error: str, hint: str = ""):
        super().__init__(error)
        self.error, self.hint = error, hint


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + "Z"


def _open_vault(engagement_dir: Path) -> Vault:
    """Vault over identity_store.json with the SAME key resolution as Vault.open
    (ATAP_VAULT_KEY env, else <engagement>/.vault_key, else create)."""
    import os
    import secrets
    import stat
    d = Path(engagement_dir)
    d.mkdir(parents=True, exist_ok=True)
    env = os.environ.get("ATAP_VAULT_KEY")
    if env:
        key = env.encode()
    else:
        keyfile = d / ".vault_key"
        if keyfile.exists():
            key = keyfile.read_bytes().strip()
        else:
            key = secrets.token_hex(32).encode()
            keyfile.write_bytes(key)
            keyfile.chmod(stat.S_IRUSR | stat.S_IWUSR)
    return Vault(d / "identity_store.json", key)


class MailboxManager:
    def __init__(self, engagement_dir: str | Path, transport=None):
        self.dir = Path(engagement_dir)
        self.vault = _open_vault(self.dir)
        # transport for LATER client() calls: a per-label runtime registry
        # (transports are process-local callables — never persisted) plus a
        # manager-wide default; production resolves to the real official API
        self._transport = transport
        self._runtime_transports: dict[str, object] = {}

    # ---------- encrypted backing store ----------

    def _load(self) -> dict:
        try:
            data = self.vault.load()
        except VaultError:
            data = {}
        # the vault file is SHARED with the account registry (one key, one file):
        # merge section defaults so either store can read what the other wrote
        data.setdefault("mailboxes", {})
        return data

    def _save(self, data: dict) -> None:
        self.vault.save(data)

    # ---------- connect / list / client ----------

    def connect(self, gmail_label: str, client_id: str, client_secret: str,
                auth_code: str = "", refresh_token: str = "",
                transport=None, redirect_uri: str = "") -> dict:
        transport = transport or self._transport
        label = (gmail_label or "").strip().lower()
        if not (label and client_id and client_secret):
            raise MailboxError("gmail_label, client_id and client_secret are required",
                               "Google OAuth clients are created in Google Cloud Console "
                               "(authorized app); never share the client secret outside the vault.")
        if not (auth_code or refresh_token):
            raise MailboxError("one of auth_code or refresh_token is required",
                               "Generate the consent URL (identity_auth_url or "
                               "scripts/gmail_connect.py), complete it in a browser, and pass "
                               "the ?code= from Google's loopback redirect as auth_code.")
        # the token exchange REQUIRES the same redirect_uri the auth request used
        # (Google answers redirect_uri_mismatch otherwise)
        oauth = GmailOAuthClient(client_id, client_secret,
                                 redirect_uri=redirect_uri or DEFAULT_REDIRECT_URI,
                                 transport=transport)
        try:
            if auth_code:
                tokens = oauth.exchange_code(auth_code)
            else:
                tokens = oauth.refresh(refresh_token)
        except GoogleApiError as e:
            raise MailboxError(f"oauth grant rejected: {e.error}", e.hint) from e
        client = GmailClient(oauth, tokens, transport=transport)
        try:
            profile = client.profile()
        except GoogleApiError as e:
            raise MailboxError(f"mailbox validation failed: {e.error}",
                               "the grant does not read this mailbox (scope gmail.modify required)") from e
        data = self._load()
        existing = data["mailboxes"].get(label, {})
        rec = {
            "gmail_label": label,
            "email": profile.get("emailAddress", ""),
            "client_id": client_id,
            "client_secret": client_secret,
            "redirect_uri": oauth.redirect_uri,
            "refresh_token": tokens.get("refresh_token") or existing.get("refresh_token", ""),
            "access_token": tokens.get("access_token", ""),
            "expires_at": tokens.get("expires_at", 0),
            "connected_at": _now(),
            "history_id": profile.get("historyId", ""),
            "status": "OK",
        }
        data["mailboxes"][label] = rec
        self._save(data)
        if transport is not None:
            self._runtime_transports[label] = transport
        return {"gmail_label": label, "email": rec["email"], "status": "OK",
                "connected_at": rec["connected_at"],
                "note": "tokens stored encrypted (identity_store.json); tool output is redacted"}

    def _get(self, label: str) -> dict:
        rec = self._load()["mailboxes"].get((label or "").strip().lower())
        if rec is None:
            raise MailboxError(f"unknown gmail_label {label!r}",
                               f"connected labels: {self.list_labels()}")
        return rec

    def client(self, label: str) -> GmailClient:
        rec = self._get(label)
        transport = self._runtime_transports.get(rec["gmail_label"], self._transport)
        oauth = GmailOAuthClient(rec["client_id"], rec["client_secret"], transport=transport)
        return GmailClient(oauth, {"access_token": rec.get("access_token", ""),
                                   "refresh_token": rec.get("refresh_token", ""),
                                   "expires_at": rec.get("expires_at", 0)},
                           transport=transport)

    def list_labels(self) -> list[str]:
        return sorted(self._load()["mailboxes"].keys())

    def list(self) -> dict:
        """REDACTED mailbox view — tokens/client secrets never leave the vault."""
        rows = []
        for label, rec in self._load()["mailboxes"].items():
            rows.append({"gmail_label": label, "email": rec.get("email", ""),
                         "status": rec.get("status", "OK"),
                         "connected_at": rec.get("connected_at", ""),
                         "token_expires_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(rec["expires_at"]))
                         if rec.get("expires_at") else ""})
        return {"mailboxes": rows, "count": len(rows)}

    def health(self, label: str) -> dict:
        rec = self._get(label)
        try:
            self.client(label).profile()
        except GoogleApiError as e:
            status = "REAUTH_REQUIRED" if e.status in (401, 403) else "ERROR"
            data = self._load()
            data["mailboxes"][rec["gmail_label"]]["status"] = status
            self._save(data)
            return {"gmail_label": rec["gmail_label"], "status": status,
                    "detail": e.error,
                    "hint": ("reconnect with a fresh auth code (identity_mailbox_connect) — "
                             "the grant was revoked or expired" if status == "REAUTH_REQUIRED"
                             else "transient failure — retry; do NOT reconnect on a 5xx")}
        return {"gmail_label": rec["gmail_label"], "status": "OK"}
