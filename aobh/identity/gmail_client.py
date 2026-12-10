#!/usr/bin/env python3
"""gmail_client.py — official Gmail API access over OAuth 2.0 (stdlib only).

Two classes:

  GmailOAuthClient — the OAuth 2.0 authorization-code flow against Google's
  official endpoints (accounts.google.com / oauth2.googleapis.com), with
  refresh-token persistence handled by the caller's token sink. Scopes:
  gmail.modify (read + mark-read; the least scope that covers verification
  processing).

  GmailClient     — gmail/v1 REST calls (profile, messages.list, messages.get,
  messages.modify) on top of an authorized token set.

Design constraints:
  * stdlib only (urllib) — the whole engine is stdlib-only; google-api-python-client
    would be a third-party dependency the project does not carry.
  * The HTTP layer is INJECTABLE (`transport` callable) so tests can mock the
    official endpoints without patching urllib, and the daemon can swap in a
    proxy. The default transport speaks to the real endpoints.
  * Every failure raises GoogleApiError with the endpoint + status — never a
    silent empty result (an unreadable mailbox must look different from an
    empty one).
"""
from __future__ import annotations

import base64
import json
import re
import time
import urllib.parse
import urllib.request
from typing import Callable

AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
TOKEN_URL = "https://oauth2.googleapis.com/token"
GMAIL_API = "https://gmail.googleapis.com/gmail/v1/users/me"

SCOPE_GMAIL_MODIFY = "https://www.googleapis.com/auth/gmail.modify"

# transport(method, url, headers, body_bytes) -> (status:int, body_bytes)
Transport = Callable[[str, str, dict, bytes | None], tuple[int, bytes]]


class GoogleApiError(Exception):
    def __init__(self, error: str, hint: str = "", status: int = 0):
        super().__init__(error)
        self.error, self.hint, self.status = error, hint, status


def default_transport(method: str, url: str, headers: dict,
                      body: bytes | None) -> tuple[int, bytes]:
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as e:          # 4xx/5xx still carry a body
        return e.code, e.read()
    except Exception as e:
        raise GoogleApiError(f"gmail transport failure: {type(e).__name__}",
                             f"{e}") from e


def _b64url_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


class GmailOAuthClient:
    """OAuth 2.0 client for one Gmail identity (Google-authorized apps only)."""

    def __init__(self, client_id: str, client_secret: str,
                 redirect_uri: str = "urn:ietf:wg:oauth:2.0:oob",
                 transport: Transport | None = None):
        self.client_id, self.client_secret = client_id, client_secret
        self.redirect_uri = redirect_uri
        self.transport = transport or default_transport

    def auth_url(self, state: str = "vigiltrace") -> str:
        q = urllib.parse.urlencode({
            "client_id": self.client_id, "redirect_uri": self.redirect_uri,
            "response_type": "code", "scope": SCOPE_GMAIL_MODIFY,
            "access_type": "offline", "prompt": "consent", "state": state,
        })
        return f"{AUTH_URL}?{q}"

    def _token_request(self, form: dict) -> dict:
        body = urllib.parse.urlencode(form).encode()
        status, raw = self.transport("POST", TOKEN_URL,
                                     {"Content-Type": "application/x-www-form-urlencoded"}, body)
        doc = _json_or(raw)
        if status != 200 or "access_token" not in doc:
            raise GoogleApiError(f"token endpoint returned HTTP {status}",
                                 str(doc.get("error_description") or doc.get("error") or raw[:200])[:300],
                                 status=status)
        doc["expires_at"] = int(time.time()) + int(doc.get("expires_in", 3600)) - 60
        return doc

    def exchange_code(self, code: str) -> dict:
        """Authorization code -> {access_token, refresh_token, expires_at, ...}."""
        return self._token_request({
            "code": code, "client_id": self.client_id, "client_secret": self.client_secret,
            "redirect_uri": self.redirect_uri, "grant_type": "authorization_code"})

    def refresh(self, refresh_token: str) -> dict:
        """Refresh token -> fresh {access_token, expires_at, ...} (refresh_token
        is preserved by the caller; Google may not return a new one)."""
        return self._token_request({
            "refresh_token": refresh_token, "client_id": self.client_id,
            "client_secret": self.client_secret, "grant_type": "refresh_token"})


class GmailClient:
    """gmail/v1 REST surface for ONE connected mailbox (gmail.modify scope)."""

    def __init__(self, oauth: GmailOAuthClient, tokens: dict,
                 transport: Transport | None = None):
        self.oauth = oauth
        self.tokens = dict(tokens)
        self.transport = transport or oauth.transport

    # ---------- token lifecycle ----------

    def _access_token(self) -> str:
        if self.tokens.get("expires_at", 0) <= int(time.time()) and self.tokens.get("refresh_token"):
            fresh = self.oauth.refresh(self.tokens["refresh_token"])
            self.tokens["access_token"] = fresh["access_token"]
            self.tokens["expires_at"] = fresh["expires_at"]
            self.tokens["refreshed_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        if not self.tokens.get("access_token"):
            raise GoogleApiError("no usable access token",
                                 "connect the mailbox (identity_mailbox_connect) first")
        return self.tokens["access_token"]

    def _call(self, method: str, path: str, params: dict | None = None,
              body: dict | None = None) -> dict:
        url = f"{GMAIL_API}{path}"
        if params:
            url += "?" + urllib.parse.urlencode(params)
        hdrs = {"Authorization": f"Bearer {self._access_token()}",
                "Accept": "application/json"}
        raw = json.dumps(body).encode() if body is not None else None
        if raw:
            hdrs["Content-Type"] = "application/json"
        status, resp = self.transport(method, url, hdrs, raw)
        doc = _json_or(resp)
        if status >= 300:
            if status in (401, 403):
                raise GoogleApiError(f"gmail API authorization failure (HTTP {status})",
                                     "the OAuth grant may be revoked or scoped too narrow — "
                                     "reconnect the mailbox (REAUTH_REQUIRED)", status=status)
            raise GoogleApiError(f"gmail API error (HTTP {status})",
                                 str(doc.get("error", {}).get("message", resp[:200]))[:300],
                                 status=status)
        return doc

    # ---------- gmail/v1 surface ----------

    def profile(self) -> dict:
        return self._call("GET", "/profile")

    def list_messages(self, query: str = "", max_results: int = 10) -> list[dict]:
        doc = self._call("GET", "/messages",
                         params={"q": query, "maxResults": max(1, min(50, max_results))})
        return doc.get("messages", [])

    def get_message(self, message_id: str) -> dict:
        doc = self._call("GET", f"/messages/{message_id}", params={"format": "full"})
        return _parse_message(doc)

    def mark_read(self, message_id: str) -> dict:
        return self._call("POST", f"/messages/{message_id}/modify",
                          body={"removeLabelIds": ["UNREAD"]})


# ---------------------------------------------------------------------------
# parsing helpers
# ---------------------------------------------------------------------------

def _json_or(raw: bytes) -> dict:
    try:
        return json.loads((raw or b"").decode("utf-8"))
    except Exception:
        return {}


def _walk_parts(payload: dict) -> list[dict]:
    out = [payload]
    for p in payload.get("parts", []) or []:
        out.extend(_walk_parts(p))
    return out


def _part_text(payload: dict, mime: str) -> str:
    for p in _walk_parts(payload):
        if p.get("mimeType") == mime and p.get("body", {}).get("data"):
            return _b64url_decode(p["body"]["data"]).decode("utf-8", "replace")
    return ""


_HREF_RE = re.compile(r'href=["\']?(https?://[^"\'>\s]+)', re.I)
_CODE_RE = re.compile(r"\b(\d{4,8})\b")


def _parse_message(doc: dict) -> dict:
    """gmail/v1 message -> {id, thread_id, subject, from, date, snippet,
    body_text, links[], codes[]} — the shape the verification processor consumes."""
    headers = {h["name"].lower(): h["value"] for h in doc.get("payload", {}).get("headers", [])}
    html = _part_text(doc.get("payload", {}), "text/html")
    text = _part_text(doc.get("payload", {}), "text/plain") or doc.get("snippet", "")
    links = sorted(set(_HREF_RE.findall(html)) | {l for l in re.findall(r"https?://\S+", text)})
    codes = []
    blob = f"{headers.get('subject', '')}\n{text[:4000]}"
    for m in _CODE_RE.finditer(blob):
        window = blob[max(0, m.start() - 60):m.end() + 20].lower()
        if any(k in window for k in ("code", "otp", "verification", "verify", "pin")):
            codes.append(m.group(1))
    return {"id": doc.get("id", ""), "thread_id": doc.get("threadId", ""),
            "subject": headers.get("subject", ""), "from": headers.get("from", ""),
            "date": headers.get("date", ""), "snippet": doc.get("snippet", "")[:300],
            "body_text": text[:8000], "links": links[:20], "codes": codes[:5]}
