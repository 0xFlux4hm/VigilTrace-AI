"""redact.py — sensitive-information redaction for everything that leaves the
machine toward an external LLM provider (Stage 5 of the hardening).

Laws enforced here:
  * ORIGINAL EVIDENCE IS NEVER TOUCHED — these functions return sanitized
    COPIES; the engagement ledger keeps full-fidelity records;
  * structure is preserved (header names, JSON shapes, status lines) so the
    agent keeps analyzing HTTP traffic effectively after sanitization;
  * the provider never sees: Authorization/Cookie/Set-Cookie values, session
    identifiers, API keys, bearer tokens, passwords, bearer-shaped JWTs, or
    incidental personal email addresses;
  * redaction happens BEFORE any size cap, so a secret can never survive in a
    truncated tail;
  * nothing here is logged — the sanitized copy goes to the provider, not to a
    log line.
"""
from __future__ import annotations

import json
import re
from typing import Any

# JSON keys whose VALUES are redacted wholesale (key names survive — structure!)
SENSITIVE_JSON_KEYS = frozenset({
    "authorization", "proxy-authorization", "proxy_authorization", "cookie", "cookies",
    "set-cookie", "set_cookie", "password", "passwd", "passphrase", "secret", "secret_key",
    "token", "access_token", "refresh_token", "id_token", "api_key", "apikey", "api-key",
    "session", "session_id", "sessionid", "session_token", "phpsessid", "jsessionid",
    "csrf", "csrf_token", "xsrf", "xsrf_token", "auth", "authentication", "credentials",
    "credential", "private_key", "privatekey", "client_secret", "bearer",
})

# raw-text patterns (case-insensitive), applied to any string that reaches a provider
_RAW_PATTERNS = (
    # whole sensitive header lines in raw HTTP: keep the name, kill the value
    (re.compile(r"(?im)^([A-Za-z-]*?(?:authorization|cookie|x-api-key|api-key|x-auth-token|"
                r"x-csrf-token|x-secret|secret|password)[A-Za-z-]*)(\s*:\s*)(.+)$"),
     lambda m: f"{m.group(1)}{m.group(2)}«redacted»"),
    # URL userinfo
    (re.compile(r"(://)([^/\s:@]{1,64}):([^/\s:@]{1,128})@"), r"\1«redacted»@"),
    # credential query/form params: token=…, api_key=…, SID=…
    (re.compile(r"([?&;\"'\s])(token|access[_-]?token|refresh[_-]?token|api[_-]?key|apikey|"
                r"secret|password|passwd|pwd|sid|session[_-]?id|sessionid|auth|"
                r"client[_-]?secret|key)([=\"':\s]+)([A-Za-z0-9._~+/=-]{6,})", re.I),
     lambda m: f"{m.group(1)}{m.group(2)}{m.group(3)}«redacted»"),
    # bearer/basic schemes keep the scheme
    (re.compile(r"\b(Bearer|Basic|Digest|token)\s+[A-Za-z0-9._~+/=-]{10,}", re.I),
     lambda m: f"{m.group(1)} «redacted»"),
    # JWTs (three dot-separated base64url segments)
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
     "«redacted:jwt»"),
    # common provider key shapes
    (re.compile(r"\b(sk-[A-Za-z0-9_]{10,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{12,}|"
                r"freellmapi-[A-Za-z0-9._-]{10,})\b"), "«redacted:key»"),
    # JSON body string values for sensitive keys: "password": "hunter2"
    (re.compile(r'("(?:' + "|".join(sorted(SENSITIVE_JSON_KEYS)) + r')"\s*:\s*")([^"]{0,4096})(")', re.I),
     lambda m: f"{m.group(1)}«redacted»{m.group(3)}"),
    # personal email addresses (agents test with real-looking accounts; providers
    # do not need to see them)
    (re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,255}\.[A-Za-z]{2,16}\b"),
     "«redacted:email»"),
)

_MAX_DEPTH = 24


def redact_text(text: str) -> str:
    """Apply the raw-text patterns to one string (headers, bodies, log lines)."""
    out = str(text)
    for pat, repl in _RAW_PATTERNS:
        try:
            out = pat.sub(repl, out)
        except re.error:
            continue
    return out


def redact_value(value: Any, _depth: int = 0) -> Any:
    """Deep-copy redaction of JSON-ish structures: sensitive KEYS lose their
    values, every string also passes redact_text. Never mutates the input."""
    if _depth > _MAX_DEPTH:
        return "«truncated»"
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            if isinstance(k, str) and k.strip().lower() in SENSITIVE_JSON_KEYS:
                out[k] = "«redacted»" if v not in (None, "", [], {}) else v
            else:
                out[k] = redact_value(v, _depth + 1)
        return out
    if isinstance(value, (list, tuple)):
        return [redact_value(v, _depth + 1) for v in value]
    if isinstance(value, str):
        return redact_text(value)
    return value


def sanitize_for_llm(obj: Any, ensure_ascii: bool = False) -> str:
    """JSON-encode a provider-bound copy: redact FIRST, then serialize. The
    engagement ledger keeps its own untouched copy — this is the outbound view."""
    return json.dumps(redact_value(obj), ensure_ascii=ensure_ascii)


def summarize_safely(text: str, cap: int) -> str:
    """Model-produced summaries may quote target secrets verbatim — redact
    before they land in daemon logs, reports or the dashboard feed."""
    return redact_text(str(text))[:cap]
