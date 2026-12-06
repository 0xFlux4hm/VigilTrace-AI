"""security.py — the local-trust boundary for terminal + agent-control endpoints.

Threat model: this server executes commands on the operator's PC. The safeguards
assume a local, single-operator machine and defend against (a) other people or
processes on the LAN reaching a mis-bound server, (b) web pages in the
operator's browser driving localhost ("drive-by" CSRF/WebSocket), and (c)
accidental secret leakage through server-side logs.

Layers:
  1. localhost-only bind (server default; ``--host`` override is explicit)
  2. per-server random token, required on every WebSocket upgrade (``?token=``)
     and embedded only into pages the server itself serves (same-origin)
  3. Origin validation on WebSocket upgrades: browsers always send Origin, so a
     malicious page on another origin cannot open a WS even with the token
     (the token is also never exposed cross-origin). Non-browser local clients
     may omit Origin.
  4. control endpoints (terminal create, agent control) refuse non-loopback peers
  5. child shells run with a sanitized environment — credential-looking variables
     (tokens, API keys, passwords) are stripped before spawn
  6. anything the server LOGS goes through ``redact()`` — known secret values and
     common credential patterns are masked. Raw terminal I/O is NOT logged.

Terminal output goes only to the operator's browser over the loopback+token
channel; the server keeps no command transcript by design.
"""
from __future__ import annotations

import os
import re
import secrets
import string
from typing import Iterable

# ---- limits (importable constants so tests pin the contract) -----------------
MAX_SESSIONS = 8
IDLE_TIMEOUT_S = 30 * 60          # reaper kills sessions idle longer than this
REAP_INTERVAL_S = 30
MAX_OUTPUT_BUFFER = 200_000       # chars of scrollback replayed on re-attach
MAX_WS_PAYLOAD = 1 * 1024 * 1024  # inbound frame cap
MAX_INPUT_CHUNK = 4_096           # per keyboard/message input write
MAX_EVENTS_TAIL = 500             # /api/agent/events tail
WS_READ_TIMEOUT_S = 60.0          # ping-supervised read deadline

_SECRET_ENV_PAT = re.compile(
    r"(TOKEN|SECRET|PASSWORD|PASSWD|PASSPHRASE|API_KEY|APIKEY|KEYFILE|"
    r"AWS_|AZURE_|GPG_|GH_|GITHUB_|SSH_AGENT|BNB_|OPENAI_|ANTHROPIC_)", re.I)
_KEEP_ENV = {"PATH", "HOME", "USER", "LOGNAME", "SHELL", "TERM", "TMPDIR", "TEMP", "TMP",
             "LANG", "LC_ALL", "LC_CTYPE", "SYSTEMROOT", "COMSPEC", "WINDIR", "USERPROFILE",
             "APPDATA", "LOCALAPPDATA", "PROGRAMFILES", "HOMEDRIVE", "HOMEPATH", "USERNAME",
             "COLORTERM", "WSL_DISTRO_NAME", "WSLENV", "COMPUTERNAME", "PATHEXT"}

_REDACT_PATTERNS = (
    re.compile(r"(Bearer\s+)[A-Za-z0-9._~+/=-]{12,}", re.I),
    re.compile(r"(token=)[A-Za-z0-9._~+/=-]{12,}", re.I),
    re.compile(r"(api[_-]?key\s*[:=]\s*)('?)[A-Za-z0-9._~/+=-]{12,}\2", re.I),
    re.compile(r"(sk-[A-Za-z0-9_]{10,})"),
    re.compile(r"(gh[pousr]_[A-Za-z0-9]{20,})"),
    re.compile(r"(AKIA[0-9A-Z]{12,})"),
)


def new_token(nbytes: int = 24) -> str:
    return secrets.token_urlsafe(nbytes)


def is_loopback(peer: str | None) -> bool:
    """True for 127.0.0.0/8, ::1 and unix-socket style peers."""
    if not peer:
        return False
    peer = peer.strip("[]")
    return peer in ("::1", "localhost", "") or peer.startswith("127.")


# ---- Stage 4: HTTP-level hardening primitives --------------------------------

def host_pinned(host_header: str, server_host: str = "127.0.0.1", server_port: int = 0) -> bool:
    """DNS-rebinding defense: the Host header must be a LOOPBACK LITERAL for
    this server (optionally with the port). A rebinding domain resolves to
    127.0.0.1 but arrives with Host=evil.com — refused before any handler runs.
    Empty Host (HTTP/1.0 clients, some local tools) is allowed: the TCP peer
    checks below still apply."""
    if not host_header:
        return True
    host = str(host_header).strip().lower()
    if host.startswith("["):                              # [::1]:8391
        host = host[1:].split("]", 1)[0] or host
    else:
        host = host.split(":", 1)[0]                      # strip port
    allowed = {"127.0.0.1", "localhost", "::1", ""}
    if server_host and server_host != "0.0.0.0":
        allowed.add(server_host.lower())
    return host in allowed


def same_origin_write(headers) -> bool:
    """CSRF defense for state-changing requests. A browser ALWAYS sends Origin
    on cross-site POSTs: require Origin authority == Host header (same-origin)
    and reject Sec-Fetch-Site: cross-site. Non-browser clients (curl, scripts,
    tests) send no Origin and no Sec-Fetch-Site — allowed."""
    origin = headers.get("Origin") or ""
    site = (headers.get("Sec-Fetch-Site") or "").lower()
    if site == "cross-site":
        return False
    if not origin:
        return True
    return origin_allowed(origin, headers.get("Host") or "")


def browser_write_content_type(headers) -> bool:
    """When a BROWSER performs the write (Origin present), the body must be
    declared application/json — a cross-site text/plain form/fetch body is the
    classic preflight-free CSRF payload. Non-browser clients may omit the
    header (the body is parsed as JSON regardless)."""
    if not (headers.get("Origin") or ""):
        return True
    return (headers.get("Content-Type") or "").split(";")[0].strip().lower() == "application/json"


def request_token(headers, params: dict | None = None, token: str = "") -> bool:
    """Bearer-token check for remote (non-loopback) access: X-AOBH-Token header,
    Authorization: Bearer …, or ?token= — constant-time compare."""
    if not token:
        return True
    presented = (headers.get("X-AOBH-Token") or "").strip()
    if not presented:
        authz = headers.get("Authorization") or ""
        if authz.lower().startswith("bearer "):
            presented = authz[7:].strip()
    if not presented and params:
        presented = str(params.get("token", ""))
    import hmac as _hmac
    return bool(presented) and _hmac.compare_digest(presented.encode(), token.encode())


def origin_allowed(origin: str, host_header: str) -> bool:
    """Empty Origin = non-browser client (allowed). Otherwise Origin's
    authority must match the server's own Host header (same-origin)."""
    if not origin:
        return True
    origin = origin.strip()
    m = re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://([^/?#]+)", origin)
    if not m:
        return False
    authority = m.group(1).lower().strip(".")
    host = (host_header or "").lower().strip(".")
    return bool(host) and authority == host


def child_env(extra: dict | None = None) -> dict:
    """Environment for spawned shells: drop credential-looking variables, keep
    the working set a shell needs. Values passed via ``extra`` override."""
    env = {}
    for k, v in os.environ.items():
        if k.upper() in _KEEP_ENV:
            env[k] = v
        elif _SECRET_ENV_PAT.search(k):
            continue                      # never hand secrets to a shell
        else:
            env[k] = v
    env.setdefault("TERM", "xterm-256color")
    env["AOBH_TERMINAL"] = "1"
    if extra:
        env.update({k: v for k, v in extra.items() if _SECRET_ENV_PAT.search(k) is None})
    return env


def redact(text: str, known_values: Iterable[str] = ()) -> str:
    """Mask known secret values + common credential patterns for LOG output."""
    out = str(text)
    for v in known_values:
        if v and len(v) >= 6:
            out = out.replace(v, "«redacted»")
    for pat in _REDACT_PATTERNS:
        out = pat.sub(lambda m: (m.group(1) or "") + "«redacted»", out)
    return out


def validate_cwd(cwd: str, fallback: str) -> str:
    """Operator may open a terminal in any local dir that EXISTS — it is their
    machine. The agent's scope rules are unrelated to this (the terminal is not
    an agent tool); this validation is only about not spawning into a bad path."""
    cand = (cwd or "").strip() or fallback
    cand = str(cand)
    if len(cand) > 512 or "\0" in cand:
        return fallback
    return cand if os.path.isdir(cand) else fallback


def alphanum(value: str, fallback: str, extra: str = "-_") -> str:
    """Restrict an id-ish string to a safe charset (injection defense in depth)."""
    allowed = set(string.ascii_letters + string.digits + extra)
    cleaned = "".join(c for c in (value or "") if c in allowed)
    return cleaned[:64] or fallback
