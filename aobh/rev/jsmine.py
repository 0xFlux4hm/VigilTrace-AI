"""jsmine.py — offline JS analysis (Layer 15).

Deterministic, dependency-free mining of what client JavaScript tells about
the target: endpoints, parameter names, leaked credentials, client-side role
gates, source-map references, GraphQL usage, internal host hints. This reads
only what the target serves to every visitor — but the *use* of what it
finds is governed by the repo laws: secrets are report-only, client gates
are not server authorization, and every candidate still routes through
``validate_finding``.
"""
from __future__ import annotations

import re

# quoted path strings — candidate API endpoints
_STRPATH = re.compile(r"""["'`](/[A-Za-z0-9_\-./:@?&=%{}~]{2,120})["'`]""")
_STATIC_EXT = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".css", ".woff",
               ".woff2", ".ttf", ".eot", ".otf", ".mp4", ".webm", ".webp", ".map",
               ".pdf", ".zip", ".min.js.map")

# parameter names, from query strings and standard accessor calls
_QPARAM = re.compile(r"[?&]([A-Za-z_][A-Za-z0-9_]{0,40})=")
_ACCESSOR = re.compile(
    r"""(?:params|searchParams|query|qs|payload|body)\.get\(\s*["']([A-Za-z_][A-Za-z0-9_]{0,40})["']""")

# credential battery — every hit is a REPORT-ONLY candidate
_SECRET_BATTERY = (
    ("aws_access_key_id", r"AKIA[0-9A-Z]{16}"),
    ("stripe_live_key", r"(?:sk|pk|rk)_live_[A-Za-z0-9]{16,}"),
    ("openai_style_key", r"sk-[A-Za-z0-9]{20,}"),
    ("google_api_key", r"AIza[0-9A-Za-z_\-]{30,}"),
    ("slack_token", r"xox[abposr]-[A-Za-z0-9\-]{10,}"),
    ("jwt_literal", r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{5,}"),
    ("private_key_block", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
    ("firebase_url", r"[a-z0-9][a-z0-9\-]{2,30}\.firebaseio\.com"),
    ("assigned_credential",
     r"(?i)(?:api[_-]?key|apikey|client[_-]?secret|access[_-]?token|auth[_-]?token|secret[_-]?key|password)"
     r"""\s*[:=]\s*["'][A-Za-z0-9_\-./+=]{12,}["']"""),
    ("bearer_literal", r"Bearer\s+[A-Za-z0-9_\-./+=]{20,}"),
)
_SECRET_RES = tuple((k, re.compile(p)) for k, p in _SECRET_BATTERY)

# client-side authorization gates — hints, never proof
_ROLE_EQ = re.compile(
    r"""(?:role|userRole|user_role|isAdmin|is_admin)\s*={2,3}\s*["']([A-Za-z0-9_]{3,24})["']""")
_PERM_INCL = re.compile(
    r"""permissions?\s*\.\s*includes\(\s*["']([A-Za-z0-9_:.]{3,40})["']""")

_SM = re.compile(r"//[#@]\s*sourceMappingURL=(\S+)")
_GQL = re.compile(r"\b(?:query|mutation|subscription)\s+[A-Za-z_]")
_INT_HOST = re.compile(
    r"""(?:https?:)?//[A-Za-z0-9_.-]*(?:dev|test|stage|staging|uat|preprod|internal|intranet|localhost|127\.0\.0\.1)[A-Za-z0-9_.-]*(?:[:/][^\s"'`)]{0,60})?""",
    re.I)


def _mask(text: str) -> str:
    return f"{text[:8]}…(len {len(text)})"


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _is_endpoint(path: str) -> bool:
    if path.startswith("//"):
        return False
    if path.lower().endswith(_STATIC_EXT):
        return False
    return any(c.isalpha() for c in path)


def mine(js_text: str) -> dict:
    """Mine one JS asset. Deterministic; every regex hit is reproducible."""
    endpoints: set[str] = set()
    for m in _STRPATH.finditer(js_text):
        if _is_endpoint(m.group(1)):
            endpoints.add(m.group(1))
    params: set[str] = set()
    for rx in (_QPARAM, _ACCESSOR):
        for m in rx.finditer(js_text):
            params.add(m.group(1))
    secrets = []
    seen: set[tuple] = set()
    for kind, rx in _SECRET_RES:
        for m in rx.finditer(js_text):
            line = _line_of(js_text, m.start())
            key = (kind, m.group(0)[:24])
            if key in seen:
                continue
            seen.add(key)
            secrets.append({"kind": kind, "line": line, "preview": _mask(m.group(0))})
    role_gates = []
    for rx in (_ROLE_EQ, _PERM_INCL):
        for m in rx.finditer(js_text):
            role_gates.append({"gate": m.group(1), "line": _line_of(js_text, m.start())})
    source_maps = list(dict.fromkeys(_SM.findall(js_text)))
    internal_hosts = list(dict.fromkeys(_INT_HOST.findall(js_text)))[:20]
    return {
        "endpoints": sorted(endpoints)[:200],
        "params": sorted(params)[:100],
        "secrets": secrets[:50],
        "role_gates": role_gates[:50],
        "source_maps": source_maps[:20],
        "internal_hosts": internal_hosts,
        "graphql": {"present": bool(_GQL.search(js_text)),
                    "operations": len(_GQL.findall(js_text))},
        "stats": {"bytes": len(js_text), "lines": js_text.count("\n") + 1},
    }


def candidates(mined: dict) -> list[dict]:
    """Turn mining output into ranked, law-routed next steps."""
    out: list[dict] = []
    for s in mined.get("secrets", []):
        out.append({"kind": "secrets_exposure", "detail": f"{s['kind']} line {s['line']} ({s['preview']})",
                    "next": "validate_finding candidate — secrets are report_only: never use, "
                            "never exfiltrate, never brute-force"})
    for sm in mined.get("source_maps", []):
        out.append({"kind": "info_disclosure", "detail": f"source map ref {sm}",
                    "next": "rev_sourcemap_fetch — recovered sources are finding material AND "
                            "testing material (exposed maps are a finding candidate themselves)"})
    for g in mined.get("role_gates", []):
        out.append({"kind": "privilege_escalation", "detail": f"client gate {g['gate']} line {g['line']}",
                    "next": "client gate != server authorization — probe server-side enforcement "
                            "through a canary account, then tamper:authz"})
    n = len(mined.get("endpoints", []))
    if n:
        out.append({"kind": "shadow_endpoint", "detail": f"{n} endpoints mined from JS",
                    "next": "cross-check against coverage.json, then rev_api_probe the "
                            "unregistered ones (REV_PROBE_MAX per host)"})
    return out
