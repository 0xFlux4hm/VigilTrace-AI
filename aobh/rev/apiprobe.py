"""apiprobe.py — budgeted API-surface probing (Layer 15).

Turns mined endpoints into a small, budgeted probe battery (OPTIONS method
discovery, method walk, malformed-body error elicitation, bogus-param diff),
sends every probe through the bridge with a 'REV probe' note, and classifies
the results: allowed methods, unexpectedly-live methods, error-schema leaks,
server fingerprints. Budget: ``REV_PROBE_MAX`` probes per host per engagement
(default 40) — exhausted budget blocks REV probing like every other budget.

The planner and analyzer are pure and offline-testable; the tool handler
does the sending.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from urllib.parse import urlsplit

METHOD_WALK = ("POST", "PUT", "PATCH", "DELETE")  # GET is the baseline
USER_AGENT = "AOBH-REV/1.0"

# error bodies that disclose internals (info-disclosure candidates)
_LEAK_SIGNS = (
    "Traceback (most recent call last)",
    "Werkzeug",
    "at java.",
    "SqlException",
    "SQLException",
    "at System.",
    "at Object.<anonymous>",
    "stack trace",
    "stackTrace",
)


def build_raw(url: str, method: str = "GET", body: str | None = None,
              headers_extra: list[tuple] | None = None) -> str:
    """One raw HTTP/1.1 request text (the bridge sends raw requests)."""
    s = urlsplit(url)
    path = s.path or "/"
    if s.query:
        path += "?" + s.query
    lines = [f"{method} {path} HTTP/1.1", f"Host: {s.netloc}",
             f"User-Agent: {USER_AGENT}", "Accept: */*", "Connection: close"]
    for k, v in (headers_extra or []):
        lines.append(f"{k}: {v}")
    if body is not None:
        lines.append("Content-Type: application/json")
        lines.append(f"Content-Length: {len(body.encode('utf-8'))}")
        lines.append("")
        lines.append(body)
    else:
        lines.append("")
        lines.append("")
    return "\r\n".join(lines)


def plan_probes(url: str) -> list[dict]:
    """The battery: 8 probes max per endpoint — small and surgical."""
    probes = [{"id": "rev-opt", "kind": "options_preflight", "method": "OPTIONS", "url": url},
              {"id": "rev-get", "kind": "baseline", "method": "GET", "url": url}]
    for i, m in enumerate(METHOD_WALK):
        probes.append({"id": f"rev-m{i}", "kind": "method_walk", "method": m, "url": url})
    probes.append({"id": "rev-mal", "kind": "malformed_body", "method": "POST", "url": url,
                   "body": '{"revprobe": '})
    sep = "&" if "?" in url else "?"
    probes.append({"id": "rev-bogus", "kind": "bogus_param",
                   "method": "GET", "url": f"{url}{sep}revprobe=bh8k2"})
    return probes


def analyze(results: list[dict]) -> dict:
    """Classify probe results into candidates (never claims, only candidates)."""
    out = {"allowed_methods": [], "hidden_method_hints": [], "error_leaks": [],
           "server_hints": [], "candidates": []}
    for r in results or []:
        kind = r.get("kind")
        status = r.get("status")
        headers = {}
        if isinstance(r.get("headers"), list):
            headers = {str(k).lower(): str(v) for k, v in r["headers"]
                       if isinstance(k, str)}
        elif isinstance(r.get("headers"), dict):
            headers = {str(k).lower(): str(v) for k, v in r["headers"].items()}
        body = str(r.get("body_excerpt") or "")

        if kind == "options_preflight":
            allow = headers.get("allow") or headers.get("access-control-allow-methods")
            if allow:
                out["allowed_methods"] = sorted({m.strip().upper()
                                                 for m in allow.split(",") if m.strip()})
        elif kind == "method_walk" and isinstance(status, int):
            m = r.get("method")
            if 200 <= status < 300:
                out["hidden_method_hints"].append(
                    {"method": m, "status": status, "url": r.get("url")})
        if isinstance(status, int) and 200 <= status < 300:
            for k in ("server", "x-powered-by"):
                if headers.get(k) and headers[k] not in out["server_hints"]:
                    out["server_hints"].append(headers[k])
        for sig in _LEAK_SIGNS:
            if sig in body:
                out["error_leaks"].append({"probe_id": r.get("probe_id"),
                                           "status": status,
                                           "sign": sig, "url": r.get("url")})
                break

    for e in out["error_leaks"]:
        out["candidates"].append({
            "kind": "info_disclosure", "detail": f"error body discloses internals "
            f"({e['sign']}) on {e['url']} [probe {e['probe_id']}]",
            "next": "capture full response via bridge get_response, then validate_finding"})
    for h in out["hidden_method_hints"]:
        out["candidates"].append({
            "kind": "shadow_endpoint", "detail": f"{h['method']} answered {h['status']} "
            f"on {h['url']} — endpoint live on an unexpected verb",
            "next": "tamper:authz through a canary session before calling it a finding — "
                    "a 200 alone is not authorization proof"})
    return out


# ---------------------------------------------------------------- budget ----

def _load_budget(dir_: str | Path) -> dict:
    p = Path(dir_) / "rev_state.json"
    if p.exists():
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {"hosts": {}}


def budget_spend(dir_: str | Path, host: str, n: int, max_probes: int | None = None) -> tuple[bool, int]:
    """Reserve n probes on host. False = budget spent (used returned)."""
    max_probes = max_probes if max_probes is not None else int(os.environ.get("REV_PROBE_MAX", "40"))
    st = _load_budget(dir_)
    entry = st.setdefault("hosts", {}).setdefault(host, {"probes": 0})
    used = int(entry.get("probes", 0))
    if used + n > max_probes:
        return False, used
    entry["probes"] = used + n
    p = Path(dir_) / "rev_state.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(st, indent=2, sort_keys=True), encoding="utf-8")
    os.replace(tmp, p)
    return True, used + n


def budget_used(dir_: str | Path) -> dict:
    return _load_budget(dir_).get("hosts", {})
