"""model.py — the REV app model (Layer 15).

The structured understanding of the target built from reverse engineering:
endpoint -> params -> sources -> live-confirmation, plus mined secrets /
role gates / internal hosts as candidate lists. Lives in the engagement dir
(``rev_model.json``), merges across sessions, and feeds the veteran
prioritizer and daemon cycle prompts through ``gaps()``.
"""
from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urljoin

STATE = "rev_model.json"
_IDLIKE = ("id", "uid", "uuid", "user_id", "account_id", "order_id", "org_id",
           "team_id", "doc_id", "file_id", "message_id", "invoice_id")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def load(dir_: str | Path) -> dict:
    p = Path(dir_) / STATE
    if p.exists():
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {"target": "", "endpoints": {}, "secrets": [], "role_gates": [],
            "internal_hosts": [], "updated_at": None}


def save(dir_: str | Path, model: dict) -> None:
    model["updated_at"] = _now()
    p = Path(dir_) / STATE
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(model, indent=2, sort_keys=True), encoding="utf-8")
    os.replace(tmp, p)


def merge_endpoint(model: dict, url: str, params: list[str] | None = None,
                   source: str = "js") -> bool:
    """Insert/merge one endpoint. Returns True if newly added."""
    eps = model.setdefault("endpoints", {})
    entry = eps.get(url)
    added = entry is None
    if entry is None:
        entry = {"params": [], "sources": [], "confirmed_live": False,
                 "first_seen": _now()}
        eps[url] = entry
    for p in params or []:
        if p not in entry["params"]:
            entry["params"].append(p)
    if source and source not in entry["sources"]:
        entry["sources"].append(source)
    return added


def ingest_mining(dir_: str | Path, base_url: str, mined: dict) -> dict:
    """Fold jsmine output for one asset into the model."""
    model = load(dir_)
    model.setdefault("target", base_url)
    new_eps = 0
    for path in mined.get("endpoints", []):
        try:
            url = urljoin(base_url, path)
        except Exception:
            continue
        if merge_endpoint(model, url, params=mined.get("params", []), source="js"):
            new_eps += 1
    model.setdefault("secrets", [])
    for s in mined.get("secrets", []):
        key = (s["kind"], s["preview"])
        if key not in {(x["kind"], x["preview"]) for x in model["secrets"]}:
            model["secrets"].append(s)
    model.setdefault("role_gates", [])
    for g in mined.get("role_gates", []):
        if g not in model["role_gates"]:
            model["role_gates"].append(g)
    model.setdefault("internal_hosts", [])
    for h in mined.get("internal_hosts", []):
        if h not in model["internal_hosts"]:
            model["internal_hosts"].append(h)
    save(dir_, model)
    return {"new_endpoints": new_eps, "endpoints_total": len(model["endpoints"]),
            "secrets_total": len(model["secrets"]),
            "role_gates_total": len(model["role_gates"])}


def mark_live(dir_: str | Path, url: str) -> None:
    model = load(dir_)
    entry = model.get("endpoints", {}).get(url)
    if entry is not None:
        entry["confirmed_live"] = True
        save(dir_, model)


def gaps(model: dict) -> list[str]:
    """What the model does not yet explain — feeds daemon cycles and triage."""
    out = []
    for url, e in sorted((model.get("endpoints") or {}).items()):
        if not e.get("confirmed_live"):
            out.append(f"{url} — mined from JS, never probe-confirmed (rev_api_probe)")
    for url, e in sorted((model.get("endpoints") or {}).items()):
        idp = [p for p in e.get("params", [])
               if any(p == k or p.endswith("_" + k) for k in _IDLIKE)]
        if idp and not e.get("confirmed_live"):
            continue  # already queued above
        if idp:
            out.append(f"{url} — ID-like params ({', '.join(idp[:3])}) live; "
                       "id_scheme unclassified — tamper:identity with canaries")
    if model.get("secrets"):
        out.append(f"{len(model['secrets'])} secret candidates unvalidated "
                   "(report_only — validate_finding)")
    return out[:50]


def render(model: dict) -> str:
    lines = [f"# REV app model — {model.get('target') or 'unknown target'}",
             f"updated: {model.get('updated_at')}",
             f"endpoints: {len(model.get('endpoints', {}))} "
             f"({sum(1 for e in model.get('endpoints', {}).values() if e.get('confirmed_live'))} confirmed live)",
             f"secret candidates: {len(model.get('secrets', []))} (report_only) · "
             f"role gates: {len(model.get('role_gates', []))} · "
             f"internal hosts: {len(model.get('internal_hosts', []))}",
             ""]
    for url, e in sorted((model.get("endpoints") or {}).items())[:40]:
        live = "live" if e.get("confirmed_live") else "mined"
        params = f" params={','.join(e['params'][:6])}" if e.get("params") else ""
        lines.append(f"- [{live}] {url}{params}")
    if len(model.get("endpoints", {})) > 40:
        lines.append(f"- … {len(model['endpoints']) - 40} more in rev_model.json")
    return "\n".join(lines)
