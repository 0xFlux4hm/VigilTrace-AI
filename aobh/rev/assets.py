"""assets.py — the REV asset store (Layer 15).

Pulls in-scope assets through the bridge (scope-gated, annotated), stores
them content-addressed under ``rev/assets/`` with a manifest
(``rev_assets.json``), and recovers source maps into ``rev/recovered/``.
The fetcher is injectable: production wraps the bridge, tests inject a fake.
Budget: ``REV_ASSET_MAX`` assets per engagement (default 100) — reverse
engineering reads the target's public surface, it does not mirror it.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path

STATE = "rev_assets.json"
_ASSET_CAP_RE = re.compile(r"[^A-Za-z0-9._-]+")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def load_state(dir_: str | Path) -> dict:
    p = Path(dir_) / STATE
    if p.exists():
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {"assets": [], "count": 0}


def save_state(dir_: str | Path, st: dict) -> None:
    p = Path(dir_) / STATE
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(st, indent=2, sort_keys=True), encoding="utf-8")
    os.replace(tmp, p)


def max_assets() -> int:
    try:
        return int(os.environ.get("REV_ASSET_MAX", "100"))
    except ValueError:
        return 100


def _kind(url: str, content_type: str) -> str:
    u = url.lower()
    if u.endswith(".map") or "sourceMappingURL" in url:
        return "map"
    if u.endswith(".js") or "javascript" in content_type.lower():
        return "js"
    if u.endswith(".css") or "text/css" in content_type.lower():
        return "css"
    if u.endswith(".json") or "json" in content_type.lower():
        return "json"
    return "other"


def extract_response(envelope: dict) -> dict:
    """Bridge send envelope -> {status, body, content_type} (tamper shape)."""
    d = envelope.get("data", {}) if isinstance(envelope, dict) else {}
    body = d.get("response") or d.get("body") or d.get("text") or ""
    status = d.get("status") or d.get("status_code") or 0
    ctype = ""
    headers = d.get("headers") or []
    if isinstance(headers, list):
        for h in headers:
            if isinstance(h, (list, tuple)) and len(h) >= 2 \
                    and str(h[0]).lower() == "content-type":
                ctype = str(h[1])
    elif isinstance(headers, dict):
        for k, v in headers.items():
            if str(k).lower() == "content-type":
                ctype = str(v)
    return {"status": int(status or 0), "body": str(body), "content_type": ctype}


def pull_assets(dir_: str | Path, specs: list[dict], fetcher, max_assets_override: int | None = None) -> dict:
    """Pull assets. Each spec: {url} — the fetcher returns a bridge envelope.

    A cap, a refused fetch, or a non-2xx all skip with a reason; nothing is
    retried silently. Scope refusals from the bridge are final.
    """
    cap = max_assets_override if max_assets_override is not None else max_assets()
    st = load_state(dir_)
    pulled, skipped = [], []
    for spec in specs or []:
        url = str(spec.get("url") or "").strip()
        if not url:
            skipped.append({"url": "", "reason": "missing url"})
            continue
        if st["count"] >= cap:
            skipped.append({"url": url, "reason": f"asset budget spent ({cap})"})
            continue
        if any(a["url"] == url for a in st["assets"]):
            skipped.append({"url": url, "reason": "already pulled"})
            continue
        env = fetcher(spec)
        if not isinstance(env, dict) or not env.get("ok"):
            skipped.append({"url": url, "reason": f"fetch refused: {str((env or {}).get('error', 'no envelope'))[:120]}"})
            continue
        resp = extract_response(env)
        if not (200 <= resp["status"] < 300) or not resp["body"]:
            skipped.append({"url": url, "reason": f"status {resp['status']} or empty body"})
            continue
        sha = hashlib.sha256(resp["body"].encode("utf-8", "replace")).hexdigest()
        kind = _kind(url, resp["content_type"])
        adir = Path(dir_) / "rev" / "assets"
        adir.mkdir(parents=True, exist_ok=True)
        (adir / f"{sha[:16]}.{kind}").write_text(resp["body"], encoding="utf-8")
        sm = None
        if kind == "js":
            m = re.search(r"//[#@]\s*sourceMappingURL=(\S+)", resp["body"])
            sm = m.group(1) if m else None
        st["assets"].append({"url": url, "sha256": sha, "bytes": len(resp["body"]),
                             "kind": kind, "pulled_at": _now(), "source_map": sm,
                             "mined": False, "recovered": []})
        st["count"] += 1
        pulled.append({"url": url, "kind": kind, "bytes": len(resp["body"]),
                       "source_map": sm})
    save_state(dir_, st)
    return {"pulled": pulled, "skipped": skipped, "count": st["count"], "cap": cap}


def get_asset(dir_: str | Path, url: str | None = None, kind: str | None = None) -> list[dict]:
    """Manifest entries (optionally filtered); content lives on disk."""
    st = load_state(dir_)
    out = st["assets"]
    if url:
        out = [a for a in out if a["url"] == url]
    if kind:
        out = [a for a in out if a["kind"] == kind]
    return out


def parse_sourcemap(dir_: str | Path, asset: dict, fetcher) -> dict:
    """Fetch + parse one asset's source map; recover sourcesContent files.

    An exposed map is itself an info-disclosure finding candidate AND testing
    material — both at once, which is the honest reading.
    """
    map_url = asset.get("source_map")
    if not map_url:
        raise ValueError(f"asset {asset['url']} has no source-map reference")
    env = fetcher({"url": map_url})
    if not isinstance(env, dict) or not env.get("ok"):
        return {"ok": False, "error": f"map fetch refused: {str((env or {}).get('error', ''))[:120]}",
                "map_url": map_url}
    resp = extract_response(env)
    try:
        doc = json.loads(resp["body"])
    except Exception as e:
        return {"ok": False, "error": f"map is not JSON: {e}", "map_url": map_url}
    sources = [str(s) for s in doc.get("sources") or []]
    contents = doc.get("sourcesContent")
    written = []
    if isinstance(contents, list) and contents:
        rdir = Path(dir_) / "rev" / "recovered"
        rdir.mkdir(parents=True, exist_ok=True)
        for src, content in zip(sources, contents):
            if not isinstance(content, str) or not content:
                continue
            safe = _ASSET_CAP_RE.sub("_", src.strip("/"))[-80:] or "source.js"
            safe = f"{hashlib.sha256(src.encode()).hexdigest()[:8]}-{safe}"
            (rdir / safe).write_text(content, encoding="utf-8")
            written.append(safe)
    st = load_state(dir_)
    for a in st["assets"]:
        if a["url"] == asset["url"]:
            a["recovered"] = written
    save_state(dir_, st)
    return {"ok": True, "map_url": map_url, "sources": sources[:100],
            "files_written": written,
            "finding_candidate": {
                "kind": "info_disclosure",
                "detail": f"source map exposed at {map_url} "
                          f"({len(sources)} sources, {len(written)} recovered)",
                "next": "validate_finding — exposed .map files disclose internal "
                        "paths/logic; re-mine recovered sources for endpoints/secrets"}}
