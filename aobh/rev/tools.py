"""tools.py — the five REV handlers (aobh.rev.tools.register).

Every target-facing request goes through the bridge with a 'REV ...' audit
note; the handlers orchestrate pull -> mine -> maps -> probe -> model and
speak the repo envelope. Scope refusals from the bridge are final and surface
as skipped-with-reason, never retried.
"""
from __future__ import annotations

from pathlib import Path
from typing import Callable
from urllib.parse import urlsplit

from aobh.rev import apiprobe, assets, jsmine, model


def _config_dir(engagement_dir: str | None) -> str:
    if engagement_dir:
        return engagement_dir
    from aobh.core.config import get_config
    return str(get_config().engagement_dir)


def _bridge():
    """Lazy bridge import (registry -> this package -> registry would cycle)."""
    from aobh.tools.registry import bridge_client
    return bridge_client()


def _send(url: str, method: str = "GET", body: str | None = None,
          note: str = "REV") -> dict:
    raw = apiprobe.build_raw(url, method, body)
    return _bridge().call("send_http_request",
                          {"raw_request": raw, "note": note,
                           "follow_redirects": "never"})


def register(engagement_dir: str | None) -> dict[str, Callable]:
    """Build the 5-rev-tool handler map over `engagement_dir`."""
    dir_ = _config_dir(engagement_dir)

    def _fetch(spec: dict) -> dict:
        return _send(spec.get("url", ""), note="REV asset pull")

    def rev_asset_pull(args: dict) -> dict:
        urls = args.get("urls") or []
        if not isinstance(urls, list) or not urls:
            return {"ok": False, "error": "no_urls",
                    "hint": "pass urls: [js/css bundle urls] — export from proxy history "
                            "(get_proxy_history) or sitemap; all sends stay bridge-scoped"}
        out = assets.pull_assets(dir_, [{"url": str(u)} for u in urls], _fetch,
                                 max_assets_override=args.get("max_assets"))
        out["sourcemaps_found"] = [p["source_map"] for p in out["pulled"] if p.get("source_map")]
        return {"ok": True, "data": out}

    def rev_sourcemap_fetch(args: dict) -> dict:
        entries = assets.get_asset(dir_, url=args.get("url"), kind="js")
        pending = [a for a in entries if a.get("source_map") and not a.get("recovered")]
        if args.get("url") and not pending:
            done = [a for a in entries if a.get("recovered")]
            return {"ok": False, "error": "no_pending_map",
                    "hint": "asset has no unhandled source-map reference"
                    + (f" (already recovered: {done[0]['recovered']})" if done else "")}
        results, candidates = [], []
        for a in pending[:10]:  # 10 maps per call — read, don't mirror
            r = assets.parse_sourcemap(dir_, a, _fetch)
            results.append(r)
            if r.get("ok"):
                candidates.append(r["finding_candidate"])
        return {"ok": True, "data": {"checked": len(pending), "results": results,
                                     "candidates": candidates}}

    def rev_js_mine(args: dict) -> dict:
        url = args.get("url")
        entries = assets.get_asset(dir_, url=url)
        if url and not entries:
            return {"ok": False, "error": "unknown_asset",
                    "hint": "asset not pulled yet — rev_asset_pull first"}
        todo = [a for a in entries if not a.get("mined")] or entries
        per_asset, all_candidates = [], []
        for a in todo[:25]:
            path = Path(dir_) / "rev" / "assets" / f"{a['sha256'][:16]}.{a['kind']}"
            if not path.exists():
                continue
            mined = jsmine.mine(path.read_text(encoding="utf-8", errors="replace"))
            ing = model.ingest_mining(dir_, a["url"], mined)
            per_asset.append({"url": a["url"], "kind": a["kind"],
                              "endpoints": len(mined["endpoints"]),
                              "params": len(mined["params"]),
                              "secrets": len(mined["secrets"]),
                              "role_gates": len(mined["role_gates"]),
                              "source_map": a.get("source_map"),
                              "model_delta": ing})
            all_candidates.extend(jsmine.candidates(mined))
            st = assets.load_state(dir_)
            for x in st["assets"]:
                if x["url"] == a["url"]:
                    x["mined"] = True
            assets.save_state(dir_, st)
        return {"ok": True, "data": {"assets": per_asset, "candidates": all_candidates,
                                     "note": "candidates are law-routed leads, not findings"}}

    def rev_api_probe(args: dict) -> dict:
        url = str(args.get("url") or "").strip()
        if not url:
            return {"ok": False, "error": "no_url",
                    "hint": "pass the endpoint url to probe (from rev_js_mine / coverage)"}
        probes = apiprobe.plan_probes(url)
        host = urlsplit(url).netloc
        ok, used = apiprobe.budget_spend(dir_, host, len(probes),
                                         max_probes=args.get("max_probes"))
        if not ok:
            return {"ok": False, "error": "budget_spent",
                    "hint": f"REV_PROBE_MAX reached on {host} (used {used}); "
                            "exhausted budgets block probing — never bypass"}
        results = []
        for p in probes:
            env = _send(p["url"], method=p["method"], body=p.get("body"),
                        note=f"REV probe {p['kind']} {p['method']}")
            if not isinstance(env, dict) or not env.get("ok"):
                results.append({"probe_id": p["id"], "kind": p["kind"],
                                "method": p["method"], "url": p["url"],
                                "status": None, "error": str(env.get("error", "bridge refused"))[:120]})
                continue
            d = env.get("data", {}) or {}
            results.append({"probe_id": p["id"], "kind": p["kind"], "method": p["method"],
                            "url": p["url"],
                            "status": d.get("status") or d.get("status_code"),
                            "headers": d.get("headers") or [],
                            "body_excerpt": str(d.get("response") or d.get("body") or "")[:400]})
            if p["kind"] == "baseline" and isinstance(results[-1]["status"], int) \
                    and 200 <= results[-1]["status"] < 500:
                model.mark_live(dir_, url)
        analysis = apiprobe.analyze(results)
        return {"ok": True, "data": {"host": host, "probes_sent": len(probes),
                                     "budget_used": used, "results": results,
                                     "analysis": analysis}}

    def rev_model(args: dict) -> dict:
        action = args.get("action", "show")
        if action == "reset":
            m = model.load(dir_)
            m.update({"endpoints": {}, "secrets": [], "role_gates": [],
                      "internal_hosts": []})
            model.save(dir_, m)
            return {"ok": True, "data": {"reset": True}}
        m = model.load(dir_)
        if action == "gaps":
            return {"ok": True, "data": {"gaps": model.gaps(m),
                                         "note": "feed gaps() into triage and daemon cycle prompts"}}
        if action == "render":
            return {"ok": True, "data": {"rendered": model.render(m)}}
        return {"ok": True, "data": {"model": m}}

    return {"rev_asset_pull": rev_asset_pull, "rev_sourcemap_fetch": rev_sourcemap_fetch,
            "rev_js_mine": rev_js_mine, "rev_api_probe": rev_api_probe,
            "rev_model": rev_model}
