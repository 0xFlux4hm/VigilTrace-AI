"""Layer 15 REV tests — offline only: JS mining determinism, asset store
with a fake fetcher, source-map recovery, probe planning/analysis, budgets,
the app model, and the tool envelopes (bridge-down gives clean errors).
"""
from __future__ import annotations

import json

import pytest

from aobh.rev import apiprobe, assets, jsmine, model
from aobh.rev import tools as rev_tools

JS = (
    "const API = 'https://t.example.com';\n"
    "fetch(API + '/api/v2/users/' + id);\n"
    "axios.post('/api/v2/checkout', {price: 1});\n"
    "var cfg = {apiKey: 'AKIA44QJZQEXAMPLE123', endpoint: '/webhooks/stripe'};\n"
    "const tok = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc123def456';\n"
    "if (user.role === 'admin') { showPanel(); }\n"
    "perms.permissions.includes('billing:write') && pay();\n"
    "//# sourceMappingURL=app.min.js.map\n"
    "fetch('/api/v1/search?q=' + q);\n"
    "const dev = 'https://dev.t.example.com/internal';\n"
    "query Users { users { id } }\n"
)

MAP_DOC = {
    "version": 3,
    "sources": ["../src/app/api.js", "../src/app/checkout.js"],
    "sourcesContent": ["export const API = '/api/v2';\n", "export function pay(){}\n"],
}


def _fake_fetcher(body: str, status: int = 200):
    def fetch(spec: dict) -> dict:
        return {"ok": True, "data": {"status": status, "response": body,
                                     "headers": [["content-type", "application/javascript"]]}}
    return fetch


# ---------- jsmine ----------

def test_mine_extracts_endpoints_params():
    m = jsmine.mine(JS)
    assert "/api/v2/checkout" in m["endpoints"]
    assert any(e.startswith("/api/v1/search") for e in m["endpoints"])
    assert "/webhooks/stripe" in m["endpoints"]
    assert "q" in m["params"]
    assert m["graphql"]["present"] is True


def test_mine_secret_battery_is_masked():
    m = jsmine.mine(JS)
    kinds = {s["kind"] for s in m["secrets"]}
    assert {"aws_access_key_id", "jwt_literal"} <= kinds
    for s in m["secrets"]:
        assert s["preview"].endswith(")") and "…" in s["preview"]
        full = {"AKIA44QJZQEXAMPLE123", "eyJhbGciOiJIUzI1NiJ9"}
        assert not any(f in s["preview"] for f in full)


def test_mine_role_gates_and_maps():
    m = jsmine.mine(JS)
    gates = {g["gate"] for g in m["role_gates"]}
    assert "admin" in gates and "billing:write" in gates
    assert m["source_maps"] == ["app.min.js.map"]
    assert any("dev." in h for h in m["internal_hosts"])


def test_candidates_are_law_routed():
    c = jsmine.candidates(jsmine.mine(JS))
    kinds = [x["kind"] for x in c]
    assert kinds.count("secrets_exposure") >= 1
    assert any("report_only" in x["next"] for x in c if x["kind"] == "secrets_exposure")
    assert any("canary" in x["next"] for x in c if x["kind"] == "privilege_escalation")
    assert any("rev_api_probe" in x["next"] for x in c if x["kind"] == "shadow_endpoint")


# ---------- asset store ----------

def test_pull_assets_dedupes_and_detects_maps(tmp_path):
    out = assets.pull_assets(str(tmp_path), [{"url": "https://t.example.com/app.min.js"},
                                             {"url": "https://t.example.com/app.min.js"}],
                             _fake_fetcher(JS))
    assert len(out["pulled"]) == 1 and out["count"] == 1
    assert out["pulled"][0]["source_map"] == "app.min.js.map"
    assert out["skipped"][0]["reason"] == "already pulled"


def test_asset_budget_is_enforced(tmp_path):
    out = assets.pull_assets(str(tmp_path),
                             [{"url": f"https://t.example.com/{i}.js"} for i in range(5)],
                             _fake_fetcher(JS), max_assets_override=2)
    assert out["count"] == 2
    assert all(s["reason"].startswith("asset budget") for s in out["skipped"][2:])


def test_fetch_refusal_skips_with_reason(tmp_path):
    def refused(spec):
        return {"ok": False, "error": "scope_refusal"}
    out = assets.pull_assets(str(tmp_path), [{"url": "https://x.example.com/a.js"}], refused)
    assert out["pulled"] == [] and "scope_refusal" in out["skipped"][0]["reason"]


def test_sourcemap_recovery_writes_files(tmp_path):
    assets.pull_assets(str(tmp_path), [{"url": "https://t.example.com/app.min.js"}],
                       _fake_fetcher(JS))
    entry = assets.get_asset(str(tmp_path), kind="js")[0]
    r = assets.parse_sourcemap(str(tmp_path), entry,
                               _fake_fetcher(json.dumps(MAP_DOC), 200))
    assert r["ok"] and len(r["files_written"]) == 2
    assert r["finding_candidate"]["kind"] == "info_disclosure"
    assert len(assets.get_asset(str(tmp_path), kind="js")[0]["recovered"]) == 2


# ---------- api probe ----------

def test_plan_probes_battery_shape():
    probes = apiprobe.plan_probes("https://t.example.com/api/v2/users")
    kinds = [p["kind"] for p in probes]
    assert kinds[0] == "options_preflight" and kinds[1] == "baseline"
    assert kinds.count("method_walk") == 4
    assert "malformed_body" in kinds and "bogus_param" in kinds
    raw = apiprobe.build_raw("https://t.example.com/api/x?a=1", "POST", body='{"a":1}')
    assert raw.startswith("POST /api/x?a=1 HTTP/1.1\r\nHost: t.example.com")
    assert "Content-Length: 7" in raw


def test_analyze_classifies_leaks_and_methods():
    results = [
        {"probe_id": "rev-opt", "kind": "options_preflight", "status": 200,
         "headers": [["Allow", "GET, POST"]], "url": "u"},
        {"probe_id": "rev-m0", "kind": "method_walk", "method": "POST", "status": 200, "url": "u"},
        {"probe_id": "rev-m1", "kind": "method_walk", "method": "PUT", "status": 405, "url": "u"},
        {"probe_id": "rev-mal", "kind": "malformed_body", "status": 500, "url": "u",
         "body_excerpt": "Traceback (most recent call last):\n  File '/app/main.py'"},
    ]
    a = apiprobe.analyze(results)
    assert a["allowed_methods"] == ["GET", "POST"]
    assert len(a["hidden_method_hints"]) == 1
    assert a["error_leaks"] and a["error_leaks"][0]["sign"].startswith("Traceback")
    kinds = {c["kind"] for c in a["candidates"]}
    assert {"info_disclosure", "shadow_endpoint"} <= kinds


def test_probe_budget_ledger(tmp_path):
    ok, used = apiprobe.budget_spend(str(tmp_path), "t.example.com", 5, max_probes=8)
    assert ok and used == 5
    ok, used = apiprobe.budget_spend(str(tmp_path), "t.example.com", 5, max_probes=8)
    assert ok is False and used == 5  # refused, nothing spent


# ---------- app model ----------

def test_model_ingest_and_gaps(tmp_path):
    m = jsmine.mine(JS)
    r = model.ingest_mining(str(tmp_path), "https://t.example.com/app.min.js", m)
    assert r["new_endpoints"] >= 3
    r2 = model.ingest_mining(str(tmp_path), "https://t.example.com/app.min.js", m)
    assert r2["new_endpoints"] == 0  # idempotent
    gaps = model.gaps(model.load(str(tmp_path)))
    assert any("never probe-confirmed" in g for g in gaps)
    assert any("report_only" in g for g in gaps)
    rendered = model.render(model.load(str(tmp_path)))
    assert "[mined]" in rendered and "REV app model" in rendered


def test_mark_live_clears_gap(tmp_path):
    model.ingest_mining(str(tmp_path), "https://t.example.com/app.min.js",
                        jsmine.mine(JS))
    target = sorted(model.load(str(tmp_path))["endpoints"])[0]
    model.mark_live(str(tmp_path), target)
    assert not any(g.startswith(target) for g in model.gaps(model.load(str(tmp_path))))


# ---------- tool envelopes (bridge-down = clean refusal) ----------

def test_rev_tools_offline_envelopes(tmp_path, monkeypatch):
    monkeypatch.setenv("BURP_BRIDGE_URL", "http://127.0.0.1:1")
    monkeypatch.setenv("BURP_BRIDGE_TOKEN", "x" * 16)
    monkeypatch.setenv("ATAP_ENGAGEMENT_DIR", str(tmp_path))
    from aobh.tools import registry
    registry.reset()
    # bridge-dependent tools: BridgeError raised inside the handler, turned
    # into the clean envelope by dispatch (same contract as every bridge tool)
    r = registry.dispatch("rev_asset_pull", {"urls": []})
    assert r["ok"] is False and r["error"] == "no_urls"
    r = registry.dispatch("rev_asset_pull", {"urls": ["https://t.example.com/a.js"]})
    assert r["ok"] is False and r.get("hint")
    r = registry.dispatch("rev_api_probe", {"url": "https://t.example.com/api/x"})
    assert r["ok"] is False and r.get("hint")
    # offline tools work at handler level, no bridge needed
    h = rev_tools.register(str(tmp_path))
    r = h["rev_js_mine"]({"url": "https://t.example.com/none.js"})
    assert r["ok"] is False and r["error"] == "unknown_asset"
    r = h["rev_sourcemap_fetch"]({"url": "https://t.example.com/a.js"})
    assert r["ok"] is False and r["error"] == "no_pending_map"
    r = h["rev_model"]({"action": "render"})
    assert r["ok"] and "REV app model" in r["data"]["rendered"]
    r = h["rev_model"]({"action": "gaps"})
    assert r["ok"] and isinstance(r["data"]["gaps"], list)
    r = h["rev_model"]({"action": "render"})
    assert r["ok"] and "REV app model" in r["data"]["rendered"]
    r = h["rev_model"]({"action": "gaps"})
    assert r["ok"] and isinstance(r["data"]["gaps"], list)
