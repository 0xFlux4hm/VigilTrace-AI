#!/usr/bin/env python3
"""Lab-fallback regression tests — ATAP_ALLOW_DIRECT=1 keeps a LOCAL LAB run
alive when Burp is down, without ever becoming a scope bypass.

Pins the dress-rehearsal bugs (M-20261207-9EC2):
  * send_http_request / get_scope were routed through the generic bridge call(),
    so the carefully-built direct fallback was unreachable from the agent path;
  * the fallback must enforce scope LOCALLY (the extension normally gates sends)
    and fail closed on an empty/corrupt registry;
  * proxy-only tools stay bridge-only.
"""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from aobh.core.authz import ScopeRegistry
from aobh.core.bridge import BridgeClient
from aobh.tools import registry


@pytest.fixture()
def lab(tmp_path, monkeypatch):
    """One local target server + a seeded engagement scope registry + a dead
    bridge (so the fallback path is actually taken)."""
    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            body = json.dumps({"served": True, "path": self.path}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, fmt, *args):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    target = f"http://127.0.0.1:{srv.server_address[1]}"

    monkeypatch.setenv("ATAP_ENGAGEMENT_DIR", str(tmp_path))
    reg = ScopeRegistry(tmp_path / "scope.json")
    reg.add(target + "/", added_from="lab test authorization")
    reg.save()

    dead = BridgeClient(base="http://127.0.0.1:1", token="x", allow_direct=True)
    monkeypatch.setattr(registry, "_bridge_client", dead)
    yield target, tmp_path
    srv.shutdown()
    srv.server_close()
    registry.reset()


def test_proxy_history_stays_bridge_only(lab, monkeypatch):
    monkeypatch.setenv("ATAP_ALLOW_DIRECT", "1")
    out = registry.dispatch("get_proxy_history", {"limit": 10})
    assert out["ok"] is False and "unreachable" in out["error"]


def test_get_scope_served_from_local_registry(lab, monkeypatch):
    target, _ = lab
    monkeypatch.setenv("ATAP_ALLOW_DIRECT", "1")
    out = registry.dispatch("get_scope", {"check_urls": [target + "/api", "http://example.net/"]})
    assert out["ok"] is True and out["data"]["source"] == "local_scope_registry"
    checks = {c["url"]: c["in_scope"] for c in out["data"]["checks"]}
    assert checks[target + "/api"] is True and checks["http://example.net/"] is False


def test_send_direct_in_scope_is_flagged(lab, monkeypatch):
    target, _ = lab
    monkeypatch.setenv("ATAP_ALLOW_DIRECT", "1")
    out = registry.dispatch("send_http_request",
                            {"url": target + "/probe", "method": "GET", "note": "lab"})
    assert out["ok"] is True, out
    assert out["data"]["transport"] == "direct" and out["data"]["status"] == 200
    assert json.loads(out["data"]["body"])["path"] == "/probe"
    assert "not Burp-proxied" in out.get("note", "")


def test_send_out_of_scope_refused(lab, monkeypatch):
    monkeypatch.setenv("ATAP_ALLOW_DIRECT", "1")
    out = registry.dispatch("send_http_request", {"url": "http://example.net/x", "method": "GET"})
    assert out["ok"] is False and out["error"] == "out_of_scope"


def test_send_fails_closed_without_scope_file(lab, monkeypatch):
    """An empty/corrupt scope registry authorizes NOTHING — the fallback must
    never become a scope bypass."""
    _, tmp_path = lab
    (tmp_path / "scope.json").write_text("{corrupt", encoding="utf-8")
    monkeypatch.setenv("ATAP_ALLOW_DIRECT", "1")
    out = registry.dispatch("send_http_request", {"url": "http://127.0.0.1:1/anything"})
    assert out["ok"] is False and out["error"] == "out_of_scope"


def test_raise_issue_lands_in_the_local_ledger(lab, monkeypatch):
    """With Burp down the validated finding is still recorded — to the engine's
    own ledger, labelled as a lab-fallback record (never passed off as a Burp
    issue). The Stage 2/3 binding survives: raise_issue still demands a
    validated_finding_id, checked against the LOCAL ledger."""
    target, _ = lab
    from aobh.orchestrator.store import MissionStore
    monkeypatch.setenv("ATAP_ALLOW_DIRECT", "1")
    store = MissionStore(_eng_dir(lab))
    # the gate binds first — no validated id, no record, same error envelope
    gated = registry.dispatch("raise_issue", {"title": "x", "severity": "low",
                                              "url": target + "/x", "description": "d"})
    assert gated["ok"] is False and gated["error"] == "issue_requires_validated_finding"
    src = store.add_finding({"title": "IDOR probe", "severity": "high", "status": "validated",
                             "target": target + "/api/notes/2"})
    out = registry.dispatch("raise_issue", {
        "validated_finding_id": src["id"],
        "title": "IDOR — /api/notes/{id} returns other users' notes",
        "severity": "high", "url": target + "/api/notes/2",
        "description": "No ownership check on the note id.",
        "evidence": [{"request": "GET /api/notes/2", "response": "owner: bob"}]})
    assert out["ok"] is True and out["data"]["burp_issue"] is False
    hit = next(f for f in store.findings() if f["id"] == out["data"]["finding_id"])
    assert hit["severity"] == "high" and "lab_fallback" in hit["source"]
    assert hit["validated_finding_id"] == src["id"]
    # an out-of-scope issue reference is still refused
    out2 = registry.dispatch("raise_issue", {"validated_finding_id": src["id"],
                                             "title": "x", "severity": "low",
                                             "url": "http://example.net/", "description": "d"})
    assert out2["ok"] is False and out2["error"] == "out_of_scope"


def _eng_dir(lab):
    import os
    return os.environ["ATAP_ENGAGEMENT_DIR"]


def test_fallback_disabled_by_default(lab, monkeypatch):
    """Without ATAP_ALLOW_DIRECT the behavior is exactly the pre-fix envelope —
    production (Burp present) is unaffected by the lab path."""
    target, _ = lab
    monkeypatch.delenv("ATAP_ALLOW_DIRECT", raising=False)
    out = registry.dispatch("send_http_request", {"url": target + "/probe", "method": "GET"})
    assert out["ok"] is False and "unreachable" in out["error"]


def test_direct_headers_use_the_bridge_shape(lab, monkeypatch):
    """Found live against scanme.nmap.org (M-20261207-CC00, turn 13): the direct
    fallback returned headers as [(k, v)] tuples while every consumer
    (waf_fingerprint → classify_response → _header) calls h.get("name") on the
    bridge's [{name, value}] dicts — AttributeError killed the cycle. The two
    transports must produce ONE response shape."""
    from aobh.waf.fingerprint import classify_response

    target, _ = lab
    monkeypatch.setenv("ATAP_ALLOW_DIRECT", "1")
    out = registry.dispatch("send_http_request", {"url": target + "/", "method": "GET"})
    assert out["ok"] is True and out["data"]["transport"] == "direct"
    resp = out["data"]
    assert resp["headers"] and all(isinstance(h, dict) and "name" in h and "value" in h
                                   for h in resp["headers"])
    c = classify_response(resp)
    assert c["verdict"] == "normal"
