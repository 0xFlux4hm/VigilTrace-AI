#!/usr/bin/env python3
"""Dashboard functional regression tests — every route and guard, exercised
against a live server (HTTP + real WebSocket clients). These pin the bugs the
smoke run caught: the CSP nonce (inline scripts were browser-blocked), the
terminal WS round-trip, agent-event live push, operator signing, agent control
and the browser-write guards."""
import json
import threading
import time
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

from aobh.dashboard.server import agent_control, make_handler
from aobh.orchestrator.store import MissionStore
from aobh.terminal.websocket import WebSocketClient


@pytest.fixture()
def server(tmp_path):
    store = MissionStore(tmp_path)
    store.init_mission("https://api.example.com", "functional contract",
                       budgets={"max_requests": 600, "max_tool_calls": 500})
    store.bump("requests_sent", 12)
    store.add_approval({"title": "pending thing", "detail": "d", "block_task_id": "T-1"})
    store.append("events", {"text": "seed event"})
    handler = make_handler(tmp_path, bridge_client=lambda: None)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{httpd.server_address[1]}"

    def call(path, method="GET", body=None, headers=None, raw_ok=False):
        h = dict(headers or {})
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            h.setdefault("Content-Type", "application/json")
        req = urllib.request.Request(base + path, data=data, method=method, headers=h)
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                raw = r.read().decode()
                return r.status, dict(r.headers), (raw if raw_ok else _maybe_json(raw))
        except urllib.error.HTTPError as e:
            raw = e.read().decode()
            return e.code, dict(e.headers), (raw if raw_ok else _maybe_json(raw))

    yield base, call, tmp_path
    httpd.shutdown()
    httpd.server_close()


def _maybe_json(raw: str):
    try:
        return json.loads(raw)
    except (json.JSONDecodeError, ValueError):
        return {"raw": raw}


def _token(server):
    base, call, _ = server
    _, _, doc = call("/api/server")
    return doc["token"]


# ---------------------------------------------------------------- page + CSP --
def test_page_scripts_are_csp_nonce_allowed(server):
    """The whole UI is two inline scripts: the CSP must nonce them or browsers
    refuse to execute them and nothing works (the bug the smoke run caught)."""
    base, call, _ = server
    st, headers, page = call("/", raw_ok=True)
    assert st == 200 and "Mission Control" in page
    csp = headers.get("Content-Security-Policy", "")
    scripts = page.split('<script nonce="')[1:]
    assert len(scripts) == 2, f"expected 2 nonce'd inline scripts, saw {len(scripts)}"
    for chunk in scripts:
        nonce = chunk.split('"', 1)[0]
        assert nonce and f"'nonce-{nonce}'" in csp
    assert "cdn.jsdelivr.net" in csp and "frame-ancestors 'none'" in csp


def test_nonce_differs_per_render(server):
    base, call, _ = server
    _, h1, p1 = call("/", raw_ok=True)
    _, h2, p2 = call("/", raw_ok=True)
    assert p1.split('<script nonce="')[1].split('"')[0] != p2.split('<script nonce="')[1].split('"')[0]


# ------------------------------------------------------------------- routes --
def test_state_and_read_routes(server):
    base, call, eng = server
    st, _, hz = call("/healthz")
    assert st == 200 and hz["ok"] and hz["service"] == "aobh-dashboard"
    st, _, state = call("/state")
    assert st == 200 and state["mission"]["present"] and state["counters"]["requests_sent"] == 12
    st, _, shells = call("/api/shells")
    assert st == 200 and shells["default"]
    st, _, ev = call("/api/agent/events")
    assert st == 200 and ev["feed"] and "tasks" in ev and "findings" in ev
    st, _, unknown = call("/nope")
    assert st == 404 and "/api/server" in unknown["hint"]


def test_provider_api_keys_never_leak(server):
    base, call, _ = server
    st, _, prov = call("/api/providers")
    assert st == 200
    raw_cfg = json.loads((Path(__file__).resolve().parents[1] / "opencode.json").read_text(encoding="utf-8"))
    blob = json.dumps(prov)
    for pid, p in (raw_cfg.get("providers") or {}).items():
        for k, v in (p.get("settings") or {}).items():
            if any(s in k.lower() for s in ("key", "secret")) and v is not None:
                assert str(v) not in blob, f"{pid}.{k} value leaked into /api/providers"


# ---------------------------------------------------------- terminal REST+WS --
def test_terminal_full_lifecycle_over_http_and_ws(server):
    base, call, _ = server
    _, _, shells = call("/api/shells")
    st, _, created = call("/api/terminal", "POST",
                          {"shell_id": shells["default"], "cwd": str(Path(__file__).resolve().parents[1])})
    assert st == 200 and created["ok"]
    sid = created["session"]["id"]
    _, _, listing = call("/api/terminal")
    assert any(s["id"] == sid for s in listing["sessions"])

    token = _token(server)
    ws = WebSocketClient("127.0.0.1", int(base.rsplit(":", 1)[1]),
                         f"/ws/terminal/{sid}?token={token}", timeout=10.0)
    assert ws.upgraded
    hello = ws.recv_json(5)
    assert hello["type"] == "hello" and hello["session"]["id"] == sid
    assert ws.recv_json(5)["type"] == "replay"
    ws.send_text(json.dumps({"type": "input", "data": "echo WS_ROUNDTRIP_OK\n"}))
    deadline, got = time.time() + 10, False
    while time.time() < deadline:
        m = ws.recv_json(5)
        if m.get("type") == "output" and "WS_ROUNDTRIP_OK" in m.get("data", ""):
            got = True
            break
    assert got, "typed input must reach the shell and stream back"
    ws.close()
    st, _, term = call(f"/api/terminal/{sid}", "DELETE")
    assert st == 200 and term["ok"]
    st, _, gone = call(f"/api/terminal/{sid}", "DELETE")
    assert st == 404


def test_terminal_ws_rejects_bad_token(server):
    base, call, eng = server
    _, _, shells = call("/api/shells")
    _, _, created = call("/api/terminal", "POST", {"shell_id": shells["default"], "cwd": ""})
    sid = created["session"]["id"]
    try:
        wbad = WebSocketClient("127.0.0.1", int(base.rsplit(":", 1)[1]),
                               f"/ws/terminal/{sid}?token=WRONG", timeout=5.0)
        assert wbad.status == 403 and not wbad.upgraded
    except Exception as e:                        # some stacks raise on a refused upgrade
        assert "403" in str(e)
    call(f"/api/terminal/{sid}", "DELETE")


# ------------------------------------------------------------- agent console --
def test_agent_ws_pushes_new_events_live(server):
    base, call, eng = server
    token = _token(server)
    ws = WebSocketClient("127.0.0.1", int(base.rsplit(":", 1)[1]),
                         f"/ws/agent?token={token}", timeout=10.0)
    assert ws.upgraded
    assert ws.recv_json(5)["type"] == "backlog"
    time.sleep(1.2)                       # bus watcher sights the files (EOF baseline)
    MissionStore(eng).append("events", {"text": "live regression probe"})
    deadline, pushed = time.time() + 6, False
    while time.time() < deadline:
        m = ws.recv_json(6)
        if m.get("type") == "event" and "live regression probe" in json.dumps(m):
            pushed = True
            break
    ws.close()
    assert pushed, "new engine events must be pushed to console subscribers"


def test_agent_control_pause_stop_resume(server, tmp_path=None):
    base, call, eng = server
    st, _, c = call("/api/agent/control", "POST", {"action": "pause", "reason": "test"})
    assert st == 200 and c["ok"] and c["status"] == "paused"
    st, _, c = call("/api/agent/control", "POST", {"action": "stop", "reason": "test"})
    assert st == 200 and c["ok"] and (eng / "DAEMON_STOP").exists()
    st, _, state = call("/state")
    assert state["daemon"]["kill_switch"] is True
    st, _, c = call("/api/agent/control", "POST", {"action": "resume"})
    assert st == 200 and c["ok"] and not (eng / "DAEMON_STOP").exists()
    st, _, c = call("/api/agent/control", "POST", {"action": "dance"})
    assert st == 409


# ----------------------------------------------------------------- signing --
def test_operator_authorize_returns_verifiable_document(server):
    base, call, eng = server
    from aobh.orchestrator.operator_auth import OperatorAuthority
    st, _, doc = call("/api/operator/authorize", "POST",
                      {"operation": "budget.update", "target": "https://api.example.com",
                       "permission": "max_requests", "approval_id": "BUDGET", "ttl_minutes": 15})
    assert st == 200 and doc["ok"]
    auth = doc["operator_auth"]
    assert auth["sig"] and auth["nonce"] and auth["expires_at"] > time.time()
    # the engine must actually verify what the dashboard signed, against the
    # binding IT expects for this action
    authority = OperatorAuthority(eng)
    expected = {"mission_id": MissionStore(eng).mission()["mission_id"],
                "approval_id": "BUDGET", "operation": "budget.update",
                "target": "https://api.example.com", "permission": "max_requests",
                "engagement": eng.name}
    verdict = authority.verify(auth, expected)
    assert verdict.get("ok") is True, verdict


def test_approval_roundtrip_is_signed_and_immutable(server):
    base, call, eng = server
    st, _, resp = call("/api/approval", "POST", {"id": "APR-001", "decision": "approved"})
    assert st == 200 and resp["ok"] and resp["approval"]["status"] == "approved"
    rec = next(a for a in MissionStore(eng).approvals() if a["id"] == "APR-001")
    assert str(rec.get("decided_by", "")).startswith("operator (Ed25519")
    st, _, resp = call("/api/approval", "POST", {"id": "APR-001", "decision": "denied"})
    assert st in (409, 404)                       # decisions are final


# ------------------------------------------------------------------- guards --
def test_write_guards(server):
    base, call, _ = server
    st, _, g = call("/", headers={"Host": "evil.example.com"})
    assert st == 403 and g["error"] == "bad_host"
    st, _, g = call("/api/approval", "POST", {"id": "x", "decision": "approved"},
                    headers={"Origin": "http://evil.example.com"})
    assert st == 403 and g["error"] == "cross_site_write_refused"
    st, _, g = call("/api/approval", "POST", {"id": "x", "decision": "approved"},
                    headers={"Content-Type": "text/plain", "Origin": base})
    assert st == 415 and g["error"] == "unsupported_media_type"
    st, _, g = call("/api/terminal", "POST", {"x": "y" * 20000})
    assert st == 400
