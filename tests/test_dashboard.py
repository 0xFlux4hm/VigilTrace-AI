#!/usr/bin/env python3
"""Dashboard tests — the state snapshot covers EVERY agent subsystem, degrades
honestly when files are missing, and the server serves page + state + the
approval write-back that lands in the same ledger the engine reads.
"""
import json
import threading
import time
import urllib.request
from pathlib import Path

import pytest

from aobh.dashboard.server import make_handler
from aobh.dashboard.state import snapshot
from aobh.orchestrator.store import MissionStore

SECTIONS = ("mission", "bridge", "counters", "budgets", "tasks", "memory", "events",
            "findings", "approvals", "oob", "novelty", "tamper", "waf", "captcha",
            "rev", "atap", "coverage", "daemon", "reports", "tools", "degraded")
NOW = time.time()


def _seed(dir_path: Path) -> MissionStore:
    """A small but complete engagement: every subsystem leaves at least one record."""
    store = MissionStore(dir_path)
    store.init_mission("https://api.example.com", "H1 example-corp · contract 2026-11-04",
                       program_url="https://hackerone.com/example-corp",
                       budgets={"max_requests": 600, "max_fuzz_requests": 200,
                                "max_tool_calls": 2000, "max_session_minutes": 240})
    store.bump("requests_sent", 42)
    store.bump("tool_calls", 7)
    store.add_task({"title": "Fuzz /api/v2/search", "status": "running", "tier": 2})
    store.add_finding({"title": "SQLi — /api/v2/search", "severity": "high", "status": "confirmed",
                       "target": "GET /api/v2/search?q="})
    store.add_finding({"title": "Missing CSP", "severity": "low", "status": "raised"})
    store.add_approval({"title": "Tier-2 task T-1: fuzz auth endpoint", "detail": "tier-2 guard",
                        "block_task_id": "T-1"})
    store.update_approval("APR-001", status="approved", decided_at="2026-12-06T10:00:00", decided_by="operator")
    store.add_approval({"title": "send → staging.api.example.com", "detail": "adjacent host"})
    store.save_coverage({"classes": ["sqli", "idor"], "endpoints": [{"url": "/api/v2/search", "tested": True}],
                         "matrix": {"api.example.com": {"tested": 3, "discovered": 9}}})
    store.add_memory({"kind": "intel", "text": "cloudflare on api.*", "tags": ["waf"]})
    store.append("events", {"text": "tool send_http_request ok 200 /api/v2/search"})
    store.append("notifications", {"level": "medium", "text": "finding F-1 needs validation"})
    (dir_path / "oob.json").write_text(json.dumps(
        {"payloads": [{"id": "oob-1", "protocol": "DNS"}],
         "interactions": [{"id": "oob-1", "protocol": "DNS", "source": "probe", "created_at": "2026-12-06T10:00:00"}]}), encoding="utf-8")
    (dir_path / "hypotheses.json").write_text(json.dumps(
        {"hypotheses": [{"id": "H-1", "class_hint": "sqli", "target": "/search", "status": "in_testing"}]}), encoding="utf-8")
    (dir_path / "tamper.json").write_text(json.dumps({"rounds": 3, "findings": []}), encoding="utf-8")
    (dir_path / "waf_state.json").write_text(json.dumps({"hosts": {"api.example.com": "cloudflare"}}), encoding="utf-8")
    (dir_path / "captcha_state.json").write_text(json.dumps({"sites": 1, "solves": 0}), encoding="utf-8")
    (dir_path / "rev_state.json").write_text(json.dumps({"artifacts": 2}), encoding="utf-8")
    (dir_path / "rev_model.json").write_text(json.dumps({"modules": 5}), encoding="utf-8")
    (dir_path / "accounts.json").write_text(json.dumps(
        {"accounts": [{"username": "tester1", "status": "active"}]}), encoding="utf-8")
    (dir_path / "caught_mail.jsonl").write_text('{"from":"noreply@example.com","subject":"verify"}\n', encoding="utf-8")
    (dir_path / "daemon.json").write_text(json.dumps(
        {"pid": 4242, "started_at": "2026-12-06T09:00:00", "queue": [{"target": "api.example.com"}],
         "campaigns": {"c1": {}}, "days": {time.strftime("%Y-%m-%d"): {"cycles": 3}}}), encoding="utf-8")
    (dir_path / "reports.jsonl").write_text('{"title": "SQLi in search", "severity": "high"}\n', encoding="utf-8")
    return store


def test_snapshot_covers_every_subsystem(tmp_path):
    _seed(tmp_path)
    snap = snapshot(tmp_path, bridge_client=lambda: None, now=NOW)
    for key in SECTIONS:
        assert key in snap, f"snapshot section {key} missing"
    assert snap["mission"]["present"] is True
    assert snap["mission"]["target"] == "https://api.example.com"
    assert snap["mission"]["phase"] == "0-bootstrap"
    assert snap["bridge"]["source"] == "mission"          # probe returned None → mission counters
    assert snap["counters"]["requests_sent"] == 42
    assert snap["counters"]["tool_calls"] == 7
    by_key = {b["key"]: b for b in snap["budgets"]}
    assert by_key["max_requests"]["used"] == 42 and by_key["max_requests"]["state"] == "ok"
    assert by_key["max_session_minutes"]["cap"] == 240
    assert snap["tasks"]["total"] == 1 and snap["tasks"]["counts"]["running"] == 1
    assert snap["findings"]["by_severity"]["high"] == 1 and snap["findings"]["by_severity"]["low"] == 1
    assert snap["findings"]["recent"][0]["title"].startswith("SQLi")
    assert snap["approvals"]["pending_count"] == 1 and snap["approvals"]["total"] == 2
    assert snap["approvals"]["decided_recent"][0]["decided_by"] == "operator"
    assert snap["oob"]["payloads"] == 1 and snap["oob"]["interactions"] == 1
    assert snap["novelty"]["total"] == 1 and snap["novelty"]["counts"]["in_testing"] == 1
    assert snap["tamper"]["present"] and snap["waf"]["present"] and snap["captcha"]["present"]
    assert snap["rev"]["present"] and snap["rev"]["model_present"]
    assert snap["atap"]["accounts"] == 1 and snap["atap"]["caught_mail"] == 1
    assert snap["coverage"]["classes"] == 2 and snap["coverage"]["endpoints"] == 1
    assert snap["daemon"]["pid"] == 4242 and snap["daemon"]["queue"] == 1
    assert snap["daemon"]["kill_switch"] is False
    assert snap["daemon"]["today_cycles"] == 3
    assert snap["reports"]["engagement"] == 1
    assert snap["tools"]["total"] > 0 and snap["tools"]["by_group"]      # real manifest
    assert snap["events"]["feed"], "events+notifications+memory feed must be non-empty"
    assert any(e["_kind"] == "notification" for e in snap["events"]["feed"])
    assert snap["degraded"] == [], f"fully seeded dir must not degrade: {snap['degraded']}"


def test_snapshot_degrades_honestly_on_empty_dir(tmp_path):
    snap = snapshot(tmp_path, bridge_client=lambda: None, now=NOW)
    assert snap["mission"]["present"] is False
    assert "mission.json" in snap["degraded"]
    assert "oob.json" in snap["degraded"] and "daemon.json" in snap["degraded"]
    assert snap["bridge"]["source"] == "mission" and snap["bridge"]["ok"] is False
    assert snap["budgets"] == []                          # no budgets → no invented gauges
    assert snap["counters"]["requests_sent"] == 0


def test_bridge_live_counters_win(tmp_path):
    _seed(tmp_path)
    live = {"ok": True, "instance": "br-x", "mode": "standalone",
            "counters": {"requests_sent": 999, "fuzz_requests": 5, "redirect_following_requests": 1,
                         "send_errors": 0, "tool_calls": 33, "tool_errors": 1,
                         "rejected_out_of_scope": 2, "rejected_other": 0}}
    snap = snapshot(tmp_path, bridge_client=lambda: live, now=NOW)
    assert snap["bridge"]["ok"] and snap["bridge"]["source"] == "live"
    assert snap["counters"]["requests_sent"] == 999
    by_key = {b["key"]: b for b in snap["budgets"]}
    assert by_key["max_requests"]["used"] == 999


def test_kill_switch_and_approval_writeback(tmp_path):
    store = _seed(tmp_path)
    snap = snapshot(tmp_path, bridge_client=lambda: None, now=NOW)
    assert snap["daemon"]["kill_switch"] is False
    (tmp_path / "DAEMON_STOP").write_text("", encoding="utf-8")
    snap = snapshot(tmp_path, bridge_client=lambda: None, now=NOW)
    assert snap["daemon"]["kill_switch"] is True

    # The dashboard's approval POST must land in the engine's approvals.json.
    from http.server import ThreadingHTTPServer
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(tmp_path, bridge_client=lambda: None))
    th = threading.Thread(target=httpd.serve_forever, daemon=True); th.start()
    base = f"http://127.0.0.1:{httpd.server_address[1]}"
    try:
        with urllib.request.urlopen(base + "/healthz", timeout=5) as r:
            body = json.load(r)
            assert body["ok"] is True and body["service"] == "aobh-dashboard"
            assert body["terminal_sessions"] == 0
        with urllib.request.urlopen(base + "/state", timeout=10) as r:
            state = json.load(r)
        for key in SECTIONS:
            assert key in state
        with urllib.request.urlopen(base + "/", timeout=10) as r:
            page = r.read().decode("utf-8")
        assert "Mission Control" in page and "/state" in page
        req = urllib.request.Request(base + "/api/approval", method="POST",
                                     data=json.dumps({"id": "APR-002", "decision": "approved"}).encode(),
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=5) as r:
            resp = json.load(r)
        assert resp["ok"] is True and resp["decision"] == "approved"
        # MissionStore caches reads per instance (single-writer engine design),
        # so a fresh instance reads the server's write from disk.
        rec = next(a for a in MissionStore(tmp_path).approvals() if a["id"] == "APR-002")
        assert rec["status"] == "approved" and rec["decided_by"].startswith("operator (Ed25519 verified")
        # and a bad decision is refused
        req = urllib.request.Request(base + "/api/approval", method="POST",
                                     data=json.dumps({"id": "APR-002", "decision": "maybe"}).encode(),
                                     headers={"Content-Type": "application/json"})
        try:
            urllib.request.urlopen(req, timeout=5)
            raise AssertionError("bad decision must be refused")
        except urllib.error.HTTPError as e:
            assert e.code == 400
    finally:
        httpd.shutdown(); httpd.server_close()
