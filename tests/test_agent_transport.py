#!/usr/bin/env python3
"""Agent-transport regression tests — the bridge is OPTIONAL, never a choke
point, and transport flexibility is NOT a scope bypass.

Pins the operator directive (2026-12-09):
  * agent_transport_check authorizes agent-owned sends under the SAME law:
    fail-closed local scope registry, active mission, unexhausted budget;
  * agent_transport_log records sends and bumps requests_sent so bridge and
    agent transports share one honest budget ledger;
  * an out-of-scope URL is refused on the agent-transport path exactly as the
    bridge refuses it — never bypass scope by switching transport.
"""
import json

import pytest

from aobh.core.authz import ScopeRegistry
from aobh.orchestrator.store import MissionStore
from aobh.tools import registry


@pytest.fixture()
def eng(tmp_path, monkeypatch):
    """A seeded engagement: local scope registry + an ACTIVE mission (the
    defaults give max_requests=600 — individual tests can tighten it)."""
    monkeypatch.setenv("ATAP_ENGAGEMENT_DIR", str(tmp_path))
    reg = ScopeRegistry(tmp_path / "scope.json")
    reg.add("http://scanme.nmap.org/", added_from="test authorization (nmap.org/scanme)")
    reg.save()
    store = MissionStore(tmp_path)
    store.init_mission("http://scanme.nmap.org",
                       "test authorization reference")
    registry.reset()
    yield tmp_path
    registry.reset()


def test_check_allows_in_scope_and_reports_bridge_state(eng):
    out = registry.dispatch("agent_transport_check",
                            {"url": "http://scanme.nmap.org/x", "method": "GET",
                             "note": "H-001 probe plan"})
    assert out["ok"] is True, out
    d = out["data"]
    assert d["allowed"] is True and d["transport"] == "agent_tool"
    assert d["scope_source"] == "local_scope_registry"
    assert isinstance(d["bridge_up"], bool)  # informative only — never a gate
    assert "guidance" in d


def test_check_refuses_out_of_scope(eng):
    out = registry.dispatch("agent_transport_check", {"url": "http://example.net/x"})
    assert out["ok"] is False and out["error"] == "out_of_scope"
    assert "no transport" in out["hint"]


def test_check_fails_closed_without_scope_file(eng):
    """Empty/corrupt registry authorizes NOTHING on the agent path either."""
    (eng / "scope.json").write_text("{corrupt", encoding="utf-8")
    out = registry.dispatch("agent_transport_check", {"url": "http://scanme.nmap.org/"})
    assert out["ok"] is False and out["error"] == "out_of_scope"


def test_check_refuses_paused_mission(eng):
    store = MissionStore(eng)
    store.update_mission(status="paused", pause_reasons=[
        {"id": "P-001", "type": "target_down", "hard": True,
         "detail": "no route", "raised_at": "now", "resolved_at": None}])
    out = registry.dispatch("agent_transport_check", {"url": "http://scanme.nmap.org/"})
    assert out["ok"] is False and out["error"] == "mission_paused"
    assert "HARD pauses" in out["hint"] and "operator_reference" in out["hint"]


def test_check_refuses_when_budget_exhausted(eng):
    store = MissionStore(eng)
    store.update_mission(budgets={"max_requests": 5})
    store.bump("requests_sent", 5)
    out = registry.dispatch("agent_transport_check", {"url": "http://scanme.nmap.org/"})
    assert out["ok"] is False and out["error"] == "budget_exhausted"


def test_log_records_and_bumps_budget_ledger(eng):
    out = registry.dispatch("agent_transport_log",
                            {"url": "http://scanme.nmap.org/a", "method": "GET",
                             "transport_name": "agent-browser", "status_code": 200,
                             "request_count": 2, "note": "H-002 banner"})
    assert out["ok"] is True, out
    assert out["data"]["counters"]["requests_sent"] == 2
    out2 = registry.dispatch("agent_transport_log",
                             {"url": "http://scanme.nmap.org/b", "request_count": 1})
    assert out2["ok"] is True and out2["data"]["counters"]["requests_sent"] == 3
    recs = [json.loads(l) for l in
            (eng / "transport_log.jsonl").read_text(encoding="utf-8").splitlines()]
    assert len(recs) == 2 and recs[0]["transport_name"] == "agent-browser"
    assert recs[0]["request_count"] == 2 and recs[1]["url"].endswith("/b")


def test_log_refuses_out_of_scope(eng):
    out = registry.dispatch("agent_transport_log", {"url": "http://example.net/x"})
    assert out["ok"] is False and out["error"] == "out_of_scope"


def test_check_refuses_without_mission(tmp_path, monkeypatch):
    """Scope alone is not enough — the mission carries budgets and status."""
    monkeypatch.setenv("ATAP_ENGAGEMENT_DIR", str(tmp_path))
    reg = ScopeRegistry(tmp_path / "scope.json")
    reg.add("http://scanme.nmap.org/", added_from="test authorization")
    reg.save()
    registry.reset()
    out = registry.dispatch("agent_transport_check", {"url": "http://scanme.nmap.org/"})
    assert out["ok"] is False and out["error"] == "mission_not_initialized"
    registry.reset()


def test_sequences_gate_sees_agent_transports(eng):
    """requests_sent bumped by agent_transport_log feeds the SAME budget gate
    sequence_next reads — one ledger across transports."""
    registry.dispatch("agent_transport_log",
                      {"url": "http://scanme.nmap.org/a", "request_count": 600})
    out = registry.dispatch("sequence_next", {})
    assert out["data"]["budget_exhausted"] is True
    assert out["data"]["gates"]["budget_remaining"] is False
