"""Layer 13 daemon tests — queue order, preflight law, budgets, watchdog,
crash recovery, kill switch, reports. All offline: the session runner is a
fake, no subprocess, no bridge.
"""
from __future__ import annotations

import json
import os
import time

import pytest

from aobh.daemon import daemon as core
from aobh.daemon.daemon import DaemonError, VigilDaemon


def _scope(tmp_path, name="scope.md", age_days=0.0) -> str:
    p = tmp_path / name
    p.write_text("in-scope: *.example.com\n", encoding="utf-8")
    if age_days:
        t = time.time() - age_days * 86400
        os.utime(p, (t, t))
    return str(p)


def _entry(tmp_path, **kw) -> dict:
    base = dict(target="target.example.com", program_url="https://program.example",
                authorization_reference="TICKET-1", scope_file=_scope(tmp_path),
                priority="P1", note="")
    base.update(kw)
    return core.add_target(str(tmp_path), **base)


def _runner_ok(calls: list | None = None):
    def runner(prompt: str, minutes: int) -> dict:
        if calls is not None:
            calls.append({"prompt": prompt, "minutes": minutes})
        return {"ok": True, "summary": "cycle done", "returncode": 0}
    return runner


# ---------- queue ----------

def test_claim_orders_by_priority_then_fifo(tmp_path):
    _entry(tmp_path, target="p1.example.com", priority="P1")
    _entry(tmp_path, target="p0.example.com", priority="P0")
    _entry(tmp_path, target="p1b.example.com", priority="P1")
    st = core.load_state(str(tmp_path))
    first, _ = core.claim(str(tmp_path), st)
    assert first["target"] == "p0.example.com"


def test_duplicate_target_refused(tmp_path):
    _entry(tmp_path)
    with pytest.raises(DaemonError):
        _entry(tmp_path)


def test_bad_priority_refused(tmp_path):
    with pytest.raises(DaemonError):
        _entry(tmp_path, priority="P9")


# ---------- preflight law (unattended = stricter) ----------

def test_missing_authorization_reference_blocks(tmp_path):
    _entry(tmp_path, authorization_reference="")
    out = VigilDaemon(str(tmp_path), runner=_runner_ok()).tick()
    assert out["ran"] is False and "authorization_reference" in out["reason"]
    st = core.load_state(str(tmp_path))
    assert st["queue"][0]["state"] == "blocked"


def test_stale_scope_file_blocks(tmp_path):
    # distinct filename: reusing scope.md would be rewritten fresh by the
    # _entry default before the stale utime could matter
    _entry(tmp_path, scope_file=_scope(tmp_path, name="stale.md", age_days=30))
    out = VigilDaemon(str(tmp_path), runner=_runner_ok()).tick()
    assert out["ran"] is False and "scope_file is" in out["reason"]


def test_missing_scope_file_blocks(tmp_path):
    _entry(tmp_path, scope_file=str(tmp_path / "nope.md"))
    out = VigilDaemon(str(tmp_path), runner=_runner_ok()).tick()
    assert out["ran"] is False and "not found" in out["reason"]


# ---------- budgets + kill switch ----------

def test_daily_budget_stops_second_cycle(tmp_path):
    _entry(tmp_path)
    d = VigilDaemon(str(tmp_path), runner=_runner_ok(), max_cycles=1, day_key="2026-12-06")
    assert d.tick()["ran"] is True
    out = d.tick()
    assert out["ran"] is False and "budget" in out["reason"]


def test_kill_switch_stops_before_anything(tmp_path):
    _entry(tmp_path)
    (tmp_path / core.STOP_FILE).touch()
    out = VigilDaemon(str(tmp_path), runner=_runner_ok()).tick()
    assert out.get("stopped") is True and out["reason"] == "kill_switch"


# ---------- a full cycle ----------

def test_cycle_runs_runner_and_writes_report(tmp_path):
    calls: list = []
    _entry(tmp_path)
    out = VigilDaemon(str(tmp_path), runner=_runner_ok(calls), day_key="2026-12-06").tick()
    assert out["ran"] is True and out["ok"] is True
    assert len(calls) == 1
    prompt = calls[0]["prompt"]
    assert "UNATTENDED CYCLE 1" in prompt and "TICKET-1" in prompt
    assert "No approvals will be granted" in prompt
    st = core.load_state(str(tmp_path))
    assert st["queue"][0]["state"] == "done" and st["queue"][0]["cycles"] == 1
    assert st["days"]["2026-12-06"]["cycles"] == 1
    assert tmp_path / "reports" / "daemon" / "2026-12-06-target-example-com.md"


def test_stalled_cycle_fails_campaign(tmp_path):
    def runner(prompt, minutes):
        return {"ok": False, "summary": "cycle exceeded 0 min budget — watchdog terminated",
                "returncode": -2, "stalled": True}
    _entry(tmp_path)
    out = VigilDaemon(str(tmp_path), runner=runner).tick()
    assert out["ran"] is True and out["ok"] is False
    st = core.load_state(str(tmp_path))
    assert st["queue"][0]["state"] == "failed"


# ---------- crash recovery ----------

def test_dead_lease_is_requeued(tmp_path):
    _entry(tmp_path)
    st = core.load_state(str(tmp_path))
    st["queue"][0].update(state="running",
                          lease={"pid": 999999999, "started_at": core._now()})
    core.save_state(str(tmp_path), st)
    out = VigilDaemon(str(tmp_path), runner=_runner_ok()).tick()
    assert out["ran"] is True  # requeued then claimed in the same tick
    lines = (tmp_path / core.LOG).read_text(encoding="utf-8")
    assert "lease_expired" in lines


# ---------- tools (envelope contract) ----------

def test_daemon_tool_handlers(tmp_path):
    from aobh.daemon import tools as dt
    h = dt.register(str(tmp_path))
    scope = _scope(tmp_path)
    r = h["daemon_queue"]({"action": "add", "target": "t.example.com",
                           "authorization_reference": "TICKET-9", "scope_file": scope})
    assert r["ok"] and r["data"]["added"]["id"] == "C-001"
    r = h["daemon_start"]({"launch": False})  # dry-run preflight
    assert r["ok"] and any("ready" in p for p in r["data"]["preflight"])
    r = h["daemon_status"]({})
    assert r["ok"] and r["data"]["pid"] is None
    r = h["daemon_stop"]({})
    assert r["ok"] and (tmp_path / core.STOP_FILE).exists()
    r = h["daemon_queue"]({"action": "add", "target": "t.example.com"})
    assert r["ok"] is False  # duplicate


def test_run_stops_when_only_blocked_remain(tmp_path):
    _entry(tmp_path, authorization_reference="")
    out = VigilDaemon(str(tmp_path), runner=_runner_ok(),
                      max_cycles=5).run(max_cycles=5, sleep_seconds=0)
    assert out["cycles"] == 0 and "blocked" in str(out.get("stopped_by", ""))


# ---------- requeue (sanctioned failed-campaign recovery, M-20261207-CC00) ----------


def test_requeue_failed_campaign(tmp_path):
    """Found live (M-20261207-CC00): after one failed cycle the campaign sat at
    `failed` with no sanctioned way back — only a dead-lease auto-requeue
    existed, so the mission stayed parked until daemon.json was hand-edited.
    requeue is the explicit operator recovery: failed/blocked → queued, lease
    cleared, prior cycle count retained, logged as campaign_requeued."""
    _entry(tmp_path)
    st = core.load_state(str(tmp_path))
    st["queue"][0].update(state="failed", cycles=2,
                          last_result="turn budget exhausted mid-hunt")
    core.save_state(str(tmp_path), st)

    out = core.requeue_target(str(tmp_path), "target.example.com",
                              note="requeue after fixing the transport bug")
    assert out["requeued"] == "C-001" and out["state"] == "queued"
    assert out["cycles_already"] == 2
    e = core.load_state(str(tmp_path))["queue"][0]
    assert e["state"] == "queued" and e["lease"] is None
    assert "requeue after fixing" in e["last_result"]
    ev = [json.loads(l) for l in (tmp_path / "daemon_log.jsonl").read_text().splitlines()]
    assert any(x["event"] == "campaign_requeued" for x in ev)


def test_requeue_is_fail_closed_on_live_states(tmp_path):
    """A queued campaign is already claimable; a running one holds a live lease.
    Only failed/blocked may be requeued — the API can never clobber live state."""
    _entry(tmp_path)
    with pytest.raises(DaemonError, match="is 'queued'"):
        core.requeue_target(str(tmp_path), "target.example.com")
    with pytest.raises(DaemonError, match="not in queue"):
        core.requeue_target(str(tmp_path), "other.example.com")
