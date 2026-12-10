#!/usr/bin/env python3
"""test_agent_pipeline.py — Layer 16: the 10-agent mission pipeline.

Covers the work order's orchestration acceptance criteria:
  * agents execute in the correct sequence (pipeline_next assignment law)
  * structured handoffs are recorded (handoffs.jsonl, forward + return)
  * tasks have explicit completion criteria — completion is EVALUATED, not
    declared (done on unmet criteria parks at reviewing; evidence -> done)
  * adaptive returns: failed validation returns work to an earlier stage
  * the stagnation guard blocks ping-pong instead of looping forever
  * parked tasks (waiting_external) resume on their external event
  * blocked tasks do not stop independent work
  * retry scheduling (retrying -> queued when the backoff passes)
  * queues survive restarts: a fresh MissionCore+pipeline resumes from files
  * nothing unfinished is silently discarded (pipeline_recover reports it)
"""
import json
import time

import pytest

from aobh.orchestrator.engine import MissionCore
from aobh.orchestrator.agents import (AGENT_FOR_TYPE, AGENT_ORDER, AgentPipeline,
                                      evaluate_acceptance, MAX_RETURNS_PER_TASK)


@pytest.fixture()
def mc(tmp_path):
    core = MissionCore(tmp_path / "engagement")
    core.mission_init(target="https://target.example.com",
                      authorization_reference="program policy allows testing (test fixture)")
    return core


def _seed(mc, title="work item", **kw):
    spec = {"type": kw.pop("type", "generic"), "title": title,
            "acceptance_criteria": kw.pop("acceptance_criteria", []), **kw}
    r = mc.task_enqueue([spec])
    assert r["ok"], r
    if r["data"]["duplicates_skipped"]:
        raise AssertionError("seed task was deduped — rename it")
    return r["data"]["tasks"][0]["id"]


# ---------------------------------------------------------------------------
# sequence + assignment
# ---------------------------------------------------------------------------

def test_agent_sequence_is_the_ten_stage_order():
    assert AGENT_ORDER == ["mission_controller", "reconnaissance", "analysis",
                           "hypothesis", "prioritization", "planning", "execution",
                           "validation", "reporting", "review"]


def test_task_types_route_to_their_owning_agent():
    assert AGENT_FOR_TYPE["recon_inventory"] == "reconnaissance"
    assert AGENT_FOR_TYPE["hypothesis_board"] == "hypothesis"
    assert AGENT_FOR_TYPE["validate_step"] == "validation"
    assert AGENT_FOR_TYPE["report_section"] == "reporting"
    assert AGENT_FOR_TYPE["identity_provision"] == "account_identity"


def test_pipeline_next_assigns_owning_agent_and_records_handoff(mc):
    tid = _seed(mc, type="recon_inventory")
    r = mc.pipeline.next(task_id=tid, claim=True)
    a = r["data"]["assignments"][0]
    assert a["agent_id"] == "reconnaissance"
    assert a["task"]["status"] == "running"
    hs = mc.store.read_jsonl("handoffs")
    assert hs and hs[-1]["to_agent"] == "reconnaissance" and hs[-1]["task_id"] == tid
    assert hs[-1]["direction"] == "forward"


def test_advance_pass_records_completion_and_routes_forward(mc):
    tid = _seed(mc, type="hypothesis_board")
    mc.pipeline.next(task_id=tid, claim=True)
    r = mc.pipeline.advance(tid, verdict="pass", result={"hypotheses": 3},
                            evidence_refs=["h-1", "h-2"])
    d = r["data"]
    assert d["status"] == "done"
    assert d["from"] == "hypothesis" and d["to"] == "prioritization"
    t = mc.store.get_task(tid)
    assert t["status"] == "done" and t["completion_result"]["by_agent"] == "hypothesis"
    directions = [h["direction"] for h in mc.store.read_jsonl("handoffs")]
    assert directions == ["forward", "forward"]  # assignment + stage completion


def test_advance_rejected_returns_work_to_earlier_stage(mc):
    tid = _seed(mc, type="validate_step")
    mc.pipeline.next(task_id=tid, claim=True)
    r = mc.pipeline.advance(tid, verdict="rejected", note="evidence not reproducible")
    d = r["data"]
    assert d["direction"] == "return"
    assert d["to"] in ("hypothesis", "analysis", "execution")
    t = mc.store.get_task(tid)
    assert t["status"] in ("queued", "ready") and t["assigned_agent"] == d["to"]
    assert t["return_count"] == 1


def test_advance_with_explicit_return_to(mc):
    tid = _seed(mc, type="validate_step")
    mc.pipeline.next(task_id=tid, claim=True)
    r = mc.pipeline.advance(tid, verdict="rejected", return_to="execution",
                            note="test was not executed as planned")
    assert r["data"]["to"] == "execution"
    assert mc.store.get_task(tid)["assigned_agent"] == "execution"


# ---------------------------------------------------------------------------
# acceptance criteria: completion is evaluated, not declared
# ---------------------------------------------------------------------------

def test_unmet_criteria_park_at_reviewing_then_release(mc):
    tid = _seed(mc, acceptance_criteria=[{"kind": "evidence_min", "value": 2}])
    mc.pipeline.next(task_id=tid, claim=True)
    r1 = mc.pipeline.advance(tid, verdict="pass", result={"outcome": "PASS"})
    assert r1["data"]["status"] == "reviewing"
    assert r1["data"]["evaluation"]["met"] is False
    # the task is parked, not claimed, and visible
    assert mc.store.get_task(tid)["status"] == "reviewing"
    st = mc.pipeline.status()["data"]
    assert tid in [x["id"] for x in st["reviewing"]]
    # produce the evidence -> completion granted
    mc.task_update(tid, evidence_refs=["a-1"])
    r2 = mc.pipeline.advance(tid, verdict="pass", evidence_refs=["a-2"])
    assert r2["data"]["status"] == "done"


def test_criteria_kinds_evaluate_against_the_store(mc, tmp_path):
    (tmp_path / "engagement" / "report.md").write_text("# report body")
    task = {"id": "T-999", "evidence_refs": ["a-1"],
            "result": {"outcome": "PASS"},
            "acceptance_criteria": [
                {"kind": "evidence_ref_exists"},
                {"kind": "outcome", "value": "PASS"},
                {"kind": "result_field", "field": "outcome"},
                {"kind": "artifact", "path": "report.md"},
                {"kind": "handoff_recorded", "to_agent": "execution"},
                {"kind": "unknown_kind"}]}
    ev = evaluate_acceptance(task, mc.store)
    assert [c["criterion"]["kind"] for c in ev["missing"]] == ["handoff_recorded", "unknown_kind"]
    task2 = {**task, "acceptance_criteria": [{"kind": "evidence_ref_exists"}]}
    assert evaluate_acceptance(task2, mc.store)["met"] is True


def test_task_without_criteria_completes_as_before(mc):
    tid = _seed(mc)
    mc.pipeline.next(task_id=tid, claim=True)
    r = mc.task_update(tid, status="done")
    assert r["data"]["task"]["status"] == "done"  # back-compat: no gate without criteria


def test_result_field_and_finding_status_criteria(mc):
    tid = _seed(mc, type="validate_finding",
                acceptance_criteria=[{"kind": "result_field", "field": "finding_id"}])
    mc.pipeline.next(task_id=tid, claim=True)
    assert mc.pipeline.advance(tid, verdict="pass")["data"]["status"] == "reviewing"
    r = mc.pipeline.advance(tid, verdict="pass", result={"finding_id": "F-001"})
    assert r["data"]["status"] == "done"


# ---------------------------------------------------------------------------
# adaptive returns bounded by the stagnation guard
# ---------------------------------------------------------------------------

def test_stagnation_guard_blocks_ping_pong(mc):
    tid = _seed(mc, type="hypothesis_board")
    mc.pipeline.next(task_id=tid, claim=True)
    blocked = None
    for _ in range(MAX_RETURNS_PER_TASK + 2):
        r = mc.pipeline.advance(tid, verdict="rejected", note="still not good")
        if r["data"].get("status") == "blocked":
            blocked = r["data"]
            break
    assert blocked, "stagnation guard never tripped"
    assert blocked["returns"] == MAX_RETURNS_PER_TASK
    assert mc.store.get_task(tid)["status"] == "blocked"
    notes = mc.store.read_jsonl("notifications")
    assert any("ping-pong" in n["subject"] for n in notes)


def test_pinned_return_to_route_is_also_bounded(mc):
    tid = _seed(mc, type="generic")
    mc.pipeline.next(task_id=tid, claim=True)
    for _ in range(MAX_RETURNS_PER_TASK + 1):
        r = mc.pipeline.advance(tid, verdict="rejected", return_to="analysis")
        if r["data"].get("status") == "blocked":
            break
    assert r["data"]["status"] == "blocked"


# ---------------------------------------------------------------------------
# parking, events, retries, independence
# ---------------------------------------------------------------------------

def test_waiting_external_resumes_on_event_and_stays_parked_otherwise(mc):
    tid = _seed(mc, type="identity_provision")
    w = mc.task_wait(tid, "awaiting verification mail", external_ref="identity_mail_X")
    assert w["data"]["task"]["status"] == "waiting_external"
    counts = mc.task_list()["data"]["counts"]
    assert counts.get("waiting_external") == 1
    # an unrelated event does NOT release it
    mc.event_emit("some_other_event", {})
    assert mc.store.get_task(tid)["status"] == "waiting_external"
    # the matching event releases it
    ev = mc.event_emit("identity_mail_X", {"account_id": "IDN-01"})
    assert ev["data"]["tasks_resumed"] == [tid]
    assert mc.store.get_task(tid)["status"] == "ready"


def test_task_resume_releases_parked_tasks(mc):
    tid = _seed(mc)
    mc.task_wait(tid, "operator input needed")
    r = mc.task_resume(tid, note="operator answered")
    assert r["data"]["task"]["status"] in ("queued", "ready")
    with pytest.raises(Exception):
        mc.task_resume(tid)  # nothing parked anymore


def test_scheduled_retry_parks_then_releases(mc):
    tid = _seed(mc, type="generic", max_attempts=3)
    mc.task_next(claim=True, limit=10)
    r = mc.task_update(tid, status="failed", error="flaky transport", retry_after_minutes=5)
    assert r["data"]["task"]["status"] == "retrying"
    # not claimable while parked
    assert mc.store.get_task(tid)["status"] == "retrying"
    # backoff passes -> recompute releases it
    past = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(time.time() - 3600)) + "Z"
    mc.store.update_task(tid, retry_after=past)
    mc.pipeline.recover()
    assert mc.store.get_task(tid)["status"] == "queued"


def test_blocked_task_does_not_stop_independent_work(mc):
    blocker = _seed(mc, title="will fail hard", type="generic", max_attempts=1)
    dependent = _seed(mc, title="depends on blocker", type="generic", deps=[blocker])
    independent = _seed(mc, title="independent work", type="generic")
    mc.pipeline.next(claim=True, limit=10)
    mc.task_update(blocker, status="failed", error="hard failure, attempts exhausted")
    mc.pipeline.recover()
    assert mc.store.get_task(dependent)["status"] == "blocked"
    assert mc.store.get_task(independent)["status"] in ("ready", "queued", "running")


def test_duplicate_tasks_are_detected_and_skipped(mc):
    _seed(mc, title="unique objective")
    r = mc.task_enqueue([{"type": "generic", "title": "unique objective"}])
    assert r["data"]["duplicates_skipped"] and not r["data"]["tasks"]
    r2 = mc.task_enqueue([{"type": "generic", "title": "unique objective"}],
                         allow_duplicate=True)
    assert len(r2["data"]["tasks"]) == 1


# ---------------------------------------------------------------------------
# persistence + restart recovery
# ---------------------------------------------------------------------------

def test_mission_resumes_from_files_after_restart(mc, tmp_path):
    tid = _seed(mc, type="recon_inventory")
    mc.pipeline.next(task_id=tid, claim=True)
    eng = tmp_path / "engagement"
    # the process dies; a fresh MissionCore rebuilds everything from the files
    mc2 = MissionCore(eng)
    t = mc2.store.get_task(tid)
    assert t["status"] == "running" and t["assigned_agent"] == "reconnaissance"
    handoffs_before = len(mc.store.read_jsonl("handoffs"))
    assert len(mc2.store.read_jsonl("handoffs")) == handoffs_before
    # and keeps working: the restarted pipeline advances the same task
    r = mc2.pipeline.advance(tid, verdict="pass", evidence_refs=["a-9"])
    assert r["data"]["status"] == "done"
    assert r["data"]["from"] == "reconnaissance"


def test_pipeline_recover_reports_unfinished_work(mc):
    tid = _seed(mc)
    mc.task_next(claim=True, limit=10)
    mc.task_wait(tid, "external dependency")
    rec = mc.pipeline.recover()["data"]
    assert any(tid in str(x) for x in rec["waiting"])
    assert rec["handoffs_total"] >= 0


def test_pipeline_status_reports_all_eleven_agents(mc):
    st = mc.pipeline.status()["data"]
    assert len(st["agents"]) == 11  # 10 pipeline stages + account_identity
    assert st["cycle"][0] == "observe" and st["cycle"][-1] == "review"


def test_multiple_hypotheses_can_be_investigated_concurrently(mc):
    tids = [_seed(mc, title=f"investigate {i}", type="hypothesis_board") for i in range(3)]
    for tid in tids:
        mc.pipeline.next(task_id=tid, claim=True)
    running = [t for t in mc.store.tasks() if t["status"] == "running"]
    assert len(running) == 3
    # two advance, one is rejected back to analysis — all tracked independently
    mc.pipeline.advance(tids[0], verdict="pass")
    mc.pipeline.advance(tids[1], verdict="pass")
    mc.pipeline.advance(tids[2], verdict="rejected", return_to="analysis")
    assert mc.store.get_task(tids[0])["status"] == "done"
    assert mc.store.get_task(tids[1])["status"] == "done"
    assert mc.store.get_task(tids[2])["status"] in ("queued", "ready")
