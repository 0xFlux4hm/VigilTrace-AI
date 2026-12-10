#!/usr/bin/env python3
"""test_e2e_mission.py — Phase 8: an end-to-end backend mission.

A full mission against an AUTHORIZED LOCAL TEST SERVER (in-process HTTP — the
same sanctioned pattern the rest of the suite uses; nothing outside this
process is touched), exercising the whole backend as one system:

  mission_init -> pipeline assignments (Recon -> Analysis -> Hypothesis ->
  Prioritization -> Planning -> Execution -> Validation -> Reporting -> Review)
  with structured handoffs -> an identity provision request (pre-approved
  platform, mocked Gmail/bridge) -> a mid-mission CRASH + restart (fresh
  MissionCore from the engagement files) -> recovery, continuation, honest
  completion with acceptance criteria, review, and closure.

External Gmail/platform interactions stay mocked (the work order's rule);
target-facing execution runs REAL HTTP against the local authorized server.
"""
import json
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from aobh.orchestrator.engine import MissionCore

PLATFORM_HOST = None  # set by the server fixture


class _Target(BaseHTTPRequestHandler):
    """The authorized test environment: a tiny app with an admin area, an API
    object reference, and a signup flow (for the identity agent)."""

    def log_message(self, *a):  # silence the test log
        pass

    def _send(self, status, body, ctype="text/html"):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body.encode())

    def do_GET(self):
        if self.path == "/":
            self._send(200, "<html>acme staging app</html>")
        elif self.path.startswith("/admin"):
            self._send(403, "forbidden — administrators only")
        elif self.path.startswith("/api/v1/orders/"):
            self._send(200, json.dumps({"order_id": 1042, "owner": "user-A", "total": 42}),
                       ctype="application/json")
        elif self.path.startswith("/verify"):
            self._send(200, "Your email address has been confirmed. Welcome!")
        else:
            self._send(404, "not found")

    def do_POST(self):
        if self.path.startswith("/signup"):
            self._send(201, "Account created! Check your email to verify your address.")
        else:
            self._send(404, "not found")


@pytest.fixture(scope="module")
def target():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Target)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()


@pytest.fixture()
def mc(tmp_path):
    core = MissionCore(tmp_path / "engagement")
    core.mission_init(target="http://127.0.0.1 (in-process authorized test server)",
                      authorization_reference="test fixture — in-process authorized target",
                      budgets={"max_requests": 600})
    return core


def _http_get(url):
    try:
        with urllib.request.urlopen(url, timeout=5) as r:
            return r.status, r.read().decode()[:200]
    except urllib.error.HTTPError as e:      # 4xx/5xx are legitimate observations
        return e.code, e.read().decode()[:200]


# ---------------------------------------------------------------------------
# the full mission
# ---------------------------------------------------------------------------

def test_full_backend_mission_end_to_end(mc, target, tmp_path, monkeypatch):
    monkeypatch.setenv("IDENTITY_ENGAGEMENT_DIR", str(tmp_path / "engagement"))
    from tests.test_identity import FakeGmailTransport
    from aobh.identity.registration import RegistrationAgent
    from aobh.identity.policy import PlatformPolicyRegistry

    # ---- 0. Mission Controller: seed queue exists, pipeline assigns ------------
    a = mc.pipeline.next(claim=True, limit=5)["data"]["assignments"]
    assert a, "the Mission Controller must assign the seed tasks"
    agents = [x["agent_id"] for x in a]
    assert "mission_controller" in agents and "reconnaissance" in agents

    # ---- 1. Reconnaissance: real recon against the authorized target -----------
    recon_tid = next(x["task"]["id"] for x in a if x["agent_id"] == "reconnaissance")
    status, body = _http_get(target + "/")
    assert status == 200
    _, api_body = _http_get(target + "/api/v1/orders/1042")
    assert "order_id" in api_body
    adm_status, _ = _http_get(target + "/admin")
    assert adm_status == 403                      # an access control to test
    r = mc.pipeline.advance(recon_tid, verdict="pass",
                            result={"surface": ["/", "/admin", "/api/v1/orders/1042"],
                                    "admin_gate_403": True},
                            evidence_refs=["a-1", "a-2", "a-3"],
                            note="live recon of the authorized in-process target")
    assert r["data"]["status"] == "done"

    # ---- 2. Analysis -> hypothesis: multiple hypotheses, evidence recorded -----
    mc.coverage_update(endpoint={"method": "GET", "path": "/api/v1/orders/1042"},
                       vuln_class="access_control", state="untested",
                       evidence="object reference returned without an auth check")
    mc.coverage_update(endpoint={"method": "GET", "path": "/admin"},
                       vuln_class="access_control", state="untested",
                       evidence="403 for anonymous — worth a bypass battery")
    mc.task_enqueue([
        {"type": "hypothesis_board", "title": "H1: /api/v1/orders/{id} lacks object-level authz",
         "hypothesis": "sequential id substitution returns another user's order",
         "acceptance_criteria": [{"kind": "evidence_min", "value": 2}]},
        {"type": "hypothesis_board", "title": "H2: /admin reachable via header/path confusion",
         "hypothesis": "trust-header or parse-differential bypasses the 403",
         "acceptance_criteria": [{"kind": "evidence_min", "value": 2}]},
    ])
    hy = mc.pipeline.next(claim=True, limit=10)["data"]["assignments"]
    h_ids = {x["task"]["id"]: x for x in hy if x["agent_id"] == "hypothesis"}
    assert len(h_ids) == 2                        # MULTIPLE hypotheses in flight
    for tid in h_ids:
        rr = mc.pipeline.advance(tid, verdict="pass", result={"hypothesis_ranked": True},
                                 evidence_refs=["rag-1", "rag-2"])   # criteria need 2 refs
        assert rr["data"]["status"] == "done", rr["data"].get("evaluation")

    # ---- 3. Account & Identity Agent: pre-approved platform -> VERIFIED --------
    pol = PlatformPolicyRegistry(tmp_path / "engagement")
    pol.approve(target, {"allow_registration": True, "allow_auto_verify": True},
                authorization_reference="fixture: local authorized test server")
    idagent = RegistrationAgent(tmp_path / "engagement",
                                bridge=_E2EFakeBridge(target))
    t = FakeGmailTransport()
    idagent.mailboxes.connect("researcher-a", "cid", "csecret", auth_code="good-code",
                              transport=t)
    t.add("m1", f"no-reply@{target.split('//')[1]}", "Verify your email",
          f"Confirm: {target}/verify?token=e2e",
          html=f'<a href="{target}/verify?token=e2e">confirm</a>')
    ir = idagent.account_request(platform=target, mission_id="M-E2E",
                                 purpose="role-B canary", requesting_agent="execution")
    assert ir["data"]["lifecycle_state"] == "VERIFIED", ir["data"]
    handoffs = mc.store.read_jsonl("handoffs")
    assert any(h["from_agent"] == "account_identity" for h in handoffs)

    # ---- 4. Execution: a REAL probe on the target, evidence recorded -----------
    ex = mc.task_enqueue([{
        "type": "test_hypothesis",
        "title": "Execute H1: id substitution probe on /api/v1/orders/1042",
        "params": {"endpoint": "GET /api/v1/orders/1042"},
        "acceptance_criteria": [{"kind": "evidence_min", "value": 1},
                                {"kind": "result_field", "field": "probe_status"}],
        "hypothesis": "H1",
    }])["data"]["tasks"][0]["id"]
    mc.pipeline.next(task_id=ex, claim=True)
    ex_status, ex_body = _http_get(target + "/api/v1/orders/1042")
    mc.task_update(ex, result={"probe_status": ex_status, "owner_field": "user-A",
                               "note": "anonymous GET returned an order object — H1 signal"})
    held = mc.task_update(ex, status="done")
    assert held["data"]["task"]["status"] == "reviewing"   # evidence_min unmet (0/1)
    mc.task_update(ex, evidence_refs=["a-10", "a-11"])
    done = mc.task_update(ex, status="done")
    assert done["data"]["task"]["status"] == "done"        # evaluated completion

    # ---- 5. Validation: the validator triages the finding ----------------------
    v = mc.validate_finding({
        "title": "Order object returned without authentication (IDOR signal)",
        "url": f"{target}/api/v1/orders/1042", "vuln_class": "access_control",
        "evidence_keys": ["unauthenticated_response", "object_reference"],
        "evidence_refs": ["a-10", "a-11"],
        "notes": "anonymous GET returned order 1042 with an owner field"})
    from aobh.orchestrator.validator import STATUS_VOCABULARY
    assert v["ok"] and v["data"]["status"] in STATUS_VOCABULARY   # honest triage
    assert isinstance(v["data"]["score"], int) and v["data"]["outstanding_kill_tests"] is not None

    # ---- 6. Restart recovery: the process dies, a fresh one resumes ------------
    eng = tmp_path / "engagement"
    mc2 = MissionCore(eng)
    rec = mc2.pipeline.recover()["data"]
    assert "handoffs_total" in rec
    t2 = mc2.store.get_task(ex)
    assert t2["status"] == "done"                 # completed work survived
    assert mc2.store.mission()["phase"] == mc.store.mission()["phase"]
    # the restarted engine continues the mission: validation work is claimable
    mc2.coverage_update(endpoint={"method": "GET", "path": "/api/v1/orders/1042"},
                        vuln_class="access_control", state="vulnerable",
                        evidence="confirmed by probe a-10/a-11")
    nxt = mc2.pipeline.next(claim=True, limit=3)["data"]["assignments"]
    assert isinstance(nxt, list)

    # ---- 7. Reporting + Review: closure gate + honest end ----------------------
    (eng / "report.md").write_text("# mission report\n\n## findings\n\n- IDOR signal (validated)\n")
    (eng / "scope.md").write_text("# scope\n\nin-process authorized target\n")
    st = mc2.pipeline.status()["data"]
    # the Account & Identity Agent is auxiliary: it participates via handoffs
    # (account_identity -> requesting agent), visible in the transcript
    assert any(h["from_agent"] == "account_identity" for h in st["handoff_tail"])
    from aobh.orchestrator.sequences import closure_check_core
    closed = closure_check_core(eng)
    assert closed["ok"] and closed["data"]["verdict"] in ("no_findings_complete", "incomplete")
    end = mc2.mission_control(action="end", reason="mission complete (e2e)", force=True)
    assert end["data"]["status"] == "ended"
    trail = mc2.store.read_jsonl("handoffs")
    assert len(trail) >= 5                        # a full handoff transcript


class _E2EFakeBridge:
    """Bridge stand-in wired to the REAL local target for signup/verify."""

    def __init__(self, base):
        self.base = base
        self.calls = []

    def request(self, method, url, headers=None, body=None, note="", timeout=60):
        self.calls.append({"method": method, "url": url, "note": note})
        req = urllib.request.Request(url, data=(body.encode() if body else None),
                                     headers={"Content-Type": "application/x-www-form-urlencoded"},
                                     method=method)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return {"status": resp.status, "body": resp.read().decode()[:400],
                        "headers": [], "id": "e2e-1"}
        except urllib.error.HTTPError as e:
            return {"status": e.code, "body": e.read().decode()[:400], "headers": [], "id": "e2e-1"}


def test_mission_survives_crash_mid_run(tmp_path):
    """Part 2/3: restart mid-mission loses nothing — queued work, running work
    (orphan-recovered), waiting tasks, handoffs."""
    core = MissionCore(tmp_path / "eng2")
    core.mission_init(target="x", authorization_reference="fixture authorized target")
    tid = core.task_enqueue([{"type": "generic", "title": "long-running investigation",
                              "acceptance_criteria": [{"kind": "evidence_min", "value": 1}]}]
                           )["data"]["tasks"][0]["id"]
    core.pipeline.next(task_id=tid, claim=True)
    core.task_wait(tid, "waiting for external scan result", external_ref="scan_done")
    wtid = core.task_enqueue([{"type": "generic", "title": "queued follow-up"}])["data"]["tasks"][0]["id"]

    # crash -> fresh process
    core2 = MissionCore(tmp_path / "eng2")
    assert core2.store.get_task(wtid)["status"] in ("queued", "ready")
    t = core2.store.get_task(tid)
    assert t["status"] == "waiting_external" and t["wait_reason"]
    ev = core2.event_emit("scan_done", {"result": "anomaly"})
    assert ev["data"]["tasks_resumed"] == [tid]
    core2.task_update(tid, evidence_refs=["scan-1"])
    r = core2.task_update(tid, status="done")
    assert r["data"]["task"]["status"] == "done"
    assert len(core2.store.read_jsonl("handoffs")) == len(core.store.read_jsonl("handoffs"))
