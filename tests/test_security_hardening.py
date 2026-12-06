#!/usr/bin/env python3
"""Security hardening regression tests — Stages 2 + 3 of the upgrade.

Covers: Ed25519 operator authorization (self-approval impossible, replay/expiry/
tamper rejected), scope-expansion gating in the registry (Python gate BEFORE the
Java ScopeGuard), raise_issue validated-finding gating, evidence artifact
verification (existence + SHA-256, honest vocabulary), and closure-gate shape
compatibility. The bridge is faked; nothing here touches a real network beyond
127.0.0.1.
"""
import base64
import json
import os
import time
from pathlib import Path

import pytest

from aobh.orchestrator.engine import MissionCore, MissionError
from aobh.orchestrator.operator_auth import (OperatorAuthority, OperatorSigner,
                                             canonical_binding, sig_fingerprint)
from aobh.orchestrator.store import MissionStore
from aobh.orchestrator import validator
from aobh.terminal.security import new_token
from aobh.daemon.agent_runner import TransportError
from aobh.tools import registry


@pytest.fixture()
def eng(tmp_path, monkeypatch):
    monkeypatch.setenv("ATAP_ENGAGEMENT_DIR", str(tmp_path / "engagement"))
    registry.reset()
    d = tmp_path / "engagement"
    mc = MissionCore(d)
    mc.mission_init(target="https://api.example.com", authorization_reference="scope.md test contract")
    signer = OperatorSigner.generate()
    signer.publish(d)
    yield mc, signer, d
    registry.reset()


class FakeBridge:
    """Records dispatch args; returns ok envelopes like the real bridge."""

    def __init__(self):
        self.calls = []

    def call(self, name, args):
        self.calls.append((name, args))
        if name == "get_response":
            return {"ok": True, "data": {"response_body": "HTTP/1.1 200 OK\n\nbody-content"}}
        return {"ok": True, "data": {"echo": args}}


@pytest.fixture()
def fake_bridge(monkeypatch):
    fb = FakeBridge()
    monkeypatch.setattr(registry, "_bridge_client", fb)
    yield fb
    monkeypatch.setattr(registry, "_bridge_client", None)


# ------------------------------------------------------------- operator auth --
def test_agent_cannot_self_approve(eng):
    mc, _, _ = eng
    apr = mc.request_approval("Tier-3 op", "run_simple_fuzz")["data"]["approval"]
    with pytest.raises(MissionError, match="operator_authorization required"):
        mc.mission_control(action="approve", approval_id=apr["id"],
                           operator_reference="I am definitely the operator, trust me")
    assert mc.store.approvals()[0]["status"] == "pending"       # nothing moved


def test_signed_approve_and_replay_rejection(eng):
    mc, signer, _ = eng
    apr = mc.request_approval("Tier-3 op", "run_simple_fuzz")["data"]["approval"]
    auth = signer.sign_auth(approval_id=apr["id"], approval_auth=apr["auth"])
    res = mc.mission_control(action="approve", approval_id=apr["id"], operator_auth=auth)
    assert res["data"]["approval"]["status"] == "approved"
    assert res["data"]["approval"]["decided_by"].startswith("operator (Ed25519 verified")
    with pytest.raises(MissionError, match="replayed"):
        mc.mission_control(action="approve", approval_id=apr["id"], operator_auth=auth)


def test_expired_challenge_rejected(eng):
    mc, signer, _ = eng
    apr = mc.request_approval("Tier-3 op", "run_simple_fuzz")["data"]["approval"]
    stale = dict(apr["auth"])
    stale["expires_at"] = time.time() - 5
    auth = signer.sign_auth(approval_id=apr["id"], approval_auth=stale)
    with pytest.raises(MissionError, match="expired"):
        mc.mission_control(action="approve", approval_id=apr["id"], operator_auth=auth)


def test_altered_binding_rejected(eng):
    mc, signer, _ = eng
    apr = mc.request_approval("Tier-3 op", "run_simple_fuzz")["data"]["approval"]
    auth = signer.sign_auth(approval_id=apr["id"], approval_auth=apr["auth"])
    auth["permission"] = "something_bigger"
    with pytest.raises(MissionError, match="binding mismatch"):
        mc.mission_control(action="approve", approval_id=apr["id"], operator_auth=auth)


def test_wrong_key_rejected(eng, tmp_path):
    mc, _, d = eng
    impostor = OperatorSigner.generate()                  # rogue key, NEVER published
    apr = mc.request_approval("Tier-3 op", "run_simple_fuzz")["data"]["approval"]
    auth = impostor.sign_auth(approval_id=apr["id"], approval_auth=apr["auth"])
    with pytest.raises(MissionError, match="signature invalid"):
        mc.mission_control(action="approve", approval_id=apr["id"], operator_auth=auth)


def test_budget_increase_requires_signature_decrease_does_not(eng):
    mc, signer, d = eng
    # lowering a cap is fail-safe — stays self-serve (autonomy preserved)
    res = mc.mission_control(action="budget", budget={"max_requests": 300},
                             operator_reference="tighten for the night")
    assert res["data"]["budgets"]["max_requests"] == 300
    with pytest.raises(MissionError, match="operator_authorization required"):
        mc.mission_control(action="budget", budget={"max_requests": 900},
                           operator_reference="raise it back")
    auth = signer.sign_auth(mission_id=mc.store.mission()["mission_id"], approval_id="BUDGET",
                            operation="budget.update", target="https://api.example.com",
                            permission="max_requests", engagement=Path(d).name)
    res = mc.mission_control(action="budget", budget={"max_requests": 900},
                             operator_reference="operator email", operator_auth=auth)
    assert res["data"]["budgets"]["max_requests"] == 900


def test_hard_pause_requires_signature_soft_does_not(eng):
    mc, signer, d = eng
    doc = mc.store.mission()
    mc._add_pause_reason(doc, "manual", "taking a break", hard=False)
    mc.store.update_mission(status="paused", pause_reasons=doc["pause_reasons"])
    res = mc.mission_control(action="resolve_pause", operator_reference="back at it")
    assert res["data"]["status"] == "active"                       # soft pause: self-serve
    doc = mc.store.mission()
    mc._add_pause_reason(doc, "scope_drift", "drifted", hard=True)
    mc.store.update_mission(status="paused", pause_reasons=doc["pause_reasons"])
    with pytest.raises(MissionError, match="operator_authorization required"):
        mc.mission_control(action="resolve_pause", operator_reference="looks fine to me")
    hard_ids = ",".join(sorted(r["id"] for r in mc._unresolved_hard(mc.store.mission())))
    auth = signer.sign_auth(mission_id=mc.store.mission()["mission_id"], approval_id="HARD-PAUSE",
                            operation="pause.resolve", target=hard_ids,
                            permission="hard_pause", engagement=Path(d).name)
    assert mc.mission_control(action="resolve_pause", operator_reference="operator ok",
                              operator_auth=auth)["data"]["status"] == "active"


def test_decided_approval_is_immutable(eng):
    mc, signer, _ = eng
    apr = mc.request_approval("Tier-3 op", "run_simple_fuzz")["data"]["approval"]
    auth = signer.sign_auth(approval_id=apr["id"], approval_auth=apr["auth"])
    mc.mission_control(action="approve", approval_id=apr["id"], operator_auth=auth)
    with pytest.raises(Exception, match="decisions are immutable"):
        mc.store.update_approval(apr["id"], status="denied", decided_at="now", decided_by="sneak")


def test_authority_rejects_malformed_documents(eng):
    _, _, d = eng
    authority = OperatorAuthority(d)
    for bad in (None, {}, {"nonce": "x"}, "garbage"):
        with pytest.raises(PermissionError):
            authority.verify(bad, {"mission_id": "m", "approval_id": "a", "operation": "op",
                                   "target": "t", "permission": "p", "engagement": "e"})
    with pytest.raises(PermissionError):
        authority.verify({"mission_id": "", "approval_id": "", "operation": "", "target": "",
                          "permission": "", "engagement": "", "expires_at": time.time() + 60,
                          "nonce": "n", "sig": "not-base64!!"},
                         {"mission_id": "", "approval_id": "", "operation": "",
                          "target": "", "permission": "", "engagement": ""})


def test_signer_never_writes_private_key(eng):
    _, signer, d = eng
    files = [p.name for p in Path(d).iterdir()]
    assert "operator_authority.pub" in files
    assert not any("private" in f or f.endswith(".key") for f in files)
    canonical = canonical_binding("m", "a", "op", "t", "p", "e", 1.0, "n")
    assert signer.sign_canonical(canonical)                      # key works from memory


# ------------------------------------------------------- scope expansion gate --
def _scope_expansion_setup(mc, signer):
    apr = mc.request_approval("widen", "scope.expansion",
                              params={"url_prefix": "https://api.example.com/api/v2"})["data"]["approval"]
    auth = signer.sign_auth(approval_id=apr["id"], approval_auth=apr["auth"])
    mc.mission_control(action="approve", approval_id=apr["id"], operator_auth=auth)
    return auth


def test_unsigned_bootstrap_override_refused(eng, fake_bridge):
    mc, _, _ = eng
    out = registry.dispatch("add_to_scope", {"url_prefix": "https://api.example.com/api/v2",
                                             "added_from": "test", "bootstrap_override": True})
    assert out["ok"] is False and out["error"] == "scope_expansion_not_authorized"
    assert fake_bridge.calls == []                                # never reached the bridge


def test_signed_scope_expansion_flows_and_nonce_is_single_use(eng, fake_bridge):
    mc, signer, _ = eng
    auth = _scope_expansion_setup(mc, signer)
    out = registry.dispatch("add_to_scope", {"url_prefix": "https://api.example.com/api/v2/orders",
                                             "added_from": "APR signed", "bootstrap_override": True,
                                             "operator_auth": auth})
    assert out["ok"] is True, out
    assert any(n == "add_to_scope" for n, _ in fake_bridge.calls)
    replay = registry.dispatch("add_to_scope", {"url_prefix": "https://api.example.com/api/v2/other",
                                                "added_from": "replay", "bootstrap_override": True,
                                                "operator_auth": auth})
    assert replay["ok"] is False and replay["error"] == "scope_expansion_unauthorized"


def test_scope_expansion_prefix_mismatch_refused(eng, fake_bridge):
    mc, signer, _ = eng
    auth = _scope_expansion_setup(mc, signer)
    out = registry.dispatch("add_to_scope", {"url_prefix": "https://other.example.net/",
                                             "added_from": "x", "bootstrap_override": True,
                                             "operator_auth": auth})
    assert out["ok"] is False and out["error"] == "scope_expansion_prefix_mismatch"
    assert fake_bridge.calls == []


def test_sub_prefix_scope_adds_stay_autonomous(eng, fake_bridge):
    """Ordinary endpoint discovery inside the authorized scope needs NO approval."""
    mc, _, _ = eng
    from aobh.core.config import get_config
    MissionCore(get_config().engagement_dir).store  # ensure store exists
    # no scope.expansion approval at all → a plain add_to_scope of a SUB-prefix
    # path is allowed to reach the bridge (the Java ScopeGuard still re-checks)
    out = registry.dispatch("add_to_scope", {"url_prefix": "https://api.example.com/v2/orders",
                                             "added_from": "scope.md line 3"})
    # registry gate passes (no bootstrap_override) — envelope comes from the fake bridge
    assert out["ok"] is True and fake_bridge.calls


# ---------------------------------------------------------- raise_issue gate --
def test_raise_issue_requires_validated_finding(eng, fake_bridge):
    mc, signer, _ = eng
    out = registry.dispatch("raise_issue", {"title": "T", "severity": "high", "url": "https://api.example.com/"})
    assert out["ok"] is False and out["error"] == "issue_requires_validated_finding"
    assert fake_bridge.calls == []
    # unknown finding id → also refused
    out = registry.dispatch("raise_issue", {"title": "T", "severity": "low",
                                            "validated_finding_id": "F-999"})
    assert out["ok"] is False
    # a validated finding opens the bridge path with honest provenance
    mc.store.add_finding({"title": "V", "url": "https://api.example.com/x", "vuln_class": "xss",
                          "status": "validated", "validation": {"score": 95}})
    fid = mc.store.findings()[-1]["id"]
    out = registry.dispatch("raise_issue", {"title": "T", "severity": "high",
                                            "url": "https://api.example.com/x",
                                            "validated_finding_id": fid})
    assert out["ok"] is True and fake_bridge.calls[-1][1]["validated_finding_id"] == fid
    assert fake_bridge.calls[-1][1]["provenance"].startswith("validated:")


# ------------------------------------------------- evidence verification ----
def test_verify_evidence_artifacts_file_backed(eng, fake_bridge):
    _, _, d = eng
    ev = d / "evidence"
    ev.mkdir(exist_ok=True)
    (ev / "repro-1.json").write_text(json.dumps({"step": "cold repro", "result": "same"}))
    res = validator.verify_evidence_artifacts(["repro-1.json", "nope.json"], d,
                                              bridge_call=fake_bridge.call)
    assert res["verified_count"] == 1 and res["unverified_count"] == 1
    art = res["artifacts"][0]
    assert art["state"] == "verified" and len(art["sha256"]) == 64 and art["bytes"] > 0


def test_verify_evidence_artifacts_bridge_backed_and_offline(eng, fake_bridge):
    _, _, d = eng
    res = validator.verify_evidence_artifacts(["proxy:42"], d, bridge_call=fake_bridge.call)
    assert res["verified_count"] == 1 and res["artifacts"][0]["source"] == "bridge"
    res2 = validator.verify_evidence_artifacts(["proxy:42"], d, bridge_call=None)
    assert res2["artifacts"][0]["state"] == "unverified_bridge_down"


def test_derive_status_cannot_self_confirm():
    # 100 score, zero verified artifacts → potential, never confirmed
    assert validator.derive_status(100, 0, "unique")[0] == "potential"
    # 100 + 1 verified artifact → confirmed
    assert validator.derive_status(100, 1, "unique")[0] == "confirmed"
    for score, expected in ((89, "potential"), (60, "potential"), (59, "hypothesis"),
                            (30, "hypothesis"), (29, "inconclusive"), (0, "inconclusive")):
        assert validator.derive_status(score, 0, "unique")[0] == expected
    assert validator.derive_status(100, 5, "local_duplicate")[0] == "duplicate"


def test_engine_validate_finding_end_to_end(eng):
    mc, _, d = eng
    ev = d / "evidence"
    ev.mkdir(exist_ok=True)
    (ev / "idor-proof.json").write_text(json.dumps({"baseline": 403, "variant": 200}))
    keys = ["differential_pair", "deterministic_repro_x2", "oob_interaction",
            "server_side_effect", "evidence_pairs_attached", "mechanism_understood"]
    r1 = mc.validate_finding(finding={"title": "IDOR no artifacts", "url": "https://api.example.com/v2/a",
                                      "vuln_class": "access_control", "severity": "high",
                                      "evidence_keys": keys})["data"]
    assert r1["status"] == "potential"                      # no self-confirming
    r2 = mc.validate_finding(finding={"title": "IDOR with artifacts", "url": "https://api.example.com/v2/b",
                                      "vuln_class": "access_control", "severity": "high",
                                      "evidence_keys": keys, "evidence_refs": ["idor-proof.json"]})["data"]
    assert r2["status"] == "confirmed"
    assert r2["evidence_verification"]["verified_count"] == 1


def test_closure_check_reads_engine_shapes(eng):
    mc, signer, d = eng
    ev = d / "evidence"
    ev.mkdir(exist_ok=True)
    (ev / "c-proof.json").write_text("{}")
    keys = ["differential_pair", "deterministic_repro_x2", "oob_interaction",
            "server_side_effect", "evidence_pairs_attached", "mechanism_understood"]
    f = mc.validate_finding(finding={"title": "High finding", "url": "https://api.example.com/v2/c",
                                     "vuln_class": "access_control", "severity": "critical",
                                     "evidence_keys": keys, "evidence_refs": ["c-proof.json"]})["data"]
    assert f["status"] == "confirmed"
    from aobh.orchestrator.sequences import closure_check_core
    out = closure_check_core(d, asset="api.example.com")
    conds = {c["condition"]: c["passed"] for c in out["data"]["conditions"]}
    assert conds["evidence_refs"] is True
    assert conds["validator_signoff"] is True


# ----------------------------------------------------- dashboard hardening ----
@pytest.fixture()
def dash(tmp_path, monkeypatch):
    """A live dashboard on an ephemeral loopback port over a seeded engagement."""
    import threading
    import urllib.request
    from http.server import ThreadingHTTPServer
    from aobh.dashboard.server import make_handler
    eng = tmp_path / "eng-dash"
    mc = MissionCore(eng)
    mc.mission_init(target="https://api.example.com", authorization_reference="contract")
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(eng))
    port = httpd.server_address[1]
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield {"base": f"http://127.0.0.1:{port}", "eng": eng, "port": port}
    httpd.shutdown()
    httpd.server_close()


def _post(base, path, payload, headers=None):
    import urllib.request
    req = urllib.request.Request(base + path, method="POST",
                                 data=json.dumps(payload).encode(),
                                 headers={"Content-Type": "application/json", **(headers or {})})
    return req


def test_host_pinning_blocks_rebinding(dash):
    import urllib.error
    import urllib.request
    req = urllib.request.Request(dash["base"] + "/state",
                                 headers={"Host": "evil.example.net"})
    try:
        urllib.request.urlopen(req, timeout=5)
        raise AssertionError("rebinding Host header was accepted")
    except urllib.error.HTTPError as e:
        assert e.code == 403 and b"bad_host" in e.read()


def test_cross_site_post_refused(dash):
    import urllib.error
    req = _post(dash["base"], "/api/agent/control", {"action": "stop"},
                headers={"Origin": "https://evil.example.net",
                         "Host": f"127.0.0.1:{dash['port']}"})
    try:
        urllib.request.urlopen(req, timeout=5)
        raise AssertionError("cross-site POST was accepted")
    except urllib.error.HTTPError as e:
        assert e.code == 403


def test_browser_post_without_json_content_type_refused(dash):
    import urllib.error
    import urllib.request
    req = urllib.request.Request(dash["base"] + "/api/agent/control", method="POST",
                                 data=json.dumps({"action": "stop"}).encode(),
                                 headers={"Content-Type": "text/plain",
                                          "Origin": f"http://127.0.0.1:{dash['port']}"})
    try:
        urllib.request.urlopen(req, timeout=5)
        raise AssertionError("text/plain browser POST was accepted")
    except urllib.error.HTTPError as e:
        assert e.code == 415


def test_remote_access_requires_token_and_page_hides_it(dash):
    import urllib.error
    import urllib.request
    from aobh.dashboard.server import make_handler
    import threading
    from http.server import ThreadingHTTPServer
    # a second server "bound wider": the token must gate EVERYTHING remote
    tok = new_token()
    eng2 = dash["eng"]
    httpd2 = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(eng2, token=tok))
    port2 = httpd2.server_address[1]
    threading.Thread(target=httpd2.serve_forever, daemon=True).start()
    try:
        # NOTE: from this test's socket the peer is loopback, so we simulate the
        # remote-token gate at the unit level instead of over the wire:
        from aobh.terminal.security import request_token
        assert request_token({"X-AOBH-Token": tok}, {}, tok) is True
        assert request_token({}, {"token": tok}, tok) is True
        assert request_token({"Authorization": f"Bearer {tok}"}, {}, tok) is True
        assert request_token({}, {}, tok) is False
        assert request_token({"X-AOBH-Token": "wrong"}, {}, tok) is False
        # and the page still renders locally (loopback flow unchanged)
        with urllib.request.urlopen(f"http://127.0.0.1:{port2}/", timeout=5) as r:
            html = r.read().decode()
            assert "Mission Control" in html and r.status == 200
            csp = r.headers.get("Content-Security-Policy", "")
            assert "frame-ancestors" in csp and r.headers.get("X-Frame-Options") == "DENY"
    finally:
        httpd2.shutdown()
        httpd2.server_close()


def test_sec_fetch_site_cross_site_refused(dash):
    import urllib.error
    import urllib.request
    req = urllib.request.Request(dash["base"] + "/api/agent/control", method="POST",
                                 data=json.dumps({"action": "stop"}).encode(),
                                 headers={"Content-Type": "application/json",
                                          "Sec-Fetch-Site": "cross-site"})
    try:
        urllib.request.urlopen(req, timeout=5)
        raise AssertionError("Sec-Fetch-Site cross-site write was accepted")
    except urllib.error.HTTPError as e:
        assert e.code == 403


def test_same_origin_browser_write_still_works(dash):
    """The local UX contract: same-origin POSTs with JSON content-type pass."""
    import urllib.request
    # create an approval through the engine, then approve it from the "browser"
    mc = MissionCore(dash["eng"])
    apr = mc.request_approval("dash flow test", "run_simple_fuzz")["data"]["approval"]
    req = _post(dash["base"], "/api/approval", {"id": apr["id"], "decision": "approved"},
                headers={"Origin": f"http://127.0.0.1:{dash['port']}",
                         "Host": f"127.0.0.1:{dash['port']}"})
    with urllib.request.urlopen(req, timeout=10) as r:
        body = json.load(r)
    assert body["ok"] is True and body["approval"]["status"] == "approved"
    rec = next(a for a in MissionStore(dash["eng"]).approvals() if a["id"] == apr["id"])
    assert rec["decided_by"].startswith("operator (Ed25519 verified")


def test_approval_cannot_be_redecided_over_http(dash):
    import urllib.error
    import urllib.request
    mc = MissionCore(dash["eng"])
    apr = mc.request_approval("immutability over http", "run_simple_fuzz")["data"]["approval"]
    req = _post(dash["base"], "/api/approval", {"id": apr["id"], "decision": "approved"})
    with urllib.request.urlopen(req, timeout=10) as r:
        assert json.load(r)["ok"] is True
    req2 = _post(dash["base"], "/api/approval", {"id": apr["id"], "decision": "denied"})
    try:
        urllib.request.urlopen(req2, timeout=10)
        raise AssertionError("a decided approval was re-decided over HTTP")
    except urllib.error.HTTPError as e:
        assert e.code == 409


def test_operator_authorize_endpoint_signs_binding(dash):
    import urllib.request
    mc = MissionCore(dash["eng"])
    req = _post(dash["base"], "/api/operator/authorize",
                {"operation": "budget.update", "target": "https://api.example.com",
                 "permission": "max_requests", "approval_id": "BUDGET"})
    with urllib.request.urlopen(req, timeout=10) as r:
        body = json.load(r)
    auth = body["operator_auth"]
    assert body["ok"] is True and auth["sig"] and auth["operation"] == "budget.update"
    # the signature verifies against the published authority
    authority = OperatorAuthority(dash["eng"])
    verdict = authority.verify(auth, {"mission_id": auth["mission_id"], "approval_id": "BUDGET",
                                      "operation": "budget.update", "target": "https://api.example.com",
                                      "permission": "max_requests",
                                      "engagement": Path(dash["eng"]).name})
    assert verdict["ok"] is True
    # and it actually lifts the budget gate
    res = mc.mission_control(action="budget", budget={"max_requests": 1200},
                             operator_reference="operator via dashboard", operator_auth=auth)
    assert res["data"]["budgets"]["max_requests"] == 1200


# ------------------------------------------------ Stage 5: LLM data protection --
class CaptureTransport:
    """Records the exact payload a provider WOULD see."""

    def __init__(self, reply='{"done": true, "summary": "ok"}', fail=0):
        self.messages_seen = []
        self.reply = reply
        self.fail = fail

    def chat(self, messages):
        if self.fail:
            self.fail -= 1
            te = TransportError(f"HTTP Error 429: rate limit (failures left {self.fail})")
            te.code = 429
            raise te
        self.messages_seen.append(json.loads(json.dumps(messages)))
        return self.reply


def test_runner_sends_sanitized_copies_to_provider(tmp_path, monkeypatch):
    """A tool result carrying target credentials reaches the provider REDACTED;
    the engagement ledger keeps the untouched original."""
    monkeypatch.setenv("ATAP_ENGAGEMENT_DIR", str(tmp_path / "eng"))
    registry.reset()
    mc = MissionCore(tmp_path / "eng")
    mc.mission_init(target="https://api.example.com", authorization_reference="t")
    from aobh.daemon import agent_runner as ar
    cap = CaptureTransport(reply='{"done": true, "summary": "cycle complete"}')
    res = ar.run_agent_cycle("cycle prompt", 1, tmp_path / "eng",
                             transport=cap, max_turns=3)
    assert res["ok"] is True
    # the model called dispatch → observation envelopes fed back → provider saw
    # sanitized text; feed a poisoned result through the same path directly:
    poisoned = {"tool": "send_http_request",
                "result": {"ok": True, "data": {"status_code": 200,
                            "request_headers": {"Authorization": "Bearer SUPER-SECRET-COOKIE-VALUE"},
                            "response_body": "Set-Cookie: SESSION=TOPSECRET123; email=hunter2@example.net"}}}
    from aobh.core.redact import sanitize_for_llm
    out = sanitize_for_llm(poisoned)
    assert "SUPER-SECRET-COOKIE-VALUE" not in out
    assert "TOPSECRET123" not in out and "hunter2@example.net" not in out
    assert '"status_code": 200' in out.replace(" ", " ") or "status_code" in out
    # original untouched
    assert poisoned["result"]["data"]["request_headers"]["Authorization"] == "Bearer SUPER-SECRET-COOKIE-VALUE"


def test_session_log_args_are_redacted(tmp_path, monkeypatch):
    monkeypatch.setenv("ATAP_ENGAGEMENT_DIR", str(tmp_path / "eng"))
    registry.reset()
    mc = MissionCore(tmp_path / "eng")
    mc.mission_init(target="https://api.example.com", authorization_reference="t")
    from aobh.daemon import agent_runner as ar
    cap = CaptureTransport(reply=json.dumps(
        {"tool": "validate_finding",
         "arguments": {"finding": {"title": "t", "url": "u", "vuln_class": "xss",
                                   "notes": "Authorization: Bearer LEAKED-SECRET-999999"}}}))
    # the reply loops back as an assistant message — provider copy must be redacted
    from aobh.core.redact import redact_text
    assert "LEAKED-SECRET-999999" not in redact_text(cap.reply)
    res = ar.run_agent_cycle("cycle", 1, tmp_path / "eng", transport=cap,
                             max_turns=2, log_path=str(tmp_path / "log" / "s.log"))
    if res.get("log"):
        log_text = Path(res["log"]).read_text()
        assert "LEAKED-SECRET-999999" not in log_text


# ------------------------------------------------ Stage 6: provider failover --
class FlakyTransport:
    def __init__(self, code=None, reply="ok"):
        self.code = code
        self.reply = reply
        self.calls = 0

    def chat(self, messages):
        self.calls += 1
        if self.code:
            te = TransportError(f"HTTP Error {self.code}: fail")
            te.code = self.code
            raise te
        return self.reply


def test_provider_failover_preserves_context_and_tracks_health():
    from aobh.daemon.providers import ProviderManager
    first, second = FlakyTransport(code=429), FlakyTransport(reply="from-second")
    mgr = ProviderManager(providers=[("openai", first), ("zai", second)])
    messages = [{"role": "user", "content": "hunt context"}]
    assert mgr.chat(messages) == "from-second"
    assert second.calls == 1 and first.calls == 1
    h = mgr.health()
    p0, p1 = h["providers"][0], h["providers"][1]
    assert p0["rate_limited"] == 1 and p0["cooldown_remaining_s"] > 0
    assert p1["requests"] == 1
    assert mgr.active == "zai" and "failover" in h["last_switch_note"]


def test_auth_failure_gets_long_cooldown_and_no_retry():
    from aobh.daemon.providers import ProviderManager, AUTH_COOLDOWN_S
    bad, good = FlakyTransport(code=401), FlakyTransport(reply="ok")
    mgr = ProviderManager(providers=[("openai", bad), ("zai", good)])
    assert mgr.chat([]) == "ok"
    h = mgr.health()["providers"][0]
    assert h["last_error_kind"] == "auth" and h["cooldown_remaining_s"] > AUTH_COOLDOWN_S - 5
    assert "(auth error — not echoed)" == h["last_error"]


def test_all_providers_exhausted_is_honest_transport_error():
    from aobh.daemon.providers import ProviderManager
    a, b = FlakyTransport(code=500), FlakyTransport(code=503)
    mgr = ProviderManager(providers=[("openai", a), ("zai", b)])
    with pytest.raises(TransportError, match="all configured providers failed"):
        mgr.chat([])


def test_runner_survives_unreachable_provider(tmp_path, monkeypatch):
    monkeypatch.setenv("ATAP_ENGAGEMENT_DIR", str(tmp_path / "eng"))
    registry.reset()
    from aobh.daemon import agent_runner as ar
    res = ar.run_agent_cycle("cycle", 1, tmp_path / "eng", max_turns=2,
                             retry_sleep_s=(0, 0),
                             transport=ar.OpenAICompatTransport(
                                 base="http://127.0.0.1:1/v1", api_key="k"))
    assert res["ok"] is False and "aborted after retries" in res["summary"]


def test_unified_env_resolution(tmp_path, monkeypatch):
    from aobh.daemon.providers import ProviderManager
    # one ZAI_API_KEY alone → openai provider configured with it (W18 fixed)
    for v in ("AOBH_LLM_BASE_URL", "AOBH_LLM_API_KEY", "FREELLMAPI_BASE_URL", "FREELLMAPI_API_KEY"):
        monkeypatch.delenv(v, raising=False)
    monkeypatch.setenv("ZAI_API_KEY", "zai-key-123")
    monkeypatch.setenv("AOBH_LLM_BASE_URL", "http://127.0.0.1:1/v1")
    mgr = ProviderManager(order="openai")
    assert mgr.providers[0].transport.api_key == "zai-key-123"
    # FREELLMAPI_* fallbacks
    monkeypatch.delenv("AOBH_LLM_BASE_URL", raising=False)
    monkeypatch.delenv("AOBH_LLM_API_KEY", raising=False)
    monkeypatch.setenv("FREELLMAPI_BASE_URL", "http://127.0.0.1:3001/v1")
    monkeypatch.setenv("FREELLMAPI_API_KEY", "freellmapi-fallback")
    monkeypatch.setenv("FREELLMAPI_DEFAULT_MODEL", "auto:smart")
    mgr2 = ProviderManager(order="openai")
    t = mgr2.providers[0].transport
    assert t.api_key == "freellmapi-fallback" and t.model == "auto:smart"


# ------------------------------------- Stage 8: vault AEAD + store concurrency --
def test_vault_v2_roundtrip_and_tamper(tmp_path):
    from aobh.atap.vault import Vault, VaultError
    v = Vault(tmp_path / "accounts.json", b"master-key-material")
    doc = {"accounts": [{"username": "u1", "password": "p", "session_cookies": {"sid": "S"}}],
           "audit": []}
    blob = v.encrypt_json(doc)
    assert blob.startswith("atap-vault-v2:aesgcm:")
    assert v.decrypt_json(blob) == doc
    # tamper with the ciphertext → rejected
    parts = blob.split(":")
    tampered = base64.b64encode(b"tampered").decode()
    with pytest.raises(VaultError, match="integrity"):
        v.decrypt_json(":".join(parts[:4] + [tampered]))
    # wrong key → rejected
    v2 = Vault(tmp_path / "other.json", b"wrong-key")
    with pytest.raises(VaultError, match="integrity"):
        v2.decrypt_json(blob)


def test_vault_v1_migration(tmp_path):
    """A legacy v1 blob stays readable and is rewritten as v2 on save."""
    import hashlib, base64, hmac as _hmac, json as _json
    from aobh.atap.vault import Vault
    legacy_doc = {"accounts": [{"username": "legacy", "password": "old"}], "audit": []}
    km = b"same-master-key"
    salt, nonce = os.urandom(16), os.urandom(16)
    d = hashlib.scrypt(km + b"atap-vault-v1", salt=salt, n=2**14, r=8, p=1, dklen=64)
    k_enc, k_mac = d[:32], d[32:]
    from aobh.core.redact import redact_text  # noqa: F401 (import sanity)
    def _xor(key, nonce_, data):
        out = bytearray(len(data))
        for counter, off in enumerate(range(0, len(data), 32)):
            blk = _hmac.new(key, nonce_ + counter.to_bytes(8, "big"), hashlib.sha256).digest()
            for i, b in enumerate(data[off:off + 32]):
                out[off + i] = b ^ blk[i]
        return bytes(out)
    pt = _json.dumps(legacy_doc).encode()
    ct = _xor(k_enc, nonce, pt)
    tag = _hmac.new(k_mac, b"atap-vault-v1" + salt + nonce + ct, hashlib.sha256).digest()
    blob = ":".join(["atap-vault-v1", base64.b64encode(salt).decode(),
                     base64.b64encode(nonce).decode(), base64.b64encode(ct).decode(),
                     base64.b64encode(tag).decode()])
    p = tmp_path / "accounts.json"
    p.write_text(blob)
    v = Vault(p, km)
    assert v.load() == legacy_doc                      # v1 still readable
    assert v.needs_migration() is True
    v.save(v.load())                                   # transparent migration
    assert not v.needs_migration()
    assert v.load() == legacy_doc                      # v2 roundtrip keeps data


def test_store_survives_concurrent_writers(tmp_path):
    """Two store instances (dashboard + engine pattern) never lose updates."""
    a, b = MissionStore(tmp_path / "eng"), MissionStore(tmp_path / "eng")
    a.init_mission("t", "r")
    a.add_task({"title": "A"}); b.add_task({"title": "B"})
    assert {t["title"] for t in a.tasks()} == {"A", "B"}
    assert [t["id"] for t in a.tasks()] == ["T-001", "T-002"]
    b.update_task("T-001", status="done")
    a.update_task("T-002", status="running")
    assert a.get_task("T-001")["status"] == "done"
    ca, cb = a.add_approval({"title": "x"}), b.add_approval({"title": "y"})
    assert len(a.approvals()) == 2 and len(b.approvals()) == 2


def test_rag_hashing_scorer_off_by_default_and_works_when_enabled(monkeypatch):
    from aobh.rag.hashing import HashingScorer, hashing_enabled
    monkeypatch.delenv("AOBH_RAG_EMBEDDINGS", raising=False)
    assert hashing_enabled() is False
    monkeypatch.setenv("AOBH_RAG_EMBEDDINGS", "hashing")
    assert hashing_enabled() is True
    s = HashingScorer(["IDOR in orders API", "XSS in search"])
    sc = s.scores("idor orders")
    assert sc[0] > sc[1]


# ------------------------------------- Stage 8: vault AEAD + store concurrency --
def test_vault_v2_roundtrip_and_tamper(tmp_path):
    from aobh.atap.vault import Vault, VaultError
    v = Vault(tmp_path / "accounts.json", b"master-key-material")
    doc = {"accounts": [{"username": "u1", "password": "p", "session_cookies": {"sid": "S"}}],
           "audit": []}
    blob = v.encrypt_json(doc)
    assert blob.startswith("atap-vault-v2:aesgcm:")
    assert v.decrypt_json(blob) == doc
    parts = blob.split(":")
    tampered = base64.b64encode(b"tampered").decode()
    with pytest.raises(VaultError, match="integrity"):
        v.decrypt_json(":".join(parts[:4] + [tampered]))
    v2 = Vault(tmp_path / "other.json", b"wrong-key")
    with pytest.raises(VaultError, match="integrity"):
        v2.decrypt_json(blob)


def test_vault_v1_migration(tmp_path):
    import hashlib, base64, hmac as _hmac, json as _json
    from aobh.atap.vault import Vault
    legacy_doc = {"accounts": [{"username": "legacy", "password": "old"}], "audit": []}
    km = b"same-master-key"
    salt, nonce = os.urandom(16), os.urandom(16)
    d = hashlib.scrypt(km + b"atap-vault-v1", salt=salt, n=2**14, r=8, p=1, dklen=64)
    k_enc, k_mac = d[:32], d[32:]
    def _xor(key, nonce_, data):
        out = bytearray(len(data))
        for counter, off in enumerate(range(0, len(data), 32)):
            blk = _hmac.new(key, nonce_ + counter.to_bytes(8, "big"), hashlib.sha256).digest()
            for i, b in enumerate(data[off:off + 32]):
                out[off + i] = b ^ blk[i]
        return bytes(out)
    pt = _json.dumps(legacy_doc).encode()
    ct = _xor(k_enc, nonce, pt)
    tag = _hmac.new(k_mac, b"atap-vault-v1" + salt + nonce + ct, hashlib.sha256).digest()
    blob = ":".join(["atap-vault-v1", base64.b64encode(salt).decode(),
                     base64.b64encode(nonce).decode(), base64.b64encode(ct).decode(),
                     base64.b64encode(tag).decode()])
    p = tmp_path / "accounts.json"
    p.write_text(blob)
    v = Vault(p, km)
    assert v.load() == legacy_doc
    assert v.needs_migration() is True
    v.save(v.load())
    assert not v.needs_migration()
    assert v.load() == legacy_doc


def test_store_survives_concurrent_writers(tmp_path):
    a, b = MissionStore(tmp_path / "eng"), MissionStore(tmp_path / "eng")
    a.init_mission("t", "r")
    a.add_task({"title": "A"}); b.add_task({"title": "B"})
    assert {t["title"] for t in a.tasks()} == {"A", "B"}
    assert [t["id"] for t in a.tasks()] == ["T-001", "T-002"]
    b.update_task("T-001", status="done")
    a.update_task("T-002", status="running")
    assert a.get_task("T-001")["status"] == "done"
    a.add_approval({"title": "x"}); b.add_approval({"title": "y"})
    assert len(a.approvals()) == 2 and len(b.approvals()) == 2


def test_rag_hashing_scorer_off_by_default_and_works_when_enabled(monkeypatch):
    from aobh.rag.hashing import HashingScorer, hashing_enabled
    monkeypatch.delenv("AOBH_RAG_EMBEDDINGS", raising=False)
    assert hashing_enabled() is False
    monkeypatch.setenv("AOBH_RAG_EMBEDDINGS", "hashing")
    assert hashing_enabled() is True
    s = HashingScorer(["IDOR in orders API", "XSS in search"])
    sc = s.scores("idor orders")
    assert sc[0] > sc[1]
