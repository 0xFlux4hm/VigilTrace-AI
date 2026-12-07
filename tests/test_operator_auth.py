#!/usr/bin/env python3
"""Stage 2 tests — the Ed25519 operator-authorization boundary (§3.1) and the
registry scope-expansion gate (§3.2).

Proves the five properties that make agent self-approval infeasible:
  * a signature over the canonical binding is the ONLY way through, and the
    agent holds at most the public key (a foreign key is refused);
  * challenges are short-lived (expiry) and single-use (nonce replay);
  * any altered binding field (mission/approval/operation/target/permission/
    engagement/expiry/nonce) is refused;
  * deny and other fail-safe actions stay self-serve; decisions are final;
  * budget raises need a signature, lowers do not; phase transitions move
    forward one step at a time (skipping would dodge sequence gates).

Also pins the Stage 2 §3.2 hardening: the agent-facing add_to_scope has NO
widening switch (bootstrap_override in agent args is ignored), the widened
prefix reaches the LOCAL registry on a verified expansion, and target-touching
bridge calls (send_http_request) leave run_log audit rows — the live run
(M-20261207-CC00) showed the audit trail had zero rows for real traffic.
"""
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

PKG = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PKG)

from aobh.core.authz import ScopeRegistry
from aobh.core.bridge import BridgeClient
from aobh.orchestrator.engine import MissionCore, MissionError
from aobh.orchestrator.operator_auth import (
    OperatorAuthority, OperatorSigner, attach_challenge, canonical_binding,
)
from aobh.tools import registry


# --------------------------------------------------------------------------
# 1. operator_auth unit: the cryptographic boundary
# --------------------------------------------------------------------------

def _fresh_authority(tmp_path) -> tuple[OperatorSigner, OperatorAuthority]:
    signer = OperatorSigner.generate()
    signer.publish(tmp_path)
    return signer, OperatorAuthority(tmp_path)


def _challenge(tmp_path, mission_id="M-1", target="http://t.example"):
    rec = attach_challenge({}, tmp_path, mission_id, target,
                           operation="approval.approve", permission="dangerous.thing")
    return rec["auth"]


def test_valid_challenge_verifies_and_nonce_is_single_use(tmp_path):
    signer, authority = _fresh_authority(tmp_path)
    auth = signer.sign_auth(approval_auth=_challenge(tmp_path))
    verdict = authority.verify(auth, dict(_challenge(tmp_path)))
    assert verdict["ok"] is True and verdict["sig_fingerprint"]
    authority.consume_nonce(auth["nonce"])
    with pytest.raises(PermissionError, match="replayed"):
        authority.consume_nonce(auth["nonce"])


def test_tampered_binding_field_refused(tmp_path):
    signer, authority = _fresh_authority(tmp_path)
    challenge = _challenge(tmp_path)
    for field in ("mission_id", "approval_id", "operation", "target",
                  "permission", "engagement"):
        auth = signer.sign_auth(approval_auth=challenge)
        auth[field] = auth[field] + "-altered"
        with pytest.raises(PermissionError, match="binding mismatch"):
            authority.verify(auth, dict(challenge))


def test_expired_authorization_refused(tmp_path):
    signer, authority = _fresh_authority(tmp_path)
    challenge = _challenge(tmp_path)
    auth = signer.sign_auth(approval_auth=challenge)
    auth["expires_at"] = 1.0  # 1970 — long past
    with pytest.raises(PermissionError, match="expired"):
        authority.verify(auth, dict(challenge))


def test_foreign_key_signature_refused_self_approval_infeasible(tmp_path):
    """The agent's key is not the operator's key: a well-formed authorization
    signed by ANY OTHER Ed25519 key is refused — forging would mean breaking
    Ed25519, not reading a file (the agent can read the whole engagement dir)."""
    signer, authority = _fresh_authority(tmp_path)
    rogue = OperatorSigner.generate()
    auth = rogue.sign_auth(approval_auth=_challenge(tmp_path))
    with pytest.raises(PermissionError, match="signature invalid"):
        authority.verify(auth, dict(_challenge(tmp_path)))


def test_missing_pubkey_fails_closed(tmp_path):
    signer = OperatorSigner.generate()  # never published to this engagement
    authority = OperatorAuthority(tmp_path)
    auth = signer.sign_auth(approval_auth=_challenge(tmp_path))
    with pytest.raises(PermissionError, match="no operator authority published"):
        authority.verify(auth, dict(_challenge(tmp_path)))


def test_canonical_binding_changes_with_every_field():
    base = dict(mission_id="M", approval_id="A", operation="op", target="t",
                permission="p", engagement="e", expires_at=1.0, nonce="n")
    ref = canonical_binding(**base)
    for k in base:
        altered = dict(base)
        altered[k] = "x" if isinstance(base[k], str) else 2.0
        assert canonical_binding(**altered) != ref, k


# --------------------------------------------------------------------------
# 2. engine level: budget, approve/deny, phase transitions
# --------------------------------------------------------------------------

@pytest.fixture()
def core(tmp_path):
    mc = MissionCore(str(tmp_path))
    mc.mission_init("http://t.example", "test authorization ticket 2026-12-07")
    return mc


def _signer_for(core, tmp_path) -> OperatorSigner:
    signer = OperatorSigner.generate()
    signer.publish(tmp_path)
    return signer


def test_budget_raise_needs_signature_lower_is_self_serve(core, tmp_path):
    with pytest.raises(MissionError, match="operator"):
        core.mission_control(action="budget", budget={"max_requests": 900},
                             operator_reference="agent asking for itself")
    # lowering a cap is conservative — no signature required
    out = core.mission_control(action="budget", budget={"max_requests": 400},
                               operator_reference="operator said tighten")
    assert out["data"]["budgets"]["max_requests"] == 400
    # raising now demands the Ed25519 document, bound to the exact permission
    signer = _signer_for(core, tmp_path)
    auth = signer.sign_auth(mission_id=core.store.mission()["mission_id"],
                            approval_id="BUDGET", operation="budget.update",
                            target="http://t.example", permission="max_requests",
                            engagement=tmp_path.name)
    out = core.mission_control(action="budget", budget={"max_requests": 900},
                               operator_reference="operator approved the raise",
                               operator_auth=auth)
    assert out["data"]["budgets"]["max_requests"] == 900
    with pytest.raises(PermissionError):
        core.operator.verify(auth, {})  # nonce consumed by the committed action


def test_approve_requires_signature_deny_is_self_serve_and_final(core, tmp_path):
    apr = core.request_approval("run the destructive probe", "destructive.probe")["data"]["approval"]
    with pytest.raises(MissionError, match="operator_authorization required|signature"):
        core.mission_control(action="approve", approval_id=apr["id"],
                             operator_reference="agent approving itself")
    signer = _signer_for(core, tmp_path)
    auth = signer.sign_auth(approval_auth=apr["auth"])
    out = core.mission_control(action="approve", approval_id=apr["id"],
                               operator_reference="operator clicked approve",
                               operator_auth=auth)
    assert out["data"]["approval"]["status"] == "approved"
    assert "Ed25519 verified" in out["data"]["approval"]["decided_by"]

    apr2 = core.request_approval("another gated op", "dangerous.thing")["data"]["approval"]
    deny = core.mission_control(action="deny", approval_id=apr2["id"],
                                operator_reference="operator refused")
    assert deny["data"]["approval"]["status"] == "denied"
    auth2 = signer.sign_auth(approval_auth=apr2["auth"])
    with pytest.raises(MissionError, match="denied — decisions are final"):
        core.mission_control(action="approve", approval_id=apr2["id"],
                             operator_reference="second attempt", operator_auth=auth2)


def test_phase_moves_forward_one_step_only(core):
    with pytest.raises(MissionError, match="phase skipped"):
        core.mission_control(action="phase", phase="3-test")
    assert core.mission_control(action="phase", phase="1-recon")["data"]["phase"] == "1-recon"
    with pytest.raises(MissionError, match="backward"):
        core.mission_control(action="phase", phase="0-bootstrap")


# --------------------------------------------------------------------------
# 3. registry gate: the agent has NO widening switch (§3.2)
# --------------------------------------------------------------------------

@pytest.fixture()
def lab(tmp_path, monkeypatch):
    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, fmt, *args):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    target = f"http://127.0.0.1:{srv.server_address[1]}"

    monkeypatch.setenv("ATAP_ENGAGEMENT_DIR", str(tmp_path))
    # pin the bridge DEAD at the env level too — other suites leak os.environ
    # globals (test_atap runs its stub bridge at import), so a rebuilt
    # bridge_client() must never reach a live stranger
    monkeypatch.setenv("BURP_BRIDGE_URL", "http://127.0.0.1:1")
    monkeypatch.setenv("BURP_BRIDGE_TOKEN", "dead")
    reg = ScopeRegistry(tmp_path / "scope.json")
    reg.add(target + "/", added_from="lab test authorization")
    reg.save()
    monkeypatch.setattr(registry, "_bridge_client",
                        BridgeClient(base="http://127.0.0.1:1", token="x", allow_direct=True))
    yield tmp_path, target
    srv.shutdown()
    srv.server_close()
    registry.reset()


def test_agent_supplied_override_flags_are_ignored(lab, monkeypatch):
    """bootstrap_override in agent args is not a switch anymore: the gate
    refuses the widening and NEVER forwards the flag to the bridge."""
    tmp_path, target = lab
    out = registry.dispatch("add_to_scope", {"url_prefix": "http://wide.example/",
                                             "added_from": "agent says scope.md says so",
                                             "bootstrap_override": True})
    assert out["ok"] is False and out["error"] == "scope_expansion_not_authorized"
    assert "scope.json" not in json.dumps(json.loads((tmp_path / "scope.json").read_text()))
    assert "http://wide.example" not in (tmp_path / "scope.json").read_text()


def test_verified_expansion_sets_engine_flag_and_updates_local_registry(lab):
    """The operator-signed path: gate verifies Ed25519, consumes the nonce,
    applies the prefix to the LOCAL registry (lab/direct sends enforce against
    scope.json), and forwards operator_override=True — which the dead bridge
    then refuses (the refusal proves the gate PASSED and the call proceeded)."""
    tmp_path, target = lab
    mc = MissionCore(str(tmp_path))
    mc.mission_init(target, "lab expansion authorization 2026-12-07")
    apr = mc.request_approval("widen to the api host", "scope.expansion",
                              params={"url_prefix": "http://api.example/"}
                              )["data"]["approval"]
    assert apr.get("auth", {}).get("operation") == "scope.expansion"

    signer = OperatorSigner.generate()
    signer.publish(tmp_path)
    # the operator approves first (approve verifies the signature but does NOT
    # consume a scope.expansion nonce — consumption happens at the actual call)
    mc.mission_control(action="approve", approval_id=apr["id"],
                       operator_reference="operator approved the widening",
                       operator_auth=signer.sign_auth(approval_auth=apr["auth"]))
    auth = signer.sign_auth(approval_auth=apr["auth"])

    out = registry.dispatch("add_to_scope", {"url_prefix": "http://api.example/",
                                             "added_from": f"approval {apr['id']}",
                                             "operator_auth": auth})
    assert out["ok"] is False and "bridge unreachable" in out["error"]  # gate passed
    doc = json.loads((tmp_path / "scope.json").read_text())
    assert any(e["prefix"].startswith("http://api.example") for e in doc["entries"])
    consumed = next(a for a in MissionCore(str(tmp_path)).store.approvals()
                    if a["id"] == apr["id"])
    assert consumed.get("scope_auth_consumed") is True


def test_send_http_request_leaves_run_log_audit_row(lab, monkeypatch):
    """Live-found defect #5: real sends must appear in the mission audit trail,
    with the transport label (direct sends were invisible before Stage 2)."""
    tmp_path, target = lab
    monkeypatch.setenv("ATAP_ALLOW_DIRECT", "1")
    out = registry.dispatch("send_http_request", {"url": target + "/probe", "method": "GET"})
    assert out["ok"] is True and out["data"]["transport"] == "direct"
    rows = [json.loads(l) for l in (tmp_path / "run_log.jsonl").read_text().splitlines()]
    hit = [r for r in rows if r.get("tool") == "send_http_request"]
    assert hit and hit[-1]["transport"] == "direct" and hit[-1]["ok"] is True
    assert json.loads(hit[-1]["args_digest"]).get("url", "").startswith(target)
