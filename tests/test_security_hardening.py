#!/usr/bin/env python3
"""Security hardening regression tests — Stages 2 + 3 of the upgrade.

Covers: Ed25519 operator authorization (self-approval impossible, replay/expiry/
tamper rejected), scope-expansion gating in the registry (Python gate BEFORE the
Java ScopeGuard), raise_issue validated-finding gating, evidence artifact
verification (existence + SHA-256, honest vocabulary), and closure-gate shape
compatibility. The bridge is faked; nothing here touches a real network beyond
127.0.0.1.
"""
import json
import time
from pathlib import Path

import pytest

from aobh.orchestrator.engine import MissionCore, MissionError
from aobh.orchestrator.operator_auth import (OperatorAuthority, OperatorSigner,
                                             canonical_binding, sig_fingerprint)
from aobh.orchestrator import validator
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
    mc._add_pause_reason(mc.store.mission(), "manual", "taking a break", hard=False)
    mc.store.update_mission(status="paused")
    res = mc.mission_control(action="resolve_pause", operator_reference="back at it")
    assert res["data"]["status"] == "active"                       # soft pause: self-serve
    mc._add_pause_reason(mc.store.mission(), "scope_drift", "drifted", hard=True)
    mc.store.update_mission(status="paused")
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
