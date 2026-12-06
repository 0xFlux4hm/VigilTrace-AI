"""Layer 14 novelty tests — class matrix accounting, anomaly engine, the
hypothesis lifecycle and its evidence gate. All offline.
"""
from __future__ import annotations

import json

import pytest

from aobh.novelty import anomalies, hypotheses, matrix


# ---------- class matrix ----------

def test_matrix_complete_and_tiered():
    m = matrix.matrix()
    ids = [c["id"] for c in m["classes"]]
    assert len(ids) == m["total"] == len(set(ids))
    assert sum(m["tiers"].values()) == m["total"]
    for c in m["classes"]:
        assert c["tier"] in matrix.TIERS
        assert c["cwe"] and c["probe"]
    mech = set(m["by_tier"]["mechanical"])
    assert {"idor", "sqli_boolean", "reflected_xss", "ssrf_blind", "xxe",
            "mass_assignment"} <= mech
    assert "parser_confusion" in m["by_tier"]["hypothesis_only"]


def test_status_and_gaps_against_coverage():
    cov = {"classes": {"idor": {"tested": 2}, "xxe": {"n_a": 1}}}
    st = matrix.status(cov)
    rows = {r["id"]: r for r in st["rows"]}
    assert rows["idor"]["state"] == "tested"
    assert rows["xxe"]["state"] == "n_a(justified)"
    assert rows["reflected_xss"]["state"] == "untested"
    gaps = matrix.gaps(cov)
    assert gaps and gaps[0].endswith("(mechanical, CWE-639)")  # bola: first untested mechanical by id
    assert any(g.startswith("reflected_xss") for g in gaps)
    tiers_in_order = [g.split("(")[1].split(",")[0] for g in gaps]
    assert tiers_in_order == sorted(tiers_in_order,
                                    key=lambda t: {"mechanical": 0, "heuristic": 1,
                                                   "hypothesis_only": 2}[t])


def test_empty_coverage_reports_everything_untested():
    st = matrix.status({})
    assert st["untested"] == st["total"] and st["covered"] == 0


# ---------- anomaly engine ----------

def _obs(n, **kw):
    base = {"endpoint": "https://t.example.com/api/search", "status": 200,
            "length": 1000, "latency_ms": 100, "param": "q", "variant": "x"}
    base.update(kw)
    return [dict(base) for _ in range(n)]


def test_timing_cliff_flagged():
    obs = _obs(6)
    obs[-1]["latency_ms"] = 5000
    out = anomalies.scan(obs)
    kinds = [a["kind"] for a in out["anomalies"]]
    assert "timing_cliff" in kinds and out["anomalies"][0]["hypothesis_hint"]


def test_unexplained_length_delta_flagged():
    obs = _obs(6)
    obs[-1]["length"] = 3000
    out = anomalies.scan(obs)
    assert any(a["kind"] == "unexplained_delta" for a in out["anomalies"])


def test_status_shape_break_flagged():
    obs = _obs(5, status=401)
    obs.append(dict(obs[0], status=200, variant="authz_tamper"))
    out = anomalies.scan(obs)
    assert any(a["kind"] == "status_shape_break" for a in out["anomalies"])


def test_reflection_encoding_inconsistency_flagged():
    obs = _obs(5, reflected_raw=True)
    obs.append(dict(obs[0], reflected_raw=False, variant="y"))
    out = anomalies.scan(obs)
    assert any(a["kind"] == "reflection_encoding_inconsistency" for a in out["anomalies"])


def test_small_samples_honestly_skipped():
    out = anomalies.scan(_obs(3, latency_ms=9999))
    assert out["count"] == 0


# ---------- hypothesis board ----------

def test_hypothesis_lifecycle(tmp_path):
    h = hypotheses.propose(str(tmp_path), class_hint="parser_confusion",
                           target="/api/v1/ingest",
                           rationale="XML and JSON handlers disagree on the same body",
                           probe_plan=["baseline", "content-type swap", "double-submit"])
    assert h["id"] == "H-001" and h["status"] == "proposed"
    claimed = hypotheses.begin(str(tmp_path), "H-001")
    assert claimed["status"] == "in_testing"
    with pytest.raises(ValueError):
        hypotheses.resolve(str(tmp_path), "H-001", "confirmed")  # no evidence
    r = hypotheses.resolve(str(tmp_path), "H-001", "confirmed",
                           evidence=["probe a-17", "tamper.json#12"])
    assert r["status"] == "confirmed" and r["evidence"]
    log = (tmp_path / hypotheses.LOG).read_text(encoding="utf-8")
    assert "validator_route" in log


def test_open_hypotheses_tier_order(tmp_path):
    hypotheses.propose(str(tmp_path), "a", "t1", "r1", tier="hypothesis_only")
    hypotheses.propose(str(tmp_path), "b", "t2", "r2", tier="heuristic")
    open_ = hypotheses.open_hypotheses(str(tmp_path))
    assert open_[0]["class_hint"] == "b"


# ---------- tools (envelope contract) ----------

def test_novelty_tool_handlers(tmp_path):
    from aobh.novelty import tools as nt
    h = nt.register(str(tmp_path))
    r = h["class_matrix_status"]({})
    assert r["ok"] and r["data"]["total"] == matrix.matrix()["total"]
    r = h["hypothesis_next"]({})
    assert r["ok"] is False and r["error"] == "board_empty"
    r = h["hypothesis_propose"]({"class_hint": "cache_key_ambiguity",
                                 "target": "/api/v1/items",
                                 "rationale": "cache header set varies across identical GETs",
                                 "probe_plan": ["vary accept-encoding", "vary auth header"]})
    assert r["ok"] and r["data"]["tier"] == "hypothesis_only"
    r = h["hypothesis_next"]({})
    assert r["ok"] and r["data"]["hypothesis"]["status"] == "in_testing"
    r = h["hypothesis_resolve"]({"hypothesis_id": "H-001", "outcome": "confirmed"})
    assert r["ok"] is False  # evidence gate
    r = h["hypothesis_resolve"]({"hypothesis_id": "H-001", "outcome": "rejected",
                                 "note": "deterministic reject x2"})
    assert r["ok"] and r["data"]["hypothesis"]["status"] == "rejected"
    r = h["anomaly_scan"]({})  # no tamper.json yet
    assert r["ok"] and r["data"]["count"] == 0
