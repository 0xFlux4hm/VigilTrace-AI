"""hypotheses.py — the hypothesis board (Layer 14).

A hypothesis is a falsifiable bet about unexplained behavior: a class hint, a
target, a rationale and an explicit probe plan. The lifecycle is enforced:

    proposed -> in_testing -> confirmed | rejected | noise

``confirmed`` requires at least one evidence ref (a probe id, a source id, a
report line) — a hypothesis without evidence is returned to ``in_testing``,
never confirmed. The board is state in the engagement dir
(``hypotheses.json``) with an append-only audit trail
(``hypotheses_log.jsonl``), like every other engine store.
"""
from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path

STORE = "hypotheses.json"
LOG = "hypotheses_log.jsonl"
STATUS = ("proposed", "in_testing", "confirmed", "rejected", "noise")
OUTCOMES = ("confirmed", "rejected", "noise")
TIER_RANK = {"mechanical": 0, "heuristic": 1, "hypothesis_only": 2}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def load(dir_: str | Path) -> dict:
    p = Path(dir_) / STORE
    if p.exists():
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {"hypotheses": []}


def save(dir_: str | Path, doc: dict) -> None:
    p = Path(dir_) / STORE
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(doc, indent=2, sort_keys=True), encoding="utf-8")
    os.replace(tmp, p)


def _audit(dir_: str | Path, event: str, **fields) -> None:
    p = Path(dir_) / LOG
    p.parent.mkdir(parents=True, exist_ok=True)
    rec = {"ts": _now(), "event": event}
    rec.update(fields)
    with p.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, sort_keys=True) + "\n")


def propose(dir_: str | Path, class_hint: str, target: str, rationale: str,
            probe_plan: list[str] | None = None, tier: str = "hypothesis_only",
            source_anomaly: dict | None = None) -> dict:
    if not class_hint or not target:
        raise ValueError("hypothesis needs class_hint and target")
    if not rationale:
        raise ValueError("hypothesis needs a rationale — 'try stuff' is not a hypothesis")
    doc = load(dir_)
    n = len(doc["hypotheses"]) + 1
    h = {"id": f"H-{n:03d}", "class_hint": class_hint, "target": target,
         "rationale": rationale, "probe_plan": [str(s) for s in (probe_plan or [])],
         "tier": tier, "status": "proposed", "source_anomaly": source_anomaly or {},
         "evidence": [], "created_at": _now(), "resolved_at": None, "note": ""}
    doc["hypotheses"].append(h)
    save(dir_, doc)
    _audit(dir_, "proposed", id=h["id"], class_hint=class_hint, target=target)
    return h


def _get(doc: dict, h_id: str) -> dict:
    for h in doc["hypotheses"]:
        if h["id"] == h_id:
            return h
    raise ValueError(f"unknown hypothesis id: {h_id}")


def begin(dir_: str | Path, h_id: str) -> dict:
    doc = load(dir_)
    h = _get(doc, h_id)
    if h["status"] not in ("proposed", "in_testing"):
        raise ValueError(f"{h_id} is {h['status']}; only proposed hypotheses can begin testing")
    h["status"] = "in_testing"
    save(dir_, doc)
    _audit(dir_, "in_testing", id=h_id)
    return h


def resolve(dir_: str | Path, h_id: str, outcome: str,
            evidence: list[str] | None = None, note: str = "") -> dict:
    if outcome not in OUTCOMES:
        raise ValueError(f"outcome must be one of {OUTCOMES}")
    doc = load(dir_)
    h = _get(doc, h_id)
    if outcome == "confirmed" and not (evidence or []):
        raise ValueError(f"{h_id}: confirming requires evidence refs (probe/source/report ids) "
                         "— route through validate_finding before claiming")
    h["status"] = outcome
    h["evidence"] = [str(e) for e in (evidence or [])]
    h["note"] = note
    h["resolved_at"] = _now()
    save(dir_, doc)
    _audit(dir_, "resolved", id=h_id, outcome=outcome, evidence=h["evidence"])
    if outcome == "confirmed":
        _audit(dir_, "validator_route", id=h_id,
               note="confirmed hypothesis -> validate_finding, never a direct claim")
    return h


def open_hypotheses(dir_: str | Path, limit: int | None = None) -> list[dict]:
    """Proposed hypotheses, most-tractable first (tier rank, then age)."""
    open_ = [h for h in load(dir_)["hypotheses"] if h["status"] == "proposed"]
    open_.sort(key=lambda h: (TIER_RANK.get(h.get("tier", "hypothesis_only"), 9), h["created_at"]))
    return open_[:limit] if limit else open_


def board(dir_: str | Path) -> dict:
    hs = load(dir_)["hypotheses"]
    counts = {s: sum(1 for h in hs if h["status"] == s) for s in STATUS}
    return {"total": len(hs), "counts": counts, "hypotheses": hs}
