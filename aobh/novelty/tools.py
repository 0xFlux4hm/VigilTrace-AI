"""tools.py — the five novelty handlers (aobh.novelty.tools.register).

``anomaly_scan`` reads recorded observations: explicit ``observations`` from
the caller, or the tamper store's classified probes (``tamper.json``) mapped
into observation dicts. The scan is offline and honest about what it lacks —
no timing/length data recorded means those checks report as skipped, never
as passed.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Callable

from aobh.novelty import anomalies, hypotheses, matrix


def _config_dir(engagement_dir: str | None) -> str:
    if engagement_dir:
        return engagement_dir
    from aobh.core.config import get_config
    return str(get_config().engagement_dir)


def _observations_from_tamper(dir_: str) -> list[dict]:
    """Map classified tamper probes into anomaly observations (best effort)."""
    p = Path(dir_) / "tamper.json"
    out: list[dict] = []
    if not p.exists():
        return out
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return out
    probes = doc.get("probes") if isinstance(doc, dict) else None
    if not isinstance(probes, list):
        return out
    for pr in probes:
        if not isinstance(pr, dict):
            continue
        out.append({
            "endpoint": pr.get("endpoint") or pr.get("asset") or "tamper",
            "param": pr.get("param", ""),
            "variant": pr.get("variant", ""),
            "status": pr.get("tampered_status") if isinstance(pr.get("tampered_status"), int) else None,
            "length": None, "latency_ms": None, "reflected_raw": None,
            "signal": pr.get("signal", ""),
        })
    return out


def register(engagement_dir: str | None) -> dict[str, Callable]:
    """Build the 5-novelty-tool handler map over `engagement_dir`."""
    dir_ = _config_dir(engagement_dir)

    def class_matrix_status(args: dict) -> dict:
        cov = {}
        p = Path(dir_) / "coverage.json"
        if p.exists():
            try:
                cov = json.loads(p.read_text(encoding="utf-8"))
            except Exception:
                cov = {}
        st = matrix.status(cov)
        m = matrix.matrix()
        return {"ok": True, "data": {
            "tiers": m["tiers"], "total": st["total"], "covered": st["covered"],
            "untested": st["untested"], "rows": st["rows"], "note": st["note"]}}

    def anomaly_scan(args: dict) -> dict:
        obs = args.get("observations")
        if not isinstance(obs, list) or not obs:
            obs = _observations_from_tamper(dir_)
            source = "tamper.json probes"
        else:
            source = "explicit observations"
        result = anomalies.scan(obs)
        return {"ok": True, "data": {"source": source, **result}}

    def hypothesis_propose(args: dict) -> dict:
        try:
            h = hypotheses.propose(
                dir_, class_hint=args.get("class_hint", ""),
                target=args.get("target", ""),
                rationale=args.get("rationale", ""),
                probe_plan=args.get("probe_plan") or [],
                tier=args.get("tier", "hypothesis_only"),
                source_anomaly=args.get("source_anomaly") or {})
            return {"ok": True, "data": h}
        except ValueError as e:
            return {"ok": False, "error": "hypothesis_invalid", "hint": str(e)}

    def hypothesis_next(args: dict) -> dict:
        open_ = hypotheses.open_hypotheses(dir_)
        if not open_:
            return {"ok": False, "error": "board_empty",
                    "hint": "no proposed hypotheses — run anomaly_scan and promote what it flags, "
                            "or hypothesis_propose one from a recon observation"}
        h = open_[0]
        if args.get("claim", True):
            h = hypotheses.begin(dir_, h["id"])
        return {"ok": True, "data": {"hypothesis": h, "remaining": len(open_) - 1,
                                     "how": "execute probe_plan through the Layer 12 tamper loop "
                                            "(baseline, one variable per probe, res_diff), then "
                                            "hypothesis_resolve with evidence refs"}}

    def hypothesis_resolve(args: dict) -> dict:
        try:
            h = hypotheses.resolve(
                dir_, h_id=args.get("hypothesis_id", ""),
                outcome=args.get("outcome", ""),
                evidence=args.get("evidence") or [],
                note=args.get("note", ""))
            return {"ok": True, "data": {"hypothesis": h,
                                         "next": "validate_finding with the same evidence"
                                         if h["status"] == "confirmed" else None}}
        except ValueError as e:
            return {"ok": False, "error": "hypothesis_resolve", "hint": str(e)}

    return {"class_matrix_status": class_matrix_status, "anomaly_scan": anomaly_scan,
            "hypothesis_propose": hypothesis_propose, "hypothesis_next": hypothesis_next,
            "hypothesis_resolve": hypothesis_resolve}
