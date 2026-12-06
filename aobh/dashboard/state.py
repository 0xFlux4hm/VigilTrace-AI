"""dashboard/state.py — one JSON snapshot of everything the AOBH agent has.

The dashboard page is a pure projection: every panel is bound to a real state
file in the engagement dir (or the live bridge), and anything absent degrades
to an explicit ``degraded`` entry instead of a blank panel. Readers never
write: the snapshot is built from the same MissionStore files the engine and
the daemon maintain, so the dashboard cannot corrupt agent state.

Subsystem → source map (the panel set mirrors this list):

    mission / budgets / counters   mission.json  (+ live GET /health when the bridge is up)
    tasks / coverage / memory      tasks.json, coverage.json, memory.json
    events feed                    events.jsonl + notifications.jsonl + checkpoints + daemon_log.jsonl
    findings / approvals           findings.json, approvals.json
    OOB                            oob.json
    novelty                        hypotheses.json (+ hypotheses_log.jsonl audit tail)
    tamper / WAF / captcha         tamper.json, waf_state.json, captcha_state.json
    REV                            rev_state.json, rev_model.json, rev_assets.json
    ATAP                           accounts.json, caught_mail.jsonl
    daemon                         daemon.json + DAEMON_STOP kill switch
    reports                        reports.jsonl (engagement) — RAG index counted separately
    tools registry                 aobh/tools/tools.json (manifest ↔ registry contract)
"""
from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any, Callable

from aobh.orchestrator.store import MissionStore

# Bridge /health counters the engine reconciles with mission.counters.
COUNTER_KEYS = ("requests_sent", "fuzz_requests", "redirect_following_requests", "send_errors",
                "tool_calls", "tool_errors", "rejected_out_of_scope", "rejected_other")
BUDGET_MAP = (   # (budget key, counter key, label)
    ("max_requests", "requests_sent", "requests"),
    ("max_fuzz_requests", "fuzz_requests", "fuzz"),
    ("max_tool_calls", "tool_calls", "tool_calls"),
)
SEVERITY_ORDER = ("critical", "high", "medium", "low", "info", "unrated")


def _load_json(path: Path) -> tuple[Any, bool]:
    """(data, ok) — a missing or unreadable file degrades to (None, False)."""
    try:
        with path.open("r", encoding="utf-8") as fh:
            return json.load(fh), True
    except (OSError, json.JSONDecodeError, ValueError):
        return None, False


def _load_jsonl(path: Path, limit: int | None = None) -> tuple[list[dict], bool]:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return [], False
    out = []
    for line in reversed(lines if limit is None else lines[-limit:]):
        try:
            rec = json.loads(line)
        except (json.JSONDecodeError, ValueError):
            continue
        if isinstance(rec, dict):
            out.append(rec)
    return out if limit is None else out[:limit], True


def _first_list(doc: Any, *keys: str) -> list:
    """Shape-agnostic list getter: dicts are probed by key, lists pass through."""
    if isinstance(doc, list):
        return doc
    if isinstance(doc, dict):
        for k in keys or ():
            if isinstance(doc.get(k), list):
                return doc[k]
        for v in doc.values():
            if isinstance(v, list):
                return v
    return []


def _summary(items: list, key: str) -> dict:
    counts: dict[str, int] = {}
    for item in items:
        name = str(item.get(key, "unknown")) if isinstance(item, dict) else "unknown"
        counts[name] = counts.get(name, 0) + 1
    return {"total": len(items), "counts": counts}


def _recent(items: list, limit: int = 6, ts_key: str = "created_at") -> list[dict]:
    def ts(rec: dict):
        return str(rec.get(ts_key) or rec.get("at") or rec.get("requested_at") or "")
    tail = sorted(items, key=ts, reverse=True)[:limit] if items else []
    return [{k: v for k, v in rec.items() if isinstance(v, (str, int, float, bool)) or v is None}
            for rec in tail]


def _minutes_since(stamp: str, now: float | None = None) -> float | None:
    if not stamp:
        return None
    try:
        start = time.mktime(time.strptime(stamp[:19], "%Y-%m-%dT%H:%M:%S"))
    except (ValueError, TypeError):
        return None
    return max(0.0, ((now or time.time()) - start) / 60.0)


def _bridge_state(bridge_client: Callable[[], dict | None] | None) -> dict:
    """Live bridge probe; the callable returns a /health dict or None."""
    health = None
    error = ""
    if bridge_client is not None:
        try:
            health = bridge_client()
        except Exception as exc:                     # any client failure is a degraded source
            error = f"{type(exc).__name__}: {exc}"
    if isinstance(health, dict) and health.get("ok"):
        counters = {k: int(health.get("counters", {}).get(k, 0)) for k in COUNTER_KEYS}
        return {"ok": True, "source": "live", "instance": str(health.get("instance", "")),
                "mode": str(health.get("mode", "")), "counters": counters, "error": ""}
    return {"ok": False, "source": "mission" if health is None else "unreachable",
            "instance": "", "mode": "", "counters": {}, "error": error}


def snapshot(engagement_dir: str | Path, bridge_client: Callable[[], dict | None] | None = None,
             now: float | None = None) -> dict:
    """Build the full dashboard snapshot. Every subsystem read is guarded; absent
    sources are named in ``degraded`` so the page can label blank panels honestly."""
    d = Path(engagement_dir)
    store = MissionStore(d)
    degraded: list[str] = []
    now = now or time.time()

    def guarded(name: str, reader: Callable[[], Any]):
        try:
            return reader()
        except Exception as exc:
            degraded.append(f"{name}: {type(exc).__name__}: {exc}")
            return None

    # ---- mission document -------------------------------------------------
    mission, ok = _load_json(d / "mission.json")
    if not ok:
        degraded.append("mission.json")
        mission = None
    mission = mission if isinstance(mission, dict) else {}
    counters = {**{k: 0 for k in COUNTER_KEYS}}
    for k, v in (mission.get("counters") or {}).items():
        if isinstance(v, (int, float)) and not isinstance(v, bool):
            counters[k] = int(v)
    bridge = guarded("bridge /health", lambda: _bridge_state(bridge_client))
    if bridge["ok"]:                                  # live counters win; mission counters are the fallback
        counters.update(bridge["counters"])
    session_started = str(mission.get("counters", {}).get("session_started_at", ""))
    session_minutes = _minutes_since(session_started, now)

    # ---- budgets ----------------------------------------------------------
    budgets_raw = mission.get("budgets") or {}
    budgets = []
    for key, counter, label in BUDGET_MAP:
        cap = budgets_raw.get(key)
        if not isinstance(cap, (int, float)) or cap <= 0:
            continue
        used = min(counters.get(counter, 0), cap * 3)   # cap*3 keeps a runaway agent visible
        pct = used / cap * 100.0
        budgets.append({"key": key, "label": label, "used": used, "cap": cap,
                        "pct": round(pct, 1), "state": "ok" if pct < 60 else ("warn" if pct < 85 else "bad")})
    if isinstance(budgets_raw.get("max_session_minutes"), (int, float)) and budgets_raw["max_session_minutes"] > 0:
        cap = budgets_raw["max_session_minutes"]
        used = session_minutes if session_minutes is not None else 0.0
        pct = used / cap * 100.0
        budgets.append({"key": "max_session_minutes", "label": "session_minutes",
                        "used": round(used, 1), "cap": cap, "pct": round(pct, 1),
                        "state": "ok" if pct < 60 else ("warn" if pct < 85 else "bad")})

    # ---- engine ledgers ---------------------------------------------------
    tasks, _ = _load_json(d / "tasks.json"); tasks = _first_list(tasks, "tasks")
    task_summary = _summary(tasks, "status")
    memory, ok_mem = _load_json(d / "memory.json"); memory = _first_list(memory, "memory")
    if not ok_mem:
        degraded.append("memory.json")
    events, _ = _load_jsonl(d / "events.jsonl", limit=40)
    notifications, _ = _load_jsonl(d / "notifications.jsonl", limit=40)
    dlog, _ = _load_jsonl(d / "daemon_log.jsonl", limit=40)
    checkpoints = [c for c in (mission.get("checkpoints") or []) if isinstance(c, dict)]
    feed = ([{**e, "_kind": "event"} for e in events]
            + [{**n, "_kind": "notification"} for n in notifications]
            + [{**c, "_kind": "checkpoint"} for c in checkpoints]
            + [{**r, "_kind": "daemon"} for r in dlog])
    feed = _recent(feed, limit=18, ts_key="created_at")

    findings, _ = _load_json(d / "findings.json"); findings = _first_list(findings, "findings")
    sev_counts = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        sev = str(f.get("severity", "unrated")).lower()
        sev_counts[sev if sev in sev_counts else "unrated"] += 1
    approvals, _ = _load_json(d / "approvals.json"); approvals = _first_list(approvals, "approvals")
    appr_pending = [a for a in approvals if a.get("status") == "pending"]
    appr_decided = [a for a in approvals if a.get("status") in ("approved", "denied")]

    # ---- subsystems --------------------------------------------------------
    oob, ok_oob = _load_json(d / "oob.json")
    if not ok_oob:
        degraded.append("oob.json")
    oob_payloads = _first_list(oob, "payloads")
    oob_interactions = _first_list(oob, "interactions")

    hyp, ok_hyp = _load_json(d / "hypotheses.json")
    if not ok_hyp:
        degraded.append("hypotheses.json")
    hypotheses = _first_list(hyp, "hypotheses", "items")
    hyp_audit, _ = _load_jsonl(d / "hypotheses_log.jsonl", limit=10)

    tamper, ok_t = _load_json(d / "tamper.json");      tamper = tamper if ok_t else None
    if not ok_t: degraded.append("tamper.json")
    waf, ok_w = _load_json(d / "waf_state.json");      waf = waf if ok_w else None
    if not ok_w: degraded.append("waf_state.json")
    captcha, ok_c = _load_json(d / "captcha_state.json"); captcha = captcha if ok_c else None
    if not ok_c: degraded.append("captcha_state.json")
    rev_state, ok_r1 = _load_json(d / "rev_state.json"); rev_state = rev_state if ok_r1 else None
    if not ok_r1: degraded.append("rev_state.json")
    rev_model, ok_r2 = _load_json(d / "rev_model.json"); rev_model = rev_model if ok_r2 else None
    rev_assets, ok_r3 = _load_json(d / "rev_assets.json"); rev_assets = rev_assets if ok_r3 else None
    if not (ok_r2 or ok_r3 or ok_r1): degraded.append("rev_*.json")
    accounts, ok_a = _load_json(d / "accounts.json")
    if not ok_a: degraded.append("accounts.json")
    account_list = _first_list(accounts, "accounts")
    caught, _ = _load_jsonl(d / "caught_mail.jsonl", limit=10)
    reports, _ = _load_jsonl(d / "reports.jsonl", limit=8)

    cov, ok_cov = _load_json(d / "coverage.json")
    if not ok_cov:
        degraded.append("coverage.json")
    coverage = cov if isinstance(cov, dict) else {}
    cov_endpoints = _first_list(coverage.get("endpoints") or [], "endpoints")

    # ---- daemon ------------------------------------------------------------
    daemon_doc, ok_d = _load_json(d / "daemon.json")
    if not ok_d:
        degraded.append("daemon.json")
    daemon_doc = daemon_doc if isinstance(daemon_doc, dict) else {}
    days = daemon_doc.get("days") or {}
    today = time.strftime("%Y-%m-%d", time.localtime(now))
    today_info = days.get(today) if isinstance(days.get(today), dict) else {}
    kill_switch = (d / "DAEMON_STOP").exists()

    # ---- tools registry ------------------------------------------------------
    manifest, ok_m = _load_json(Path(__file__).resolve().parents[1] / "tools" / "tools.json")
    if not ok_m:
        degraded.append("aobh/tools/tools.json")
    tools = _first_list(manifest, "tools")

    rag_index = Path(_env("H1_INDEX_PATH") or Path(__file__).resolve().parents[1] / "rag" / "index" / "reports.jsonl")
    rag_lines = 0
    try:
        rag_lines = sum(1 for _ in rag_index.open("rb"))
    except OSError:
        degraded.append(f"rag index ({rag_index.name})")

    return {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(now)),
        "engagement_dir": str(d),
        "mission": {
            "present": bool(mission), "mission_id": mission.get("mission_id", ""),
            "target": mission.get("target", ""), "program_url": mission.get("program_url", ""),
            "authorization_reference": mission.get("authorization_reference", ""),
            "status": mission.get("status", "absent"), "phase": mission.get("phase", "absent"),
            "session_started_at": session_started,
            "session_minutes": round(session_minutes, 1) if session_minutes is not None else None,
            "pause_reasons": len(mission.get("pause_reasons") or []),
            "checkpoints": len(checkpoints),
        },
        "bridge": bridge,
        "counters": counters,
        "budgets": budgets,
        "tasks": {**task_summary, "recent": _recent(tasks, 6, "updated_at")},
        "memory": {"total": len(memory), "recent": _recent(memory, 5)},
        "events": {"feed": feed, "sources": {
            "events": len(events), "notifications": len(notifications),
            "checkpoints": len(checkpoints), "daemon_log": len(dlog)}},
        "findings": {"total": len(findings), "by_severity": sev_counts, "recent": _recent(findings, 8)},
        "approvals": {"pending": _recent(appr_pending, 8, "requested_at"),
                      "decided_recent": _recent(appr_decided, 5, "decided_at"),
                      "pending_count": len(appr_pending), "total": len(approvals)},
        "oob": {"payloads": len(oob_payloads), "interactions": len(oob_interactions),
                "recent_interactions": _recent(oob_interactions, 8)},
        "novelty": {**_summary(hypotheses, "status"), "recent": _recent(hypotheses, 6),
                    "audit_tail": len(hyp_audit)},
        "tamper": _doc_summary(tamper), "waf": _doc_summary(waf),
        "captcha": _doc_summary(captcha),
        "rev": {**_doc_summary(rev_state), "model_present": rev_model is not None,
                "assets_present": rev_assets is not None},
        "atap": {"accounts": len(account_list),
                 "accounts_by_status": _summary(account_list, "status").get("counts", {}),
                 "caught_mail": len(caught)},
        "coverage": {"endpoints": len(cov_endpoints), "classes": len(coverage.get("classes") or []),
                     "matrix_keys": len(coverage.get("matrix") or {})},
        "daemon": {"present": ok_d, "pid": daemon_doc.get("pid"),
                   "started_at": daemon_doc.get("started_at"),
                   "queue": len(daemon_doc.get("queue") or []),
                   "campaigns": len(daemon_doc.get("campaigns") or {}),
                   "today_cycles": today_info.get("cycles", 0) if isinstance(today_info, dict) else 0,
                   "kill_switch": kill_switch},
        "reports": {"engagement": len(reports), "rag_index_docs": rag_lines},
        "tools": {"total": len(tools), "by_group": _summary(tools, "group").get("counts", {})},
        "degraded": degraded,
    }


def _doc_summary(doc: Any) -> dict:
    """A small, shape-agnostic digest for subsystem state docs."""
    if not isinstance(doc, dict):
        return {"present": False, "keys": {}}
    keys = {k: (len(v) if isinstance(v, (list, dict, str)) and not isinstance(v, bool) else v)
            for k, v in doc.items() if isinstance(v, (list, dict, str, int, float, bool))}
    return {"present": True, "keys": dict(list(keys.items())[:10])}


def _env(name: str) -> str:
    return os.environ.get(name, "")
