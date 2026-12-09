"""agent_transport.py — the bridge is OPTIONAL, never a choke point.

Policy change (operator directive): the agent must not depend on the Burp
bridge being reachable. When the bridge is down — or when the task genuinely
needs an agent-owned capability (browser-rendered SPA, interactive flow, a
tool the bridge does not expose) — the agent may drive its OWN tools as the
transport, under two framework-native conditions that keep the safety model
intact:

  1. `agent_transport_check` authorizes the send BEFORE it happens: the same
     fail-closed LOCAL scope registry the lab fallback enforces, the same
     budget governor, and the same paused-missions-yield-nothing rule. A
     refusal is a decision with a reroute, never a halt of other work.
  2. `agent_transport_log` records every agent-owned send AFTER it happens
     and bumps `requests_sent`, so the budget arithmetic stays honest across
     transports (bridge counters and agent-transport counters are the same
     ledger; sequences.py's gate already reads them together).

What did NOT change: scope law. An out-of-scope URL is refused on every path
— bridge, lab fallback, or agent-owned tools. Transport flexibility is not a
scope bypass; "bridge optional" means the agent is never stuck, not that the
authorization registry is.
"""
from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Callable

from aobh.core.authz import ScopeRegistry
from aobh.orchestrator.store import MissionStore

BRIDGE_PROBE_TIMEOUT = 1.5


def _bridge_up() -> bool:
    """Informative probe (same idiom as sequences.py): is the Burp bridge
    answering? Used only to advise transport choice, never to gate."""
    try:
        from aobh.core.config import get_config
        cfg = get_config()
        hdrs = {"Authorization": f"Bearer {cfg.bridge_token}"} if cfg.bridge_token else {}
        import urllib.request as ur
        r = ur.Request(f"{cfg.bridge_url.rstrip('/')}/health", headers=hdrs, method="GET")
        with ur.urlopen(r, timeout=BRIDGE_PROBE_TIMEOUT) as resp:
            return resp.status == 200
    except Exception:
        return False


def _law_check(dir_: Path, url: str) -> tuple[dict | None, ScopeRegistry | None,
                                              MissionStore | None]:
    """The shared refusal logic: scope (fail-closed), mission status, budget.
    Returns (refusal_envelope, scope, store) — refusal None means allowed."""
    scope = ScopeRegistry(dir_ / "scope.json")
    if not scope.covers(url):
        return ({"ok": False, "error": "out_of_scope",
                 "hint": f"{url} is not covered by the local scope registry — "
                         "no transport (bridge, lab fallback, or agent-owned "
                         "tools) may touch it. An operator must add it with "
                         "the authorization reference first."}, scope, None)
    store = MissionStore(dir_)
    mission = store.mission()
    if not mission:
        return ({"ok": False, "error": "mission_not_initialized",
                 "hint": "mission_init first — agent transports run under the "
                         "mission's scope/budget law like every other tool."}, scope, store)
    status = mission.get("status", "not_initialized")
    if status != "active":
        hard = [p.get("id", "?") + ":" + p.get("type", "?") for p in
                mission.get("pause_reasons", []) if p.get("hard") and not p.get("resolved_at")]
        return ({"ok": False, "error": f"mission_{status}",
                 "hint": f"paused/ended missions yield no work (status={status})"
                         + (f" — HARD pauses {hard} lift ONLY via mission_control "
                            f"action=resolve_pause with operator_reference." if hard else "")},
                scope, store)
    budgets = mission.get("budgets", {})
    counters = mission.get("counters", {})
    max_req = budgets.get("max_requests", 0)
    if max_req and counters.get("requests_sent", 0) >= max_req:
        return ({"ok": False, "error": "budget_exhausted",
                 "hint": f"requests_sent={counters.get('requests_sent')} >= "
                         f"max_requests={max_req} — testing blocked on every "
                         "transport; move to validation/report or ask the "
                         "operator for mission_control action=budget."}, scope, store)
    return None, scope, store


def register(engagement_dir: str | None) -> dict[str, Callable]:
    """agent_transport_check + agent_transport_log handlers (group transport)."""
    dir_ = Path(engagement_dir) if engagement_dir else Path("engagement")

    def agent_transport_check(args: dict) -> dict:
        started = time.time()
        url = str(args.get("url") or "")
        if not url:
            return {"ok": False, "error": "bad_arguments",
                    "hint": "agent_transport_check needs the url the agent-owned "
                            "tool is about to request."}
        refusal, _scope, _store = _law_check(dir_, url)
        if refusal:
            return refusal
        store = MissionStore(dir_)
        mission = store.mission()
        up = _bridge_up()
        store.append("run_log", {
            "tool": "agent_transport_check", "ok": True,
            "args_digest": json.dumps({"url": url[:200], "method": args.get("method", "GET")},
                                      ensure_ascii=False)[:400],
            "duration_ms": int((time.time() - started) * 1000)})
        try:
            store.bump("tool_calls")
        except Exception:
            pass
        return {"ok": True, "data": {
            "allowed": True, "url": url, "method": str(args.get("method") or "GET"),
            "transport": "agent_tool", "scope_source": "local_scope_registry",
            "bridge_up": up,
            "counters": dict(mission.get("counters", {})),
            "budgets": dict(mission.get("budgets", {})),
            "guidance": ("bridge is UP — prefer the bridge tools for proxy-recorded, "
                         "annotated evidence; use an agent-owned tool only when the "
                         "task requires it (browser-rendered SPA, interactive flow)"
                         if up else
                         "bridge is DOWN — agent-owned tools are the sanctioned "
                         "fallback; log every send via agent_transport_log so the "
                         "budget ledger stays honest")},
            "note": "authorization granted for agent-owned transport; scope law unchanged"}

    def agent_transport_log(args: dict) -> dict:
        started = time.time()
        url = str(args.get("url") or "")
        if not url:
            return {"ok": False, "error": "bad_arguments",
                    "hint": "agent_transport_log needs the url that was requested."}
        try:
            n = max(0, int(args.get("request_count", 1)))
        except (TypeError, ValueError):
            n = 1
        refusal, _scope, _store = _law_check(dir_, url)
        if refusal:
            return refusal
        store = MissionStore(dir_)
        rec = store.append("transport_log", {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "url": url, "method": str(args.get("method") or "GET"),
            "transport_name": str(args.get("transport_name") or "agent_tool"),
            "status_code": args.get("status_code"),
            "request_count": n,
            "note": str(args.get("note") or "")[:300],
            "evidence": args.get("evidence") or []})
        store.bump("requests_sent", n)
        store.append("run_log", {
            "tool": "agent_transport_log", "ok": True,
            "args_digest": json.dumps({"url": url[:200], "n": n,
                                       "transport_name": args.get("transport_name", "")},
                                      ensure_ascii=False)[:400],
            "duration_ms": int((time.time() - started) * 1000)})
        store.bump("tool_calls")
        mission = store.mission()
        return {"ok": True, "data": {"recorded": True, "record": rec,
                                     "counters": dict(mission.get("counters", {}))},
                "note": "agent-owned send recorded; requests_sent bumped so the "
                        "budget gate sees agent transports and bridge sends alike"}

    return {"agent_transport_check": agent_transport_check,
            "agent_transport_log": agent_transport_log}
