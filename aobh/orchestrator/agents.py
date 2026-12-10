#!/usr/bin/env python3
"""agents.py — the 10-agent mission pipeline: named stages, structured handoffs,
acceptance-criteria evaluation, adaptive returns, restart recovery.

Layer 16. The MissionCore queue (dag.py) already owns priorities, dependencies,
auto-retry and prereq injection; this module adds the AGENT layer on top of it:

    OBSERVE -> UNDERSTAND -> HYPOTHESIZE -> PRIORITIZE -> PLAN -> EXECUTE ->
    ANALYZE -> VALIDATE -> REPORT -> REVIEW

Every task in the queue is worked BY an agent; every stage change between agents
is a recorded, structured handoff (append-only handoffs.jsonl) with a payload
reference, reason and evidence refs. A handoff is data, not prose: the next
agent reads the task + handoff record from the engagement dir and continues —
the same file-based contract that lets a restarted process resume (§13.8).

Adaptive: a stage may return work to an earlier stage (validation rejects ->
hypothesis/analysis; review finds gaps -> any earlier stage). Returns are
bounded (max_returns_per_task) so a ping-pong loop becomes a BLOCKED task with
a notification instead of an infinite loop — stagnation is detected, never
silently abandoned.

Acceptance criteria: a task may declare machine-checkable criteria (evidence
minimums, result fields, coverage states, finding verdicts, artifacts). Task
completion is EVALUATED, not declared: task_update(status="done") on a task
with unmet criteria parks it in status="reviewing" with the missing list — the
Validation/Review agent must produce the missing evidence or fail the task
honestly. Tasks without criteria complete as before (back-compat).

External state (handoffs.jsonl) lives in the engagement dir like every other
engine file, so restart recovery is: re-instantiate MissionCore + AgentPipeline
and call pipeline_recover() — stale running tasks requeue, expired external
waits resolve, reviewing tasks surface for evaluation.
"""
from __future__ import annotations

import json
import time
from pathlib import Path

from aobh.orchestrator.dag import TASK_PLAYBOOKS

MAX_RETURNS_PER_TASK = 4

AGENT_ORDER = [
    "mission_controller", "reconnaissance", "analysis", "hypothesis",
    "prioritization", "planning", "execution", "validation", "reporting", "review",
]

# auxiliary agent: serves account/identity requests from ANY stage via handoffs
AUX_AGENTS = ["account_identity"]

AGENT_SPECS: dict[str, dict] = {
    "mission_controller": {
        "title": "Mission Controller",
        "stage": "control",
        "owns_types": ["bootstrap_scope", "coverage_gaps_review"],
        "responsibilities": [
            "understand mission objectives and authorized scope",
            "create and maintain the mission task queue (assign, prioritize, de-dupe)",
            "track dependencies, priorities and completion",
            "resume unfinished work after interruptions or restarts",
        ],
        "next": "reconnaissance",
        "returns_to": [],
    },
    "reconnaissance": {
        "title": "Reconnaissance Agent",
        "stage": "observe",
        "owns_types": ["recon_inventory", "waf_fingerprint", "coverage_seed", "rev_asset_pull",
                       "rev_js_mine", "rev_api_probe"],
        "responsibilities": [
            "discover authorized assets, endpoints, technologies, parameters and behavior",
            "organize findings into structured evidence (coverage matrix + attack-surface.md)",
            "continue until the task's acceptance criteria are satisfied",
        ],
        "next": "analysis",
        "returns_to": ["mission_controller"],
    },
    "analysis": {
        "title": "Analysis Agent",
        "stage": "understand",
        "owns_types": ["coverage_fill", "rev_model", "rag_briefing"],
        "responsibilities": [
            "analyze collected evidence for security-relevant behavior and weaknesses",
            "correlate with RAG corpus precedents and target memory",
            "split ambiguous signals into separate observations",
        ],
        "next": "hypothesis",
        "returns_to": ["reconnaissance"],
    },
    "hypothesis": {
        "title": "Hypothesis Generation Agent",
        "stage": "hypothesize",
        "owns_types": ["hypothesis_board"],
        "responsibilities": [
            "generate testable vulnerability hypotheses (hypothesis_propose)",
            "maintain MULTIPLE active hypotheses — never stop at the first possibility",
            "record supporting and contradicting evidence per hypothesis",
        ],
        "next": "prioritization",
        "returns_to": ["analysis", "reconnaissance"],
    },
    "prioritization": {
        "title": "Vulnerability Prioritization Agent",
        "stage": "prioritize",
        "owns_types": ["veteran_rank"],
        "responsibilities": [
            "rank hypotheses by impact, likelihood, novelty and testing cost (veteran_prioritize)",
            "pick the most valuable next investigation and say why",
        ],
        "next": "planning",
        "returns_to": ["hypothesis"],
    },
    "planning": {
        "title": "Test Planning Agent",
        "stage": "plan",
        "owns_types": ["test_plan"],
        "responsibilities": [
            "convert the hypothesis into a structured, reproducible test plan",
            "define expected results and the validation requirement up front",
            "one variable per probe; declare the res_diff comparison plan",
        ],
        "next": "execution",
        "returns_to": ["prioritization"],
    },
    "execution": {
        "title": "Execution Agent",
        "stage": "execute",
        "owns_types": ["test_hypothesis", "tamper_run", "waf_bypass_eval", "fuzz_run",
                       "identity_provision"],
        "responsibilities": [
            "execute approved tests with the hunting tools inside scope law",
            "record requests, responses, observations and errors as evidence refs",
            "NEVER claim a test was performed without an execution record",
        ],
        "next": "validation",
        "returns_to": ["planning"],
    },
    "validation": {
        "title": "Validation Agent",
        "stage": "validate",
        "owns_types": ["validate_step", "validate_finding"],
        "responsibilities": [
            "independently evaluate candidate findings (validate_finding + kill tests)",
            "separate confirmed vulnerabilities from observations and hypotheses",
            "reject unsupported conclusions; name the evidence still missing",
        ],
        "next": "reporting",
        "returns_to": ["hypothesis", "analysis", "execution"],
    },
    "reporting": {
        "title": "Reporting Agent",
        "stage": "report",
        "owns_types": ["report_section", "raise_issue", "atap_cleanup"],
        "responsibilities": [
            "produce clear, technically reproducible reports",
            "include impact, affected component, evidence, reproduction steps, remediation",
            "disclose accounts created (atap_cleanup disclosure_block)",
        ],
        "next": "review",
        "returns_to": ["validation"],
    },
    "review": {
        "title": "Mission Review Agent",
        "stage": "review",
        "owns_types": ["mission_review"],
        "responsibilities": [
            "review the whole mission: incomplete tasks, unresolved hypotheses, gaps",
            "return unfinished work to the appropriate earlier agent",
            "confirm closure_check conditions before the mission may end",
        ],
        "next": None,  # review hands NEW work back to mission_controller via handoffs
        "returns_to": AGENT_ORDER[:-1],
    },
    "account_identity": {
        "title": "Account & Identity Agent",
        "stage": "auxiliary",
        "owns_types": ["identity_provision"],
        "responsibilities": [
            "manage Gmail identities over the official Gmail API (OAuth 2.0)",
            "check the registry before any registration; register only pre-approved platforms",
            "complete ordinary email verification where the platform policy permits",
            "hand structured account references to the requesting agent",
        ],
        "next": None,  # returns the handoff payload to the requesting agent
        "returns_to": [],
    },
}

# task type -> default owning agent (unlisted types route by mission phase)
AGENT_FOR_TYPE: dict[str, str] = {}
for _a, _spec in AGENT_SPECS.items():
    for _t in _spec["owns_types"]:
        AGENT_FOR_TYPE[_t] = _a

PHASE_AGENT: dict[str, str] = {
    "0-bootstrap": "mission_controller", "1-recon": "reconnaissance",
    "2-triage": "analysis", "3-testing": "execution", "4-validation": "validation",
    "5-report": "reporting",
}

# the 10-stage investigation cycle (work order Part 3)
INVESTIGATION_CYCLE = ["observe", "understand", "hypothesize", "prioritize", "plan",
                       "execute", "analyze", "validate", "report", "review"]


class AgentError(Exception):
    def __init__(self, error: str, hint: str = ""):
        super().__init__(error)
        self.error, self.hint = error, hint


# ---------------------------------------------------------------------------
# acceptance criteria — machine-checkable completion gates
# ---------------------------------------------------------------------------

def evaluate_acceptance(task: dict, store) -> dict:
    """Evaluate a task's acceptance_criteria against the store. Fail-closed:
    an unknown criterion kind counts as unmet. Empty criteria list = met."""
    criteria = task.get("acceptance_criteria") or []
    results, missing = [], []
    for c in criteria:
        kind = c.get("kind", "")
        ok, detail = False, ""
        if kind == "evidence_min":
            ok = len(task.get("evidence_refs", [])) >= int(c.get("value", 1))
            detail = f"{len(task.get('evidence_refs', []))}/{c.get('value', 1)} evidence refs"
        elif kind == "evidence_ref_exists":
            ok = bool(task.get("evidence_refs"))
            detail = "at least one evidence ref" if ok else "no evidence refs recorded"
        elif kind == "result_field":
            ok = task.get("result", {}).get(c.get("field", "")) not in (None, "", [], {})
            detail = f"result.{c.get('field', '')}"
        elif kind == "outcome":
            ok = task.get("result", {}).get("outcome") == c.get("value")
            detail = f"result.outcome == {c.get('value')!r}"
        elif kind == "coverage_state":
            cov = store.coverage()
            cell = (cov.get("matrix", {}).get(c.get("endpoint", ""), {}) or {}).get(c.get("vuln_class", ""), {})
            want = c.get("state", "")
            ok = bool(cell) and cell.get("state") == want and cell.get("state") != "untested"
            detail = f"coverage {c.get('endpoint', '')} x {c.get('vuln_class', '')} == {want}"
        elif kind == "finding_status":
            f = next((x for x in store.findings() if x["id"] == c.get("finding_id")), None)
            ok = bool(f) and f.get("status") in (c.get("in") or ["validated", "confirmed"])
            detail = f"finding {c.get('finding_id', '?')} status"
        elif kind == "artifact":
            p = store.dir / str(c.get("path", ""))
            ok = p.exists() and p.stat().st_size > 0
            detail = f"artifact {c.get('path', '?')} exists"
        elif kind == "handoff_recorded":
            hs = [h for h in store.read_jsonl("handoffs")
                  if h.get("task_id") == task["id"] and h.get("to_agent") == c.get("to_agent")]
            ok = bool(hs)
            detail = f"handoff to {c.get('to_agent', '?')}"
        results.append({"criterion": c, "met": ok, "detail": detail})
        if not ok:
            missing.append({"criterion": c, "detail": detail})
    return {"met": not missing, "checked": len(results), "missing": missing}


# ---------------------------------------------------------------------------
# the pipeline
# ---------------------------------------------------------------------------

class AgentPipeline:
    """Named-agent layer over the MissionCore queue. Owns no task state — the
    MissionStore is the single writer; handoffs.jsonl is the agent-to-agent
    transcript. A restarted process rebuilds everything from those files."""

    def __init__(self, core):
        self.core = core            # MissionCore
        self.store = core.store

    # ---------- handoff ledger ----------

    def handoff(self, from_agent: str, to_agent: str, task_id: str, reason: str = "",
                payload_ref: str = "", evidence_refs: list[str] | None = None,
                direction: str = "forward") -> dict:
        rec = self.store.append("handoffs", {
            "from_agent": from_agent, "to_agent": to_agent, "task_id": task_id,
            "direction": direction, "reason": reason[:300], "payload_ref": payload_ref[:200],
            "evidence_refs": list(evidence_refs or []),
        })
        return rec

    def handoff_tail(self, n: int = 20) -> list[dict]:
        return self.store.read_jsonl("handoffs")[-n:]

    # ---------- stage routing ----------

    def _agent_for(self, task: dict) -> str:
        a = task.get("assigned_agent")
        if a in AGENT_SPECS:
            return a
        a = AGENT_FOR_TYPE.get(task.get("type", ""))
        if a:
            return a
        phase = (self.store.mission() or {}).get("phase", "0-bootstrap")
        return PHASE_AGENT.get(phase, "mission_controller")

    def _route(self, agent: str, verdict: str = "pass") -> str | None:
        spec = AGENT_SPECS[agent]
        if verdict == "rejected":
            return (spec["returns_to"] or [None])[0]
        return spec["next"]

    def _spec_public(self, agent: str) -> dict:
        s = AGENT_SPECS[agent]
        return {k: s[k] for k in ("title", "stage", "responsibilities", "next", "returns_to")}

    # ---------- pipeline operations ----------

    def next(self, task_id: str = "", claim: bool = True, limit: int = 1) -> dict:
        """Assign the next queue task to its owning agent (the cycle's scheduler).
        The Mission Controller's assignment step, made concrete."""
        started = time.time()
        self.core._active()
        tasks = self.core._recompute()
        if task_id:
            picked = [self.store.get_task(task_id)]
            if picked[0]["status"] not in ("ready", "queued", "running"):
                raise AgentError(
                    f"task {task_id} is {picked[0]['status']}",
                    "pipeline_next serves ready/queued/running tasks; claim via task_next for queued work.")
        else:
            ready = sorted([t for t in tasks if t["status"] == "ready"],
                           key=lambda t: (t["priority"], t["created_at"]))
            picked = ready[:max(1, min(limit, 10))]
        out = []
        for t in picked:
            agent = self._agent_for(t)
            prev = t.get("assigned_agent")
            fields: dict = {"assigned_agent": agent}
            if claim and t["status"] == "ready":
                fields["status"] = "running"
                fields["attempts"] = t["attempts"] + 1
            t = self.store.update_task(t["id"], **fields)
            if prev != agent:
                # every stage change is a recorded handoff — including the first
                # assignment, which the Mission Controller hands out
                self.handoff(prev or "mission_controller", agent, t["id"],
                             reason="stage routing" if prev else "assignment")
            out.append({
                "task": {k: t[k] for k in ("id", "type", "title", "status", "priority",
                                           "params", "hypothesis", "evidence_refs", "attempts")},
                "agent": self._spec_public(agent),
                "agent_id": agent,
                "acceptance_criteria": t.get("acceptance_criteria", []),
                "acceptance_met": evaluate_acceptance(t, self.store)["met"],
                "playbook": TASK_PLAYBOOKS.get(t["type"], []),
            })
        self.core._audit("pipeline_next", {"task_id": task_id, "claim": claim}, True, started)
        return {"ok": True, "data": {"assignments": out,
                "cycle": INVESTIGATION_CYCLE,
                "hint": "execute the task with the owning agent's tools, then pipeline_advance "
                        "(or task_update) — the handoff ledger records the stage change."}}

    def advance(self, task_id: str, verdict: str = "pass", result: dict | None = None,
                evidence_refs: list[str] | None = None, note: str = "",
                return_to: str = "") -> dict:
        """Complete the current agent's stage on a task and hand off to the next
        one — or return work to an earlier stage (adaptive routing)."""
        started = time.time()
        self.core._active()
        if verdict not in ("pass", "rejected"):
            raise AgentError(f"invalid verdict {verdict}", "verdicts: pass | rejected")
        t = self.store.get_task(task_id)
        agent = self._agent_for(t)
        fields: dict = {}
        if result is not None:
            merged = dict(t.get("result", {}))
            merged.update(result)
            fields["result"] = merged
        if evidence_refs:
            fields["evidence_refs"] = sorted(set(t.get("evidence_refs", [])) | set(evidence_refs))
        if note:
            fields["note"] = note[:500]

        if verdict == "rejected":
            target = return_to or self._route(agent, "rejected")
            returns = int(t.get("return_count", 0)) + 1
            if not target or target not in AGENT_SPECS or returns > MAX_RETURNS_PER_TASK:
                # dead end (no route) or ping-pong: stagnation guard — the task is
                # blocked with a notification, never silently abandoned
                reason = (f"stagnation: {returns} adaptive returns exceeded "
                          f"MAX_RETURNS_PER_TASK={MAX_RETURNS_PER_TASK}" if returns > MAX_RETURNS_PER_TASK
                          else f"{agent} rejected the work but has no return route — a new approach "
                               f"(or an operator decision) is required")
                self.store.update_task(task_id, status="blocked", error=reason)
                self.store.append("notifications", {
                    "level": "warn", "requires_ack": False,
                    "subject": f"Task {task_id} blocked: investigation ping-pong",
                    "body": f"{reason[:250]} — a NEW approach (not another return) or an "
                            f"operator decision is needed."})
                self.handoff(agent, agent, task_id, reason="stagnation guard", direction="blocked")
                self.core._audit("pipeline_advance", {"task_id": task_id}, True, started)
                return {"ok": True, "data": {"task_id": task_id, "status": "blocked",
                        "reason": reason, "returns": returns,
                        "note": "blocked tasks never silently vanish — pipeline_recover / "
                                "mission_status keep them visible and independent work continues."}}
            fields.update({"assigned_agent": target, "return_count": returns,
                           "status": "queued"})
            self.store.update_task(task_id, **fields)
            self.handoff(agent, target, task_id, reason=note or "adaptive return",
                         evidence_refs=evidence_refs, direction="return")
            self.core._recompute()
            self.core._audit("pipeline_advance", {"task_id": task_id, "verdict": verdict}, True, started)
            return {"ok": True, "data": {"task_id": task_id, "from": agent, "to": target,
                    "direction": "return", "return_count": returns,
                    "hint": f"work returned to {AGENT_SPECS[target]['title']} — they restart the stage "
                            f"with the recorded evidence attached."}}

        # pass: evaluate acceptance criteria BEFORE completion is granted
        tentative = {**t, **fields, "status": "done"}
        evaluation = evaluate_acceptance(tentative, self.store)
        nxt = self._route(agent, "pass")
        if not evaluation["met"]:
            merged = dict(fields.get("result", t.get("result", {})))
            merged["completion_evaluation"] = evaluation
            self.store.update_task(task_id, status="reviewing", result=merged, **{
                k: v for k, v in fields.items() if k != "result"})
            self.store.append("notifications", {
                "level": "warn", "requires_ack": False,
                "subject": f"Task {task_id} held at REVIEWING — acceptance criteria unmet",
                "body": f"missing: {[m['detail'] for m in evaluation['missing']][:3]} — produce the "
                        f"evidence, then pipeline_advance again (or task_update done once met)."})
            self.core._audit("pipeline_advance", {"task_id": task_id}, True, started)
            return {"ok": True, "data": {"task_id": task_id, "status": "reviewing",
                    "evaluation": evaluation,
                    "hint": "completion is evaluated, not declared — meet the criteria and re-advance, "
                            "or pipeline_advance verdict=rejected to route the work back."}}
        self.store.update_task(task_id, status="done", completion_result={
            "by_agent": agent, "evaluated_at": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + "Z",
            "criteria_met": evaluation["checked"]}, **fields)
        self.handoff(agent, nxt or "mission_controller", task_id,
                     reason=note or "stage complete", evidence_refs=evidence_refs)
        self.core._recompute()
        self.core._audit("pipeline_advance", {"task_id": task_id, "verdict": verdict}, True, started)
        return {"ok": True, "data": {"task_id": task_id, "from": agent, "to": nxt,
                "status": "done", "completion_result": {"criteria_met": evaluation["checked"]},
                "handoff": "recorded in handoffs.jsonl"}}

    def status(self) -> dict:
        """Agent-by-agent workload, handoff transcript tail, parked tasks."""
        self.core._active()
        tasks = self.core._recompute()
        by_agent: dict[str, dict] = {}
        for a in AGENT_ORDER + AUX_AGENTS:
            by_agent[a] = {"title": AGENT_SPECS[a]["title"], "stage": AGENT_SPECS[a]["stage"],
                           "assigned": 0, "running": 0, "done": 0, "parked": 0}
        for t in tasks:
            a = t.get("assigned_agent") or self._agent_for(t)
            row = by_agent.setdefault(a, {"title": a, "stage": "ad-hoc",
                                          "assigned": 0, "running": 0, "done": 0, "parked": 0})
            row["assigned"] += 1
            if t["status"] == "running":
                row["running"] += 1
            elif t["status"] == "done":
                row["done"] += 1
            elif t["status"] in ("reviewing", "waiting_external", "blocked"):
                row["parked"] += 1
        reviewing = [{"id": t["id"], "title": t["title"],
                      "missing": [m["detail"] for m in (t.get("result", {}).get("completion_evaluation", {})
                                                       or {}).get("missing", [])]}
                     for t in tasks if t["status"] == "reviewing"]
        waiting = [{"id": t["id"], "title": t["title"], "wait_reason": t.get("wait_reason", ""),
                    "external_ref": t.get("external_ref", "")}
                   for t in tasks if t["status"] == "waiting_external"]
        return {"ok": True, "data": {
            "agents": by_agent, "cycle": INVESTIGATION_CYCLE,
            "reviewing": reviewing, "waiting_external": waiting,
            "handoff_tail": self.handoff_tail(10),
            "hint": ("reviewing/waiting tasks are PARKED, not lost: review the acceptance gap or "
                     "task_resume after the external event; independent work continues.")}}

    def recover(self) -> dict:
        """Restart / crash recovery for the agent layer (Part 2+3): stale running
        tasks requeue within attempt bounds, expired external waits resolve,
        reviewing tasks surface, and the report says what was done — nothing is
        silently discarded."""
        started = time.time()
        self.core._active()
        tasks = self.core._recompute()
        recovered, expired_waits, surfaced = [], [], []
        now_iso = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + "Z"
        for t in tasks:
            if t["status"] == "running" and _age_min(t["updated_at"]) > 30:
                if int(t.get("attempts", 0)) < int(t.get("max_attempts", 3)):
                    self.store.update_task(t["id"], status="queued",
                                           error=f"recovered stale running (attempt {t['attempts'] + 1})")
                    recovered.append(t["id"])
                else:
                    self.store.update_task(t["id"], status="failed",
                                           error="recovered stale running with exhausted attempts")
                    recovered.append(t["id"] + " (failed honestly)")
            elif t["status"] == "waiting_external":
                after = str(t.get("retry_after", "") or "")
                if after and after <= now_iso:
                    self.store.update_task(t["id"], status="queued",
                                           error="external wait expired — requeued")
                    expired_waits.append(t["id"])
                else:
                    expired_waits.append(f"{t['id']} (still waiting: {t.get('wait_reason', '')})")
            elif t["status"] == "reviewing":
                surfaced.append(t["id"])
        self.core._audit("pipeline_recover", {}, True, started)
        return {"ok": True, "data": {
            "recovered": recovered, "waiting": expired_waits, "reviewing": surfaced,
            "handoffs_total": len(self.store.read_jsonl("handoffs")),
            "note": "recovery is idempotent — run it after every restart; the queue, handoffs "
                    "and acceptance evaluations all live in engagement-dir files."}}


def _age_min(iso: str) -> float:
    try:
        t = time.mktime(time.strptime(iso, "%Y-%m-%dT%H:%M:%SZ"))
        return (time.time() - t) / 60.0
    except (ValueError, TypeError):
        return 0.0


# MCP-style schemas for the pipeline tools (single source of truth for the
# manifest group "agents" — update_manifest_layer17.py imports this list).
AGENTS_TOOLS = [
    {
        "name": "pipeline_next",
        "description": "Agent pipeline scheduler: assign the next ready queue task to its "
                       "owning pipeline agent (Mission Controller -> Recon -> Analysis -> "
                       "Hypothesis -> Prioritization -> Planning -> Execution -> Validation -> "
                       "Reporting -> Review), record the stage handoff, and return the agent "
                       "brief with the task's acceptance criteria and playbook.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "task_id": {"type": "string", "description": "Pin one task; empty = schedule by priority."},
                "claim": {"type": "boolean", "default": True},
                "limit": {"type": "integer", "default": 1, "maximum": 10}
            }
        },
        "example": {"name": "pipeline_next", "arguments": {}},
        "returns": "assignments[] {task, agent, acceptance_criteria, playbook}."
    },
    {
        "name": "pipeline_advance",
        "description": "Complete the current agent's stage on a task and record the structured "
                       "handoff to the next stage — or route work BACK to an earlier agent "
                       "(verdict=rejected, adaptive return). Completion is evaluated, not "
                       "declared: unmet acceptance criteria park the task at 'reviewing'. A "
                       "ping-pong investigation trips the stagnation guard (task BLOCKED with "
                       "a notification) instead of looping forever.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "task_id": {"type": "string"},
                "verdict": {"type": "string", "enum": ["pass", "rejected"], "default": "pass"},
                "result": {"type": "object", "description": "Stage result merged into the task record."},
                "evidence_refs": {"type": "array", "items": {"type": "string"}},
                "note": {"type": "string"},
                "return_to": {"type": "string", "description": "Explicit return target agent id."}
            },
            "required": ["task_id"]
        },
        "example": {"name": "pipeline_advance", "arguments": {"task_id": "T-007", "verdict": "pass", "result": {"outcome": "PASS"}, "evidence_refs": ["a-11"]}},
        "returns": "from/to agents, direction, status (done | reviewing | returned | blocked)."
    },
    {
        "name": "pipeline_status",
        "description": "Agent-by-agent workload (assigned/running/done/parked), the tasks held "
                       "at REVIEWING with their missing acceptance evidence, the tasks parked "
                       "WAITING_FOR_EXTERNAL_EVENT, and the handoff transcript tail.",
        "inputSchema": {"type": "object", "properties": {}},
        "example": {"name": "pipeline_status", "arguments": {}},
        "returns": "agents{}, reviewing[], waiting_external[], handoff_tail[]."
    },
    {
        "name": "pipeline_recover",
        "description": "Restart/crash recovery for the agent layer: requeue stale running tasks "
                       "within attempt bounds, resolve expired external waits, surface REVIEWING "
                       "tasks for evaluation, and report the handoff transcript length. Idempotent "
                       "— run after every restart; nothing unfinished is silently discarded.",
        "inputSchema": {"type": "object", "properties": {}},
        "example": {"name": "pipeline_recover", "arguments": {}},
        "returns": "recovered[], waiting[], reviewing[], handoffs_total."
    },
]


def register_pipeline_handlers(core) -> dict:
    """pipeline_* handlers for the registry 'agents' group (mission_control
    envelope contract: handler(args: dict) -> {ok, data} | {ok: false, ...})."""
    pipeline = AgentPipeline(core)

    def pipeline_next(args: dict) -> dict:
        return pipeline.next(task_id=str(args.get("task_id", "") or ""),
                             claim=bool(args.get("claim", True)),
                             limit=int(args.get("limit", 1)))

    def pipeline_advance(args: dict) -> dict:
        if not args.get("task_id"):
            raise AgentError("task_id required", "pipeline_advance needs the task being handed off.")
        return pipeline.advance(task_id=str(args["task_id"]),
                                verdict=str(args.get("verdict", "pass")),
                                result=args.get("result"),
                                evidence_refs=args.get("evidence_refs"),
                                note=str(args.get("note", "")),
                                return_to=str(args.get("return_to", "") or ""))

    def pipeline_status(args: dict) -> dict:
        return pipeline.status()

    def pipeline_recover(args: dict) -> dict:
        return pipeline.recover()

    def _wrap(fn):
        def handler(args: dict) -> dict:
            try:
                return fn(args if isinstance(args, dict) else {})
            except AgentError as e:
                return {"ok": False, "error": e.error, "hint": e.hint}
            except Exception as e:  # never crash the registry on one call
                return {"ok": False, "error": f"pipeline_error: {type(e).__name__}", "hint": str(e)[:300]}
        return handler

    return {name: _wrap(fn) for name, fn in (
        ("pipeline_next", pipeline_next), ("pipeline_advance", pipeline_advance),
        ("pipeline_status", pipeline_status), ("pipeline_recover", pipeline_recover))}
