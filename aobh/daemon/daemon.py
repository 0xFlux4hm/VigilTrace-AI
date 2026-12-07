"""daemon.py — Layer 13 unattended loop: queue, budgeted cycles, watchdog.

The daemon is the piece that lets an operator select a target and walk away.
It claims the highest-priority queued target, runs budgeted headless OpenCode
cycles against the engagement state (a fresh session resumes from the state
files alone — orchestrator.md §7), watches for stalls, recovers crashed
leases, and writes a morning report the operator reads when they return.

Unattended work is held to a stricter bar than interactive work. The daemon
enforces, mechanically:

  * fresh authorization — a campaign never starts when its scope file is
    missing or older than ``max_scope_age_days``, or when its
    authorization_reference is empty (a human re-checked scope recently, or
    nothing runs);
  * kill switch — ``DAEMON_STOP`` in the engagement dir halts the loop before
    anything else runs (checked every tick, ``daemon_stop`` writes it);
  * budget caps — cycles per day and wall-clock minutes per cycle are hard
    limits, enforced before and during each run;
  * crash recovery — a ``running`` campaign with a dead or stale lease is
    requeued, never trusted;
  * ledger discipline — the daemon sends no HTTP itself and grants no
    approvals; Tier-3 gates reroute inside the session, exactly as the
    orchestrator law requires.

The session runner is injectable: production uses ``_opencode_runner``
(``opencode run`` subprocess with a hard timeout), tests pass a fake.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from aobh.core.redact import summarize_safely

STATE = "daemon.json"
LOG = "daemon_log.jsonl"
STOP_FILE = "DAEMON_STOP"
PID_FILE = "DAEMON_PID"
PRIORITY_RANK = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}
VALID_PRIORITY = tuple(PRIORITY_RANK)

DEFAULTS = {
    "max_cycles_per_day": 8,
    "cycle_minutes_max": 45,
    "max_scope_age_days": 7,
    "quiet_hours": "",  # "02:00-05:00" = no spawns inside the window
}


class DaemonError(ValueError):
    """Raised on operator errors (duplicate target, bad priority, ...)."""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _day() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def _slug(text: str) -> str:
    return "".join(c if c.isalnum() else "-" for c in text.lower()).strip("-")[:48]


# ---------------------------------------------------------------- state ----

def load_state(dir_: str | Path) -> dict:
    p = Path(dir_) / STATE
    if p.exists():
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            pass  # corrupt state authorizes nothing — start fresh but keep the file
    st = {"queue": [], "campaigns": {}, "days": {}, "pid": None, "started_at": None}
    return st


def save_state(dir_: str | Path, st: dict) -> None:
    p = Path(dir_) / STATE
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(st, indent=2, sort_keys=True), encoding="utf-8")
    os.replace(tmp, p)


def log(dir_: str | Path, event: str, **fields) -> None:
    p = Path(dir_) / LOG
    p.parent.mkdir(parents=True, exist_ok=True)
    rec = {"ts": _now(), "event": event}
    rec.update(fields)
    with p.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, sort_keys=True) + "\n")


# ----------------------------------------------------------------- queue ----

def add_target(dir_: str | Path, target: str, program_url: str = "",
               authorization_reference: str = "", scope_file: str = "",
               priority: str = "P1", note: str = "") -> dict:
    if not target:
        raise DaemonError("target is required (the thing you selected to hunt)")
    if priority not in PRIORITY_RANK:
        raise DaemonError(f"priority must be one of {VALID_PRIORITY}")
    st = load_state(dir_)
    if any(e["target"] == target for e in st["queue"]):
        raise DaemonError(f"{target!r} is already queued — use daemon_queue action=update")
    entry = {"id": f"C-{len(st['campaigns']) + 1:03d}",
             "target": target, "program_url": program_url,
             "authorization_reference": authorization_reference,
             "scope_file": scope_file, "priority": priority, "note": note,
             "state": "queued", "cycles": 0, "last_result": "",
             "added_at": _now()}
    st["queue"].append(entry)
    st["campaigns"][entry["id"]] = entry
    save_state(dir_, st)
    log(dir_, "target_queued", campaign=entry["id"], target=target, priority=priority)
    return entry


def queue_list(dir_: str | Path) -> dict:
    st = load_state(dir_)
    ordered = sorted(st["queue"], key=lambda e: (PRIORITY_RANK.get(e["priority"], 9), e["added_at"]))
    return {"queue": ordered, "campaigns": st["campaigns"], "pid": st.get("pid"),
            "kill_switch": (Path(dir_) / STOP_FILE).exists()}


def remove_target(dir_: str | Path, target: str) -> dict:
    st = load_state(dir_)
    before = len(st["queue"])
    st["queue"] = [e for e in st["queue"] if e["target"] != target]
    if len(st["queue"]) == before:
        raise DaemonError(f"{target!r} not in queue")
    save_state(dir_, st)
    log(dir_, "target_removed", target=target)
    return {"removed": target, "remaining": len(st["queue"])}


def requeue_target(dir_: str | Path, target: str, note: str = "") -> dict:
    """Sanctioned recovery for a failed/blocked campaign (M-20261207-CC00 live
    gap: only a dead-lease auto-requeue existed, so one failed cycle parked the
    mission forever unless the operator hand-edited daemon.json).

    Fail-closed by design: a campaign is requeued ONLY from ``failed`` or
    ``blocked`` state — ``queued`` is already claimable, ``running`` holds a
    live lease. The daemon still never auto-retries a failed cycle (no infinite
    loop against the same failure); the requeue is an explicit operator/agent
    decision, logged and annotated on the record."""
    st = load_state(dir_)
    entry = next((e for e in st["queue"] if e["target"] == target), None)
    if entry is None:
        raise DaemonError(f"{target!r} not in queue")
    if entry["state"] not in ("failed", "blocked"):
        raise DaemonError(f"{target!r} is {entry['state']!r} — requeue applies to "
                          "failed/blocked campaigns only")
    entry.update(state="queued", lease=None,
                 last_result=(note or "requeued by operator — prior failure retained above"))
    save_state(dir_, st)
    log(dir_, "campaign_requeued", campaign=entry["id"], target=target,
        cycles_already=entry["cycles"])
    return {"requeued": entry["id"], "state": entry["state"],
            "cycles_already": entry["cycles"]}


# ------------------------------------------------------------ preflight ----

def _pid_alive(pid: int | None) -> bool:
    if not pid:
        return False
    try:
        os.kill(int(pid), 0)
        return True
    except (ProcessLookupError, ValueError, PermissionError):
        return False


def scope_freshness(entry: dict, max_age_days: float) -> tuple[bool, str]:
    """Unattended law: a real, recent scope file + authorization reference."""
    ref = (entry.get("authorization_reference") or "").strip()
    if not ref:
        return False, "missing authorization_reference"
    sf = (entry.get("scope_file") or "").strip()
    if not sf:
        return False, "missing scope_file (unattended runs require a real scope file)"
    p = Path(sf)
    if not p.exists():
        return False, f"scope_file not found: {sf}"
    age_days = (time.time() - p.stat().st_mtime) / 86400.0
    if age_days > max_age_days:
        return False, f"scope_file is {age_days:.1f} days old (> {max_age_days})"
    return True, f"scope_file {age_days:.1f} days old"


def in_quiet_hours(quiet: str, now_hhmm: str | None = None) -> bool:
    if not quiet or "-" not in quiet:
        return False
    try:
        a, b = [x.strip() for x in quiet.split("-", 1)]
        cur = now_hhmm or datetime.now(timezone.utc).strftime("%H:%M")
        return a <= cur <= b if a <= b else not (b < cur < a)
    except Exception:
        return False


def claim(dir_: str | Path, st: dict) -> tuple[dict | None, str]:
    """Highest-priority runnable target; requeues dead/stale leases first."""
    lease_budget = st.get("config", {}).get("cycle_minutes_max", DEFAULTS["cycle_minutes_max"])
    for e in st["queue"]:
        if e["state"] != "running":
            continue
        lease = e.get("lease", {})
        stale = lease.get("started_at", "") and (
            _now() > lease["started_at"] and
            (time.time() - _ts(lease["started_at"])) > lease_budget * 60 * 2)
        if not _pid_alive(lease.get("pid")) or stale:
            e.update(state="queued", lease=None,
                     last_result="lease_expired — crash recovery requeue")
            log(dir_, "lease_expired", campaign=e["id"], target=e["target"])
    for e in sorted(st["queue"], key=lambda x: (PRIORITY_RANK.get(x["priority"], 9), x["added_at"])):
        if e["state"] == "queued":
            return e, "claimed"
        if e["state"] == "blocked":
            continue
    return None, "queue empty or all blocked"


def _ts(iso: str) -> float:
    try:
        return datetime.fromisoformat(iso).timestamp()
    except Exception:
        return 0.0


# ---------------------------------------------------- cycle composition ----

def cycle_directives(dir_: str | Path, entry: dict, limit: int = 5) -> dict:
    """What this cycle should attack, in order: veteran hit-list, class-matrix
    gaps, open hypotheses. All reads are tolerant of empty engagement state."""
    from aobh.novelty import hypotheses as hyp
    from aobh.novelty import matrix as mtx
    from aobh.veteran import playbook as vet

    cov = {}
    cp = Path(dir_) / "coverage.json"
    if cp.exists():
        try:
            cov = json.loads(cp.read_text(encoding="utf-8"))
        except Exception:
            cov = {}
    gaps = mtx.gaps(cov)[:limit]
    open_hyps = hyp.open_hypotheses(dir_)[:limit]
    surface = [{"url": k} for k in (cov.get("endpoints") or {})] if isinstance(cov.get("endpoints"), dict) else []
    top = vet.prioritize(surface)[:limit] if surface else []
    return {"veteran_top": top, "matrix_gaps": gaps, "hypotheses": open_hyps}


def compose_cycle_prompt(entry: dict, cycle_no: int, directives: dict) -> str:
    lines = [
        f"UNATTENDED CYCLE {cycle_no} — target {entry['target']} "
        f"(authorization_reference: {entry.get('authorization_reference') or 'MISSING'}).",
        "The operator is away. No approvals will be granted: Tier-3 gates are "
        "reroute-and-continue, never a halt. Resume from the engagement state files.",
        "Cycle priorities, in order:",
        f"1. Veteran hit-list: {json.dumps(directives.get('veteran_top', [])) or '[] (surface not yet mapped — map it first)'}",
        f"2. Class-matrix gaps to close: {json.dumps(directives.get('matrix_gaps', []))}",
        f"3. Open hypotheses to test: {json.dumps(directives.get('hypotheses', []))}",
        "Close the cycle: sequence_next, closure_check on every touched asset, all "
        "verdicts inside the four-legal vocabulary, every action through MCP tools.",
    ]
    if entry.get("note"):
        lines.append(f"Operator note: {entry['note']}")
    return "\n".join(lines)


# ----------------------------------------------------------- the runner ----

Runner = Callable[[str, int], dict]


def _opencode_runner(prompt: str, minutes: int, cwd: str | None = None,
                     log_path: str | None = None) -> dict:
    """Production runner: one headless OpenCode session, hard time budget."""
    root = cwd or str(Path(__file__).resolve().parent.parent)
    try:
        proc = subprocess.run(
            ["opencode", "run", prompt],
            capture_output=True, text=True, timeout=max(60, minutes * 60),
            cwd=root, env={**os.environ, "PYTHONUNBUFFERED": "1"})
        out = (proc.stdout or "")[-4000:]
        if log_path:
            Path(log_path).parent.mkdir(parents=True, exist_ok=True)
            Path(log_path).write_text(summarize_safely(out, 4000) + "\n--- stderr ---\n"
                                      + summarize_safely(proc.stderr or "", 2000),
                                      encoding="utf-8")
        return {"ok": proc.returncode == 0, "summary": summarize_safely(out.strip(), 1500),
                "returncode": proc.returncode, "log": log_path or ""}
    except FileNotFoundError:
        return {"ok": False, "summary": "opencode executable not found on PATH", "returncode": -1}
    except subprocess.TimeoutExpired:
        return {"ok": False, "summary": f"cycle exceeded {minutes} min budget — watchdog terminated",
                "returncode": -2, "stalled": True}


# ------------------------------------------------------------- the loop ----

class VigilDaemon:
    def __init__(self, engagement_dir: str | Path, runner: Runner | None = None,
                 max_cycles: int | None = None, cycle_minutes: int | None = None,
                 max_scope_age_days: float | None = None, webhook: str | None = None,
                 day_key: str | None = None, clock: Callable[[], str] | None = None):
        self.dir = Path(engagement_dir)
        # default runner comes from AOBH_CYCLE_RUNNER: opencode (production
        # default), the built-in LLM agent (agent/zai/openai), or cmd:<template>
        from aobh.daemon.agent_runner import runner_from_env
        self.runner = runner or runner_from_env(self.dir, self._sessions())
        self.max_cycles = max_cycles
        self.cycle_minutes = cycle_minutes
        self.max_scope_age_days = max_scope_age_days
        self.webhook = webhook or os.environ.get("DAEMON_WEBHOOK_URL", "")
        self.day_key = day_key  # fixed day for tests; None = today
        self.clock = clock or (lambda: datetime.now(timezone.utc).strftime("%H:%M"))

    def _sessions(self) -> Path:
        return self.dir / "daemon" / "sessions"

    # -- one tick: at most one cycle ------------------------------------
    def tick(self) -> dict:
        d = str(self.dir)
        st = load_state(d)
        cfg = {**DEFAULTS, **st.get("config", {})}
        max_cyc = self.max_cycles or int(cfg["max_cycles_per_day"])
        minutes = self.cycle_minutes or int(cfg["cycle_minutes_max"])
        age = self.max_scope_age_days if self.max_scope_age_days is not None else float(cfg["max_scope_age_days"])

        if (self.dir / STOP_FILE).exists():
            log(d, "kill_switch")
            return {"ran": False, "reason": "kill_switch", "stopped": True}

        day = self.day_key or _day()
        spent = st.get("days", {}).get(day, {}).get("cycles", 0)
        if spent >= max_cyc:
            return {"ran": False, "reason": f"daily budget spent ({spent}/{max_cyc} cycles)"}

        if in_quiet_hours(cfg.get("quiet_hours", ""), self.clock()):
            return {"ran": False, "reason": "quiet_hours"}

        entry, why = claim(d, st)
        if entry is None:
            save_state(d, st)
            return {"ran": False, "reason": why}

        ok, why2 = scope_freshness(entry, age)
        if not ok:
            entry.update(state="blocked", last_result=f"preflight refused: {why2}")
            save_state(d, st)
            log(d, "preflight_refused", campaign=entry["id"], reason=why2)
            return {"ran": False, "reason": f"preflight refused: {why2}", "campaign": entry["id"]}

        findings_before = self._findings_count()
        entry.update(state="running", lease={"pid": os.getpid(), "started_at": _now()})
        save_state(d, st)
        log(d, "cycle_start", campaign=entry["id"], target=entry["target"], cycle=entry["cycles"] + 1)

        prompt = compose_cycle_prompt(entry, entry["cycles"] + 1, cycle_directives(d, entry))
        result = self.runner(prompt, minutes)

        entry["cycles"] += 1
        entry["state"] = "done" if result.get("ok") else "failed"
        entry["last_result"] = summarize_safely(str(result.get("summary", "")), 400)
        if result.get("stalled"):
            entry["state"] = "failed"
            entry["last_result"] = summarize_safely(result["summary"], 400)
        st.setdefault("days", {}).setdefault(day, {"cycles": 0, "minutes": 0})
        st["days"][day]["cycles"] += 1
        st["days"][day]["minutes"] += round((time.time() - _ts(entry["lease"]["started_at"])) / 60.0, 1)
        entry["lease"] = None
        save_state(d, st)
        log(d, "cycle_end", campaign=entry["id"], ok=result.get("ok"), summary=entry["last_result"])

        report = self._report(entry, result, findings_before)
        self._notify(entry, report)
        return {"ran": True, "campaign": entry["id"], "target": entry["target"],
                "ok": result.get("ok"), "cycle": entry["cycles"], "report": report,
                "summary": entry["last_result"]}

    def run(self, max_cycles: int | None = None, sleep_seconds: int = 300) -> dict:
        """Loop until the kill switch, the daily budget or an empty queue stops it."""
        done = 0
        cap = max_cycles if max_cycles is not None else self.max_cycles or 10**6
        while done < cap:
            if (self.dir / STOP_FILE).exists():
                return {"cycles": done, "stopped_by": "kill_switch"}
            out = self.tick()
            if not out.get("ran"):
                if out.get("stopped") or "budget" in str(out.get("reason", "")) \
                        or out.get("reason") in ("queue empty or all blocked",):
                    return {"cycles": done, "stopped_by": out.get("reason"), "last": out}
                time.sleep(min(sleep_seconds, 60))  # blocked preflights — retry soon
                continue
            done += 1
        return {"cycles": done, "stopped_by": "max_cycles"}

    # -- reporting -------------------------------------------------------
    def _findings_count(self) -> int:
        try:
            doc = json.loads((self.dir / "findings.json").read_text(encoding="utf-8"))
            items = doc.get("findings", doc) if isinstance(doc, dict) else doc
            return len(items) if isinstance(items, list) else 0
        except Exception:
            return 0

    def _report(self, entry: dict, result: dict, findings_before: int) -> str:
        findings_after = self._findings_count()
        d = self.day_key or _day()
        self.dir.mkdir(parents=True, exist_ok=True)
        rdir = self.dir / "reports" / "daemon"
        rdir.mkdir(parents=True, exist_ok=True)
        path = rdir / f"{d}-{_slug(entry['target'])}.md"
        lines = [
            f"# Daemon cycle — {entry['target']} ({entry['id']})",
            f"- when: {_now()}  cycle #{entry['cycles']}  ok: {result.get('ok')}",
            f"- findings: {findings_before} -> {findings_after}"
            + ("  (+delta — validate_finding records apply)" if findings_after > findings_before else ""),
            f"- budget: {json.dumps(load_state(str(self.dir)).get('days', {}))}",
            f"- summary: {summarize_safely(result.get('summary') or '', 600)}",
            "- next: read reports/ + findings.json; the queue continues unless you touch DAEMON_STOP.",
        ]
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return str(path)

    def _notify(self, entry: dict, report_path: str) -> None:
        if not self.webhook:
            return
        try:
            import urllib.request
            body = json.dumps({"target": entry["target"], "campaign": entry["id"],
                               "report": report_path, "ts": _now()}).encode()
            req = urllib.request.Request(self.webhook, data=body,
                                         headers={"Content-Type": "application/json"})
            urllib.request.urlopen(req, timeout=10)
            log(str(self.dir), "notified", campaign=entry["id"], webhook=True)
        except Exception as e:  # a dead webhook never stops the hunt
            log(str(self.dir), "notify_failed", campaign=entry["id"], error=str(e)[:200])


# ------------------------------------------------------------------ CLI ----

def main(argv: list[str] | None = None) -> int:
    import argparse
    from aobh.core.config import load_env_file
    load_env_file()                     # Stage 6: .env provider keys apply to daemon runs too
    ap = argparse.ArgumentParser(prog="python3 -m aobh.daemon",
                                 description="Layer 13 unattended mission loop")
    ap.add_argument("--engagement", default=os.environ.get("ATAP_ENGAGEMENT_DIR", ".engagement"))
    ap.add_argument("--loop", action="store_true", help="run until kill switch / empty queue")
    ap.add_argument("--once", action="store_true", help="one cycle")
    ap.add_argument("--max-cycles", type=int, default=None)
    args = ap.parse_args(argv)

    d = Path(args.engagement)
    d.mkdir(parents=True, exist_ok=True)
    if (d / PID_FILE).exists():
        old = load_state(d).get("pid")
        if _pid_alive(old):
            print(f"daemon already running (pid {old})", file=sys.stderr)
            return 2

    daemon = VigilDaemon(d)
    st = load_state(d)
    st["pid"] = os.getpid()
    st["started_at"] = _now()
    save_state(d, st)
    (d / PID_FILE).write_text(str(os.getpid()), encoding="utf-8")
    log(d, "daemon_started", pid=os.getpid())
    try:
        out = daemon.run(max_cycles=1 if args.once else args.max_cycles) if (args.once or args.max_cycles) \
            else daemon.run()
        print(json.dumps(out))
        return 0
    finally:
        st = load_state(d)
        st["pid"] = None
        save_state(d, st)
        (d / PID_FILE).unlink(missing_ok=True)
        log(d, "daemon_stopped")


if __name__ == "__main__":
    raise SystemExit(main())
