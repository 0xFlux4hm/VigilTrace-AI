"""tools.py — the four daemon handlers (aobh.daemon.tools.register).

Follows the repo contract: one positional args dict → response envelope.
``daemon_start`` spawns the detached loop process (`python3 -m aobh.daemon`);
with ``launch=false`` it is a dry-run preflight that reports what would
happen — tests and operators both use that path to check readiness without
starting a hunt.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Callable

from aobh.daemon import daemon as core
from aobh.daemon.daemon import DaemonError


def _config_dir(engagement_dir: str | None) -> str:
    if engagement_dir:
        return engagement_dir
    from aobh.core.config import get_config
    return str(get_config().engagement_dir)


def _repo_root() -> str:
    return str(Path(__file__).resolve().parent.parent.parent)


def register(engagement_dir: str | None) -> dict[str, Callable]:
    """Build the 4-daemon-tool handler map over `engagement_dir`."""
    dir_ = _config_dir(engagement_dir)

    def daemon_queue(args: dict) -> dict:
        action = args.get("action", "list")
        try:
            if action == "add":
                entry = core.add_target(
                    dir_, target=args.get("target", ""),
                    program_url=args.get("program_url", ""),
                    authorization_reference=args.get("authorization_reference", ""),
                    scope_file=args.get("scope_file", ""),
                    priority=args.get("priority", "P1"),
                    note=args.get("note", ""))
                return {"ok": True, "data": {"added": entry,
                                             "readiness": core.scope_freshness(
                                                 entry, float(core.DEFAULTS["max_scope_age_days"]))[::-1]}}
            if action == "remove":
                return {"ok": True, "data": core.remove_target(dir_, args.get("target", ""))}
            if action == "requeue":
                return {"ok": True, "data": core.requeue_target(dir_, args.get("target", ""),
                                                                note=args.get("note", ""))}
            if action == "clear":
                st = core.load_state(dir_)
                n = len(st["queue"])
                st["queue"] = []
                core.save_state(dir_, st)
                core.log(dir_, "queue_cleared", removed=n)
                return {"ok": True, "data": {"removed": n}}
            if action == "list":
                return {"ok": True, "data": core.queue_list(dir_)}
            return {"ok": False, "error": "bad_action",
                    "hint": "action must be add | remove | requeue | clear | list"}
        except DaemonError as e:
            return {"ok": False, "error": "daemon_queue", "hint": str(e)}

    def daemon_status(args: dict) -> dict:
        st = core.load_state(dir_)
        q = core.queue_list(dir_)
        day = core._day()
        return {"ok": True, "data": {
            "pid": st.get("pid"), "pid_alive": core._pid_alive(st.get("pid")),
            "started_at": st.get("started_at"),
            "kill_switch": q["kill_switch"],
            "queue": q["queue"], "campaigns": q["campaigns"],
            "today": st.get("days", {}).get(day, {"cycles": 0, "minutes": 0}),
            "defaults": core.DEFAULTS,
            "engagement_dir": dir_,
        }}

    def daemon_start(args: dict) -> dict:
        st = core.load_state(dir_)
        preflight = []
        if core._pid_alive(st.get("pid")):
            return {"ok": False, "error": "already_running",
                    "hint": f"daemon pid {st['pid']} is alive; use daemon_stop first"}
        queued = [e for e in st["queue"] if e["state"] == "queued"]
        if not queued:
            preflight.append("queue is empty — add a target with daemon_queue action=add")
        for e in queued:
            fresh, why = core.scope_freshness(e, float(core.DEFAULTS["max_scope_age_days"]))
            preflight.append(f"{e['target']}: {'ready' if fresh else 'WILL BE REFUSED — ' + why}")
        if args.get("launch") is False:  # dry-run preflight
            return {"ok": True, "data": {"launch": False, "preflight": preflight}}
        log_path = Path(dir_) / "daemon" / "daemon_stdout.log"
        log_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            with log_path.open("ab") as fh:
                proc = subprocess.Popen(
                    [sys.executable, "-m", "aobh.daemon", "--loop",
                     "--engagement", str(dir_)],
                    stdout=fh, stderr=fh, stdin=subprocess.DEVNULL,
                    start_new_session=True, cwd=_repo_root(),
                    env={**os.environ, "PYTHONUNBUFFERED": "1"})
        except Exception as e:
            return {"ok": False, "error": "spawn_failed", "hint": f"{type(e).__name__}: {e}"}
        st["pid"] = proc.pid
        st["started_at"] = core._now()
        core.save_state(dir_, st)
        (Path(dir_) / core.PID_FILE).write_text(str(proc.pid), encoding="utf-8")
        core.log(dir_, "daemon_started", pid=proc.pid, by="daemon_start")
        return {"ok": True, "data": {"pid": proc.pid, "preflight": preflight,
                                     "stop": f"daemon_stop (or touch {core.STOP_FILE})",
                                     "log": str(log_path)}}

    def daemon_stop(args: dict) -> dict:
        st = core.load_state(dir_)
        stopped = []
        (Path(dir_) / core.STOP_FILE).touch()
        stopped.append(f"kill switch written: {core.STOP_FILE}")
        pid = st.get("pid")
        if core._pid_alive(pid):
            try:
                os.kill(int(pid), 15)
                stopped.append(f"SIGTERM sent to daemon pid {pid}")
            except Exception as e:
                stopped.append(f"could not signal pid {pid}: {e}")
        else:
            stopped.append("no live daemon process found")
        core.log(dir_, "daemon_stopped", by="daemon_stop")
        return {"ok": True, "data": {"stopped": stopped,
                                     "note": "delete DAEMON_STOP in the engagement dir to re-arm"}}

    return {"daemon_queue": daemon_queue, "daemon_status": daemon_status,
            "daemon_start": daemon_start, "daemon_stop": daemon_stop}
