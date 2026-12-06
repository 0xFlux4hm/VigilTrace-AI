"""manager.py — session registry: caps, reaping, clean shutdown.

The manager owns every TerminalSession. Invariants:
  * at most MAX_SESSIONS live sessions (resource limit);
  * only shells reported by shell_detection can be spawned (restricted selection);
  * the cwd must exist (validate_cwd) — the initial directory defaults to the
    VigilTrace-AI repository root;
  * a reaper thread kills sessions idle longer than IDLE_TIMEOUT_S and reaps
    exited ones (no zombies);
  * ``shutdown()`` terminates everything (server stop / process exit).
"""
from __future__ import annotations

import secrets
import threading
import time

from aobh.terminal.security import (IDLE_TIMEOUT_S, MAX_SESSIONS, REAP_INTERVAL_S,
                                    validate_cwd)
from aobh.terminal.session import TerminalSession
from aobh.terminal.shell_detection import detect_shells, default_shell_id


class TerminalError(Exception):
    def __init__(self, msg: str, hint: str = ""):
        super().__init__(msg)
        self.hint = hint


class TerminalManager:
    def __init__(self, default_cwd: str, max_sessions: int = MAX_SESSIONS,
                 idle_timeout_s: int = IDLE_TIMEOUT_S):
        self.default_cwd = default_cwd
        self.max_sessions = max_sessions
        self.idle_timeout_s = idle_timeout_s
        self._sessions: dict[str, TerminalSession] = {}
        self._lock = threading.Lock()
        self._reaper: threading.Thread | None = None

    # ---------------- lifecycle ----------------
    def create(self, shell_id: str, cwd: str = "", cols: int = 100, rows: int = 30,
               shells: dict | None = None) -> dict:
        shells = shells if shells is not None else detect_shells()
        shell = shells.get(shell_id) or (shells.get(default_shell_id(shells))
                                         if default_shell_id(shells) else None)
        if shell is None:
            raise TerminalError(f"unknown or undetected shell {shell_id!r}",
                                "GET /api/shells lists what this machine offers")
        with self._lock:
            live = [s for s in self._sessions.values() if s.alive]
            if len(live) >= self.max_sessions:
                raise TerminalError(
                    f"session cap reached ({self.max_sessions} live)",
                    "kill a terminal before opening another")
            sid = f"t-{secrets.token_hex(4)}"
            session = TerminalSession(sid, shell, validate_cwd(cwd, self.default_cwd),
                                      cols=cols, rows=rows, on_exit=self._exited)
            self._sessions[sid] = session
        return session.meta()

    def get(self, sid: str) -> TerminalSession | None:
        with self._lock:
            return self._sessions.get(sid)

    def list(self) -> list[dict]:
        with self._lock:
            return [s.meta() for s in self._sessions.values()]

    def terminate(self, sid: str) -> dict:
        session = self.get(sid)
        if session is None:
            raise TerminalError(f"unknown session {sid!r}", "GET /api/terminal lists sessions")
        session.terminate()
        self._exited(sid)
        return {"id": sid, "terminated": True}

    def _exited(self, sid: str) -> None:
        with self._lock:
            session = self._sessions.pop(sid, None)
        if session and session.alive:
            session.terminate()

    def reap_once(self) -> list[str]:
        """Kill idle + clean exited sessions. Returns the ids reaped (tests hook here)."""
        reaped: list[str] = []
        now = time.time()
        for meta in self.list():
            sid = meta["id"]
            if not meta["alive"]:
                self._exited(sid)
                reaped.append(sid)
            elif now - meta["last_activity"] > self.idle_timeout_s:
                try:
                    self.terminate(sid)
                    reaped.append(sid)
                except TerminalError:
                    pass
        return reaped

    def start_reaper(self) -> None:
        if self._reaper is not None:
            return

        def _loop():
            while True:
                time.sleep(REAP_INTERVAL_S)
                try:
                    self.reap_once()
                except Exception:
                    pass

        self._reaper = threading.Thread(target=_loop, name="term-reaper", daemon=True)
        self._reaper.start()

    def shutdown(self) -> None:
        for meta in self.list():
            try:
                self.terminate(meta["id"])
            except TerminalError:
                pass
