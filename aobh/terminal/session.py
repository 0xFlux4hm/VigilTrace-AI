"""session.py — one real interactive shell per TerminalSession.

Three spawn paths, chosen at runtime (never force-installed):

  POSIX (Linux/macOS/WSL-inside):  ``pty.openpty()`` + subprocess with the slave
      as std fds, new session + controlling TTY so shells get real job control.
      Reads/writes go through the master fd; resize via TIOCSWINSZ.
  Windows + pywinpty:              ``winpty.PtyProcess.spawn`` — a real ConPTY,
      so PowerShell keeps colors and PSReadLine. Optional extra: pip install
      aobh[terminal]; if absent we degrade, we never hard-fail.
  Windows pipe fallback:           plain subprocess pipes. Still real commands,
      still interactive; without a PTY there are no ANSI colors and no job
      control — a documented limitation, shown in the UI badge.

Each session owns its shell process, so ``cd`` inside a session persists for
that session only (session isolation), and killing a session kills its process
tree (process-group SIGTERM→SIGKILL on POSIX, terminate on Windows).
"""
from __future__ import annotations

import json
import os
import queue
import signal
import subprocess
import sys
import threading
import time

from aobh.terminal.security import MAX_INPUT_CHUNK, MAX_OUTPUT_BUFFER, child_env

_SPAWN_MODE = {"posix": "pty", "win32": "auto"}   # resolved per-session


def _winpty():
    try:
        from winpty import PtyProcess            # type: ignore
        return PtyProcess
    except Exception:
        return None


class TerminalSession:
    def __init__(self, sid: str, shell: dict, cwd: str, cols: int = 100, rows: int = 30,
                 on_exit=None):
        self.id = sid
        self.shell = shell
        self.cwd = cwd
        self.cols = max(2, min(500, int(cols)))
        self.rows = max(2, min(200, int(rows)))
        self.on_exit = on_exit
        self.created_at = time.time()
        self.last_activity = time.time()
        self.mode = "pipe"                        # pty | winpty | pipe (resolved in _spawn)
        self._buf = ""                            # replay ring (capped)
        self._buf_lock = threading.Lock()
        self._subs: set[queue.Queue] = set()
        self._subs_lock = threading.Lock()
        self._lock = threading.RLock()            # reentrant: terminate→_finalize path
        self.proc = None
        self.master = None
        self.exit_code = None
        self._exit_notified = False
        self._spawn()
        self._start_reader()

    # ---------------- spawn paths ----------------
    def _spawn(self) -> None:
        if os.name == "posix":
            self._spawn_posix_pty()
        else:
            PtyProcess = _winpty()
            if PtyProcess is not None:
                try:
                    self._spawn_winpty(PtyProcess)
                    return
                except Exception:
                    pass                          # fall through to pipes
            self._spawn_pipe()

    def _spawn_posix_pty(self) -> None:
        import fcntl
        import pty as pty_mod
        import struct
        import termios

        master, slave = pty_mod.openpty()
        fcntl.ioctl(slave, termios.TIOCSWINSZ,
                    struct.pack("HHHH", self.rows, self.cols, 0, 0))

        # No Python preexec_fn: forking a process that runs threads (the dashboard
        # server, pytest capture) deadlocks on held locks between fork and exec.
        # Session creation + controlling TTY therefore happen inside the exec chain:
        # util-linux `setsid --ctty` execs directly (fresh pid → not a group leader),
        # making the shell a session leader with the slave as its controlling TTY.
        import shutil
        setsid = shutil.which("setsid")
        cmdline = ([setsid, "--ctty", self.shell["command"], *self.shell.get("args", [])]
                   if setsid else
                   [self.shell["command"], *self.shell.get("args", [])])
        self.proc = subprocess.Popen(
            cmdline, cwd=self.cwd, env=child_env(),
            stdin=slave, stdout=slave, stderr=slave,
            start_new_session=(setsid is None),     # fallback: session w/o ctty
            close_fds=True)
        os.close(slave)                           # parent keeps only the master
        self.master = master
        self.mode = "pty"

    def _spawn_winpty(self, PtyProcess) -> None:
        cmdline = " ".join([f'"{self.shell["command"]}"', *self.shell.get("args", [])])
        try:
            self.proc = PtyProcess.spawn(cmdline, cwd=self.cwd, env=child_env(),
                                         dimensions=(self.rows, self.cols))
        except (TypeError, ValueError):
            self.proc = PtyProcess.spawn(cmdline, cwd=self.cwd,
                                         dimensions=(self.rows, self.cols))
        self.mode = "winpty"

    def _spawn_pipe(self) -> None:
        flags = subprocess.CREATE_NEW_PROCESS_GROUP if sys.platform == "win32" else 0
        self.proc = subprocess.Popen(
            [self.shell["command"], *self.shell.get("args", [])],
            cwd=self.cwd, env=child_env(),
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            bufsize=0, creationflags=flags)
        self.mode = "pipe"

    # ---------------- output plumbing ----------------
    def _start_reader(self) -> None:
        threading.Thread(target=self._reader, name=f"term-{self.id}-reader",
                         daemon=True).start()

    def _reader(self) -> None:
        try:
            if self.mode == "pty":
                import select
                while True:
                    data = b""
                    if select.select([self.master], [], [], 0.4)[0]:
                        try:
                            data = os.read(self.master, 65536)
                        except OSError:
                            break
                        if not data:
                            break
                        self._emit(data)
                    if self.proc.poll() is not None:
                        # drain whatever is left, then stop
                        while select.select([self.master], [], [], 0.1)[0]:
                            try:
                                chunk = os.read(self.master, 65536)
                            except OSError:
                                chunk = b""
                            if not chunk:
                                break
                            self._emit(chunk)
                        break
            elif self.mode == "winpty":
                while self.proc.isalive():
                    try:
                        text = self.proc.read(4096)   # blocking
                    except (OSError, Exception):
                        break
                    if text:
                        self._emit(text.encode("utf-8", "replace"))
                    else:
                        time.sleep(0.05)
            else:                                     # pipe fallback
                while self.proc.poll() is None:
                    try:
                        data = os.read(self.proc.stdout.fileno(), 65536)
                    except OSError:
                        break
                    if not data:
                        break
                    self._emit(data)
        except Exception:
            pass
        finally:
            self._finalize()

    def _finalize(self) -> None:
        with self._lock:
            if self.exit_code is None and self.proc is not None:
                try:
                    self.exit_code = self.proc.poll()
                except Exception:
                    pass
            if not self._exit_notified:
                self._exit_notified = True
        self._broadcast({"type": "exit", "code": self.exit_code})
        if self.on_exit:
            try:
                self.on_exit(self.id)
            except Exception:
                pass

    def _emit(self, data: bytes) -> None:
        text = data.decode("utf-8", "replace")
        with self._buf_lock:
            self._buf = (self._buf + text)[-MAX_OUTPUT_BUFFER:]
        self.last_activity = time.time()
        self._broadcast({"type": "output", "data": text})

    def _broadcast(self, msg: dict) -> None:
        wire = json.dumps(msg)
        with self._subs_lock:
            subs = list(self._subs)
        for q in subs:
            try:
                if q.qsize() > 500:
                    q.get_nowait()                    # drop-oldest: never stall the PTY
                q.put_nowait(wire)
            except Exception:
                pass

    # ---------------- public API ----------------
    def replay(self) -> str:
        with self._buf_lock:
            return self._buf

    def subscribe(self) -> queue.Queue:
        q: queue.Queue = queue.Queue()
        with self._subs_lock:
            self._subs.add(q)
        return q

    def unsubscribe(self, q: queue.Queue) -> None:
        with self._subs_lock:
            self._subs.discard(q)

    def write(self, data: str) -> None:
        if not data or len(data) > MAX_INPUT_CHUNK:
            return
        raw = data.encode("utf-8", "replace")
        with self._lock:
            self.last_activity = time.time()
            if self.mode == "pty":
                os.write(self.master, raw)
            elif self.mode == "winpty":
                self.proc.write(data)
            elif self.proc.stdin:
                self.proc.stdin.write(raw)
                self.proc.stdin.flush()

    def resize(self, cols: int, rows: int) -> None:
        self.cols = max(2, min(500, int(cols)))
        self.rows = max(2, min(200, int(rows)))
        with self._lock:
            if self.mode == "pty":
                import fcntl
                import termios
                import struct
                fcntl.ioctl(self.master, termios.TIOCSWINSZ,
                            struct.pack("HHHH", self.rows, self.cols, 0, 0))
            elif self.mode == "winpty" and hasattr(self.proc, "set_size"):
                self.proc.set_size(self.rows, self.cols)
            # pipe fallback: the child has no PTY to resize

    def cwd_now(self) -> str | None:
        """Best-effort current directory of the shell (display only)."""
        try:
            if self.mode == "pty" and self.proc and self.proc.poll() is None:
                return os.readlink(f"/proc/{self.proc.pid}/cwd")
        except OSError:
            pass
        return None

    @property
    def alive(self) -> bool:
        try:
            if self.mode == "winpty":
                return bool(self.proc.isalive())
            return self.proc.poll() is None if self.proc else False
        except Exception:
            return False

    def terminate(self, grace_s: float = 3.0) -> None:
        dead_early = False
        with self._lock:
            if self.proc is None or not self.alive:
                dead_early = True
            else:
                try:
                    if self.mode == "pty":
                        os.killpg(os.getpgid(self.proc.pid), signal.SIGTERM)
                    elif hasattr(self.proc, "terminate"):
                        self.proc.terminate()
                except (ProcessLookupError, OSError, Exception):
                    pass
        if dead_early:
            self._finalize()
            return
        deadline = time.time() + grace_s
        while self.alive and time.time() < deadline:
            time.sleep(0.1)
        if self.alive:
            try:
                if self.mode == "pty":
                    os.killpg(os.getpgid(self.proc.pid), signal.SIGKILL)
                elif hasattr(self.proc, "kill"):
                    self.proc.kill()
            except (ProcessLookupError, OSError, Exception):
                pass
            deadline = time.time() + 2.0           # SIGKILL still needs a reap cycle
            while self.alive and time.time() < deadline:
                time.sleep(0.05)
        try:
            if self.master is not None:
                os.close(self.master)
        except OSError:
            pass
        self.master = None
        self._finalize()

    def meta(self) -> dict:
        return {"id": self.id, "shell": self.shell["id"], "shell_name": self.shell["name"],
                "mode": self.mode, "cwd": self.cwd_now() or self.cwd,
                "cols": self.cols, "rows": self.rows, "alive": self.alive,
                "created_at": self.created_at, "last_activity": self.last_activity,
                "exit_code": self.exit_code}
