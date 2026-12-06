"""aobh.terminal — real local terminal sessions for the Mission Control dashboard.

This module is INDEPENDENT from the autonomous testing engine (rule: the terminal
is an operator utility; the agent never receives terminal tools, so terminal
integration cannot widen what the agent may touch). It executes real commands on
the operator's machine over real PTYs:

    session.py          one interactive shell per session (POSIX pty, pywinpty on
                        Windows, pipe fallback when no PTY is available)
    manager.py          session registry, caps, idle reaper, replay buffers
    shell_detection.py  PowerShell / PowerShell 7 / WSL bash / cmd / POSIX shells
    websocket.py        minimal RFC 6455 server over the stdlib http.server
                        (the project is stdlib-only by design — no FastAPI, no
                        extra dependencies)
    security.py         per-server token, origin validation, env sanitization,
                        secret redaction, resource limits

All of it is localhost-only: the dashboard server binds 127.0.0.1 by default,
WebSockets require the per-server token AND a same-origin Origin header, and the
control endpoints refuse non-loopback peers.
"""
from aobh.terminal.manager import TerminalManager
from aobh.terminal.shell_detection import detect_shells

__all__ = ["TerminalManager", "detect_shells"]
