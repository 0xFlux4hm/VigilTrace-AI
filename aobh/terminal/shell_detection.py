"""shell_detection.py — discover the shells this machine can actually run.

Detection never executes a shell; it only checks PATH (``shutil.which``) and a
couple of filesystem hints. The result drives the dashboard's shell selector:
the operator can only pick shells that were detected here (restricted selection).

Windows 11:   powershell.exe (Windows PowerShell 5), pwsh.exe (PowerShell 7),
              wsl.exe → bash (WSL, only if a distro is installed), cmd.exe
POSIX:        $SHELL first, then bash / zsh / fish / sh from PATH

``wsl.exe`` existing is not proof that a distro exists, so on Windows the WSL
entry additionally checks ``%LOCALAPPDATA%\\Packages\\*Linux*`` — a cheap hint
that avoids launching ``wsl -l`` on every detection call.
"""
from __future__ import annotations

import os
import shutil
import sys

SHELLS_DOC = "detected at runtime; the dashboard selector lists only these"

_POWERSHELL_ARGS = ["-NoLogo"]                    # interactive, no banner spam
_WSL_ARGS = []                                    # wsl.exe drops into the default distro
_CMD_ARGS = ["/K"]                                # cmd: keep window open per session
_POSIX_ARGS = ["-il"]                             # interactive + login (sources profile)


def _wsl_distro_hint() -> bool:
    if sys.platform != "win32":
        return False
    local = os.environ.get("LOCALAPPDATA")
    if not local:
        return False
    try:
        return any("Linux" in name or "Ubuntu" in name or "Debian" in name
                   for name in os.listdir(os.path.join(local, "Packages")))
    except OSError:
        return False


def _entry(sid: str, name: str, command: str, args: list[str], kind: str) -> dict:
    return {"id": sid, "name": name, "command": command, "args": args, "kind": kind}


def detect_shells(platform: str | None = None, which=None, environ=None) -> dict[str, dict]:
    """Return {shell_id: {id, name, command, args, kind}} for every shell found.

    ``platform``/``which``/``environ`` are injectable so tests can simulate
    Windows without touching the real machine.
    """
    plat = sys.platform if platform is None else platform
    w = shutil.which if which is None else which
    env = os.environ if environ is None else environ
    found: dict[str, dict] = {}

    if plat.startswith("win"):
        pw = w("powershell.exe")
        if pw:
            found["powershell"] = _entry("powershell", "Windows PowerShell", pw, _POWERSHELL_ARGS, "powershell")
        pw7 = w("pwsh.exe") or w("pwsh")
        if pw7:
            found["pwsh"] = _entry("pwsh", "PowerShell 7", pw7, _POWERSHELL_ARGS, "powershell")
        wsl = w("wsl.exe")
        if wsl and _wsl_distro_hint():
            found["wsl"] = _entry("wsl", "WSL bash", wsl, _WSL_ARGS, "wsl")
        cmd = w("cmd.exe")
        if cmd:
            found["cmd"] = _entry("cmd", "Command Prompt", cmd, _CMD_ARGS, "cmd")
        if not found:                                   # last-resort pipe-mode shell
            found["powershell"] = _entry("powershell", "Windows PowerShell",
                                         os.path.join(env.get("SystemRoot", r"C:\Windows"),
                                                      "System32", "WindowsPowerShell", "v1.0",
                                                      "powershell.exe"),
                                         _POWERSHELL_ARGS, "powershell")
        return found

    # POSIX: $SHELL first (operators expect their login shell), then PATH sweep.
    candidates = [("sh_login", "Login shell ($SHELL)", env.get("SHELL", ""), "posix")]
    for binname, label in (("bash", "Bash"), ("zsh", "Zsh"), ("fish", "Fish"), ("sh", "sh")):
        candidates.append((binname, label, binname, "posix"))
    for sid, label, cmd, kind in candidates:
        if not cmd:
            continue
        path = cmd if os.path.isabs(cmd) else (w(cmd) or "")
        if path and os.access(path, os.X_OK):
            found[sid if sid != "sh_login" else "login"] = _entry(
                sid if sid != "sh_login" else "login", label, path, _POSIX_ARGS, kind)
    return found


def default_shell_id(shells: dict[str, dict]) -> str | None:
    """Preferred default: PowerShell 7 > PowerShell > WSL on Windows; $SHELL > bash on POSIX."""
    for pref in (("pwsh", "powershell", "wsl", "cmd"),
                 ("login", "bash", "zsh", "fish", "sh")):
        for sid in pref:
            if sid in shells:
                return sid
    return next(iter(shells), None)
