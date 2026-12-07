"""dashboard/server.py — local HTTP host for Mission Control + Terminal + Agent Console.

Routes (all loopback by default, same trust model as the Burp bridge):
    GET  /                     the page (sidebar: Dashboard, Autonomous Hunter,
                               Recon, Findings, LLM Providers, Agent Console,
                               Terminal, Settings)
    GET  /state                one snapshot JSON of every agent subsystem
    GET  /healthz              liveness for scripts
    POST /api/approval         {id, decision} — writes the SAME approvals.json
                               the engine reads, through MissionStore

Terminal (real local shells — see aobh/terminal/):
    GET    /api/shells         detected shells (PowerShell/pwsh/WSL/cmd/POSIX)
    GET    /api/terminal       live session list
    POST   /api/terminal       create a session (loopback only, capped)
    DELETE /api/terminal/{id}  terminate a session's process (loopback only)
    WS     /ws/terminal/{id}   attach: replay + live output ⇄ input/resize
                               (requires ?token= and a same-origin Origin header)

Agent console (reads the engine's own logs — nothing invented):
    GET  /api/agent/events     merged tail: events.jsonl, notifications.jsonl,
                               daemon_log.jsonl + task/finding counts
    GET  /api/providers        opencode.json provider config, apiKey values stripped
                               (loopback only — like every token-bearing response)
    POST /api/agent/control     pause | resume | stop via the engine's EXISTING
                               lifecycle (mission_control + DAEMON_STOP) — loopback only
    WS   /ws/agent             live push of new engine events

It is a stdlib http.server on purpose: the agent side of AOBH carries no web
framework, so the WebSocket endpoint is a minimal RFC 6455 implementation in
aobh/terminal/websocket.py — no new dependencies.
"""
from __future__ import annotations

import json
import queue
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from aobh.dashboard.freellm import status as freellm_status
from aobh.dashboard.page import PAGE_TEMPLATE
from aobh.orchestrator.operator_auth import OperatorSigner
from aobh.dashboard.state import snapshot
from aobh.orchestrator.store import MissionStore, MissionStoreError
from aobh.terminal.manager import TerminalError, TerminalManager
from aobh.terminal.security import (MAX_EVENTS_TAIL, MAX_INPUT_CHUNK, browser_write_content_type,
                                    host_pinned, is_loopback, new_token, origin_allowed, redact,
                                    request_token, same_origin_write)
from aobh.terminal.shell_detection import default_shell_id, detect_shells
from aobh.terminal.websocket import ConnectionClosed, WebSocketConnection, accept_key

MAX_REQUEST_BODY = 16 * 1024
_REPO_ROOT = Path(__file__).resolve().parents[2]


def make_handler(engagement_dir: Path, bridge_client=None, token: str | None = None,
                 manager: TerminalManager | None = None):
    """Build the request handler class. ``token`` gates WebSocket upgrades; a
    fresh random one is generated per server instance when omitted."""
    store = MissionStore(engagement_dir)
    snap_lock = threading.Lock()
    token = token or new_token()
    manager = manager or TerminalManager(default_cwd=str(_REPO_ROOT))
    agent_bus = AgentEventBus(engagement_dir)
    # Operator authority (Stage 2): a fresh Ed25519 keypair lives ONLY in this
    # process; the public half is published for the engine to verify against.
    # Approve buttons sign here — the AI can never mint a signature.
    signer = OperatorSigner.generate()
    signer.publish(engagement_dir)

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):     # redacted one-liner — no bodies
            try:
                print(redact(f"{self.client_address[0]} {fmt % args}"))
            except Exception:
                pass

        # ---------------- plumbing ----------------
        def _send(self, code: int, body: bytes, ctype: str, extra: dict | None = None) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _json(self, code: int, obj) -> None:
            self._send(code, json.dumps(obj, ensure_ascii=False).encode("utf-8"),
                       "application/json; charset=utf-8")

        def _peer(self) -> str:
            return self.client_address[0] if self.client_address else ""

        def _page(self) -> None:
            # A fresh nonce per render: the page's two inline scripts (BOOT +
            # the app) are the only inline scripts allowed by CSP. Without it
            # browsers would refuse to execute them and the UI would never boot.
            nonce = secrets.token_urlsafe(24)
            shells = detect_shells()
            boot = {"token": token, "engagement_dir": str(engagement_dir),
                    "shells": shells, "default_shell": default_shell_id(shells),
                    "limits": {"max_sessions": manager.max_sessions,
                               "idle_timeout_s": manager.idle_timeout_s}}
            html = (PAGE_TEMPLATE
                    .replace("__BOOTSTRAP__", json.dumps(boot, ensure_ascii=False))
                    .replace("__NONCE__", nonce))
            # CSP: our own scripts (nonce) + the xterm CDN only; framed embedding refused.
            self._send(200, html.encode("utf-8"), "text/html; charset=utf-8", extra={
                "Content-Security-Policy": ("default-src 'self'; "
                                            f"script-src 'self' 'nonce-{nonce}' https://cdn.jsdelivr.net; "
                                            "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
                                            "connect-src 'self' ws: wss:; "
                                            "frame-ancestors 'none'; base-uri 'self'"),
                "X-Frame-Options": "DENY",
                "Referrer-Policy": "no-referrer"})

        # ---------------- HTTP ----------------
        def _guard(self, write: bool) -> dict | None:
            """Every request passes: (1) Host pinning — kills DNS rebinding;
            (2) non-loopback peers need the token on EVERY route (the page HTML
            itself is never served to an unauthenticated remote client, so the
            token is never exposed in remotely readable HTML);
            (3) browser-performed POSTs must be same-origin + declared JSON."""
            if not host_pinned(self.headers.get("Host")):
                return {"code": 403, "body": {"ok": False, "error": "bad_host",
                        "hint": "Host header must be the loopback literal this server binds "
                                "(DNS rebinding is refused)"}}
            peer = self._peer()
            if not is_loopback(peer):
                params = dict(p.split("=", 1) for p in self.path.partition("?")[2].split("&") if "=" in p)
                if not request_token(self.headers, params, token):
                    return {"code": 401, "body": {"ok": False, "error": "unauthorized",
                            "hint": "remote access requires the server token (X-AOBH-Token header)"}}
            if write and is_loopback(peer):
                if not same_origin_write(self.headers):
                    return {"code": 403, "body": {"ok": False, "error": "cross_site_write_refused",
                            "hint": "browser writes must be same-origin (Origin/Sec-Fetch-Site check)"}}
                if self.command == "POST" and not browser_write_content_type(self.headers):
                    return {"code": 415, "body": {"ok": False, "error": "unsupported_media_type",
                            "hint": "browser writes must declare Content-Type: application/json"}}
            return None

        def do_GET(self) -> None:
            path, _, query = self.path.partition("?")
            path = path.split("?", 1)[0]
            params = dict(p.split("=", 1) for p in query.split("&") if "=" in p)
            guard = self._guard(write=False)
            if guard:
                return self._json(guard["code"], guard["body"])
            if (self.headers.get("Upgrade") or "").lower() == "websocket":
                return self._ws_upgrade(path, params)
            if path == "/":
                return self._page()
            if path == "/state":
                with snap_lock:
                    return self._json(200, snapshot(engagement_dir, bridge_client=bridge_client))
            if path == "/healthz":
                return self._json(200, {"ok": True, "service": "aobh-dashboard",
                                        "terminal_sessions": len(manager.list())})
            if path == "/api/shells":
                shells = detect_shells()
                return self._json(200, {"shells": shells, "default": default_shell_id(shells)})
            if path == "/api/terminal":
                return self._json(200, {"sessions": manager.list()})
            if path == "/api/agent/events":
                try:
                    tail_n = min(int(params.get("tail") or 120), MAX_EVENTS_TAIL)
                except ValueError:
                    tail_n = 120
                return self._json(200, agent_bus.tail(tail_n))
            if path == "/api/providers":
                if not is_loopback(self._peer()):
                    return self._json(403, {"ok": False, "error": "forbidden",
                                            "hint": "provider config details are loopback-only"})
                return self._json(200, providers_doc())
            if path == "/api/freellmapi/status":
                if not is_loopback(self._peer()):
                    return self._json(403, {"ok": False, "error": "forbidden",
                                            "hint": "gateway probing is loopback-only"})
                return self._json(200, freellm_status(engagement_dir))
            if path == "/api/server":
                if not is_loopback(self._peer()):
                    return self._json(403, {"ok": False, "error": "forbidden",
                                            "hint": "token disclosure is loopback-only"})
                return self._json(200, {"token": token, "engagement_dir": str(engagement_dir),
                                        "note": "local server info; pages embed the token at render time"})
            return self._json(404, {"ok": False, "error": "not_found", "hint":
                                    "GET / /state /healthz /api/shells /api/terminal "
                                    "/api/agent/events /api/providers /api/freellmapi/status /api/server"})

        def do_POST(self) -> None:
            path = self.path.split("?", 1)[0]
            guard = self._guard(write=True)
            if guard:
                return self._json(guard["code"], guard["body"])
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                length = -1
            if not 0 < length <= MAX_REQUEST_BODY:
                return self._json(400, {"ok": False, "error": "bad_request",
                                        "hint": f"body must be 1..{MAX_REQUEST_BODY} bytes"})
            try:
                payload = json.loads(self.rfile.read(length).decode("utf-8"))
                if not isinstance(payload, dict):
                    raise ValueError("json object expected")
            except (json.JSONDecodeError, ValueError, UnicodeDecodeError):
                return self._json(400, {"ok": False, "error": "bad_request",
                                        "hint": "expected a JSON object"})
            if path == "/api/approval":
                return self._approval(payload)
            if path == "/api/terminal":
                return self._terminal_create(payload)
            if path == "/api/agent/control":
                return self._agent_control(payload)
            if path == "/api/operator/authorize":
                return self._operator_authorize(payload)
            return self._json(404, {"ok": False, "error": "not_found", "hint":
                                    "POST /api/approval /api/terminal /api/agent/control "
                                    "/api/operator/authorize"})

        def do_DELETE(self) -> None:
            path = self.path.split("?", 1)[0]
            guard = self._guard(write=True)
            if guard:
                return self._json(guard["code"], guard["body"])
            if path.startswith("/api/terminal/"):
                sid = path.rsplit("/", 1)[1]
                try:
                    return self._json(200, {"ok": True, **manager.terminate(sid)})
                except TerminalError as exc:
                    return self._json(404, {"ok": False, "error": str(exc), "hint": exc.hint})
            return self._json(404, {"ok": False, "error": "not_found",
                                    "hint": "DELETE /api/terminal/{id}"})

        # ---------------- command handlers ----------------
        def _approval(self, payload: dict) -> None:
            approval_id = str(payload.get("id", ""))
            decision = str(payload.get("decision", ""))
            if decision not in ("approved", "denied"):
                return self._json(400, {"ok": False, "error": "bad_request",
                                        "hint": "decision must be 'approved' or 'denied'"})
            # Approvals flow through the ENGINE (not a bare store write) so the
            # operator signature is verified, the nonce consumed exactly once,
            # decided approvals stay immutable, and the audit trail records it.
            from aobh.orchestrator.engine import MissionCore, MissionError
            core = MissionCore(engagement_dir)
            try:
                if decision == "approved":
                    apr_rec = next((a for a in core.store.approvals() if a["id"] == approval_id), None)
                    if apr_rec is None:
                        return self._json(404, {"ok": False, "error": "unknown_approval",
                                                "hint": f"no approval {approval_id}"})
                    if apr_rec.get("status") == "denied":
                        return self._json(409, {"ok": False, "error": "already_decided",
                                                "hint": f"{approval_id} was denied — decisions are final"})
                    auth_block = apr_rec.get("auth") or None
                    if auth_block:
                        auth = signer.sign_auth(approval_id=approval_id, approval_auth=auth_block)
                    else:
                        # legacy approval without a challenge block: bind the real
                        # mission/permission fields so the engine verifies them
                        m = core.store.mission() or {}
                        auth = signer.sign_auth(
                            mission_id=m.get("mission_id", ""), approval_id=approval_id,
                            operation="approval.approve", target=m.get("target", ""),
                            permission=str(apr_rec.get("action", "")),
                            engagement=Path(engagement_dir).name)
                    res = core.mission_control(action="approve", approval_id=approval_id,
                                               operator_auth=auth,
                                               note=str(payload.get("note", ""))[:200])
                else:
                    res = core.mission_control(action="deny", approval_id=approval_id,
                                               operator_reference="dashboard (operator click)",
                                               note=str(payload.get("note", ""))[:200])
            except MissionStoreError as exc:
                return self._json(409, {"ok": False, "error": "already_decided",
                                        "hint": str(exc)[:200]})
            except MissionError as exc:
                return self._json(409, {"ok": False, "error": str(exc), "hint": exc.hint})
            except Exception as exc:
                return self._json(404, {"ok": False, "error": "unknown_approval",
                                        "hint": f"{type(exc).__name__}: {exc}"})
            apr = (res.get("data") or {}).get("approval", {})
            return self._json(200, {"ok": True, "decision": decision, "approval": {
                "id": apr.get("id"), "status": apr.get("status"),
                "title": apr.get("title", ""), "decided_at": apr.get("decided_at"),
                "decided_by": apr.get("decided_by"),
                "auth_sig": apr.get("auth_sig") or None}})

        def _operator_authorize(self, payload: dict) -> None:
            """Sign a privileged-action binding for the operator (budget raises,
            hard-pause resolution, scope.expansion hand-off). Loopback-only; the
            engine verifies + consumes. The private key never leaves this process."""
            try:
                mission_id = (store.mission() or {}).get("mission_id", "")
            except Exception:
                mission_id = ""
            if payload.get("approval_auth"):
                auth = signer.sign_auth(approval_id=str(payload.get("approval_id", "")),
                                        approval_auth=payload["approval_auth"])
            else:
                auth = signer.sign_auth(
                    mission_id=mission_id,
                    approval_id=str(payload.get("approval_id", "")),
                    operation=str(payload.get("operation", "")),
                    target=str(payload.get("target", "")),
                    permission=str(payload.get("permission", "")),
                    engagement=Path(engagement_dir).name,
                    ttl_s=int(payload.get("ttl_minutes", 15) * 60) or 900)
            return self._json(200, {"ok": True, "operator_auth": auth,
                                    "note": "hand this document to the engine action that requires it; "
                                            "single-use — one nonce, one execution"})

        def _terminal_create(self, payload: dict) -> None:
            try:
                meta = manager.create(str(payload.get("shell_id", "")),
                                      cwd=str(payload.get("cwd", "")),
                                      cols=int(payload.get("cols", 100)),
                                      rows=int(payload.get("rows", 30)))
            except (TerminalError, ValueError) as exc:
                hint = getattr(exc, "hint", "GET /api/shells lists detected shells")
                return self._json(409 if isinstance(exc, TerminalError) else 400,
                                  {"ok": False, "error": str(exc), "hint": hint})
            return self._json(200, {"ok": True, "session": meta})

        def _agent_control(self, payload: dict) -> None:
            try:
                return self._json(200, {"ok": True,
                                        **agent_control(engagement_dir,
                                                        str(payload.get("action", "")).lower(),
                                                        str(payload.get("reason", ""))[:200],
                                                        signer=signer)})
            except AgentControlError as exc:
                return self._json(409, {"ok": False, "error": str(exc), "hint": exc.hint})

        # ---------------- WebSocket ----------------
        def _ws_upgrade(self, path: str, params: dict) -> None:
            key = self.headers.get("Sec-WebSocket-Key", "")
            if not key or (self.headers.get("Sec-WebSocket-Version") or "") != "13":
                return self._json(400, {"ok": False, "error": "bad_ws_request"})
            if params.get("token") != token:
                return self._json(403, {"ok": False, "error": "unauthorized",
                                        "hint": "valid ?token= required (the page embeds it)"})
            if not origin_allowed(self.headers.get("Origin", ""), self.headers.get("Host", "")):
                return self._json(403, {"ok": False, "error": "forbidden_origin",
                                        "hint": "cross-origin WebSocket clients are rejected"})
            if not (path == "/ws/agent" or path.startswith("/ws/terminal/")):
                return self._json(404, {"ok": False, "error": "not_found",
                                        "hint": "WS routes: /ws/terminal/{id}, /ws/agent"})
            if path.startswith("/ws/terminal/"):
                session = manager.get(path.rsplit("/", 1)[1])
                if session is None:
                    return self._json(404, {"ok": False, "error": "unknown_session"})
            self.send_response(101)
            self.send_header("Upgrade", "websocket")
            self.send_header("Connection", "Upgrade")
            self.send_header("Sec-WebSocket-Accept", accept_key(key))
            self.end_headers()
            self.wfile.flush()
            self.close_connection = True               # the socket now speaks frames
            ws = WebSocketConnection(self.connection, rfile=self.rfile)
            if path == "/ws/agent":
                return agent_ws_session(ws, agent_bus)
            return terminal_ws_session(ws, manager.get(path.rsplit("/", 1)[1]))

    return Handler


# ------------------------------------------------------------------ WS loops --
def terminal_ws_session(ws: WebSocketConnection, session) -> None:
    """Attach a WebSocket to a session: replay, then pump output ⇄ input.
    Disconnecting does NOT kill the shell (reconnect keeps the session);
    termination is explicit (DELETE /api/terminal/{id}) or the idle reaper."""
    q = session.subscribe()
    stop = threading.Event()

    def pump():
        quiet = 0
        try:
            while not stop.is_set():
                try:
                    wire = q.get(timeout=0.5)
                    quiet = 0
                    ws.send_text(wire)
                except queue.Empty:
                    # shell exited and nothing pending → tell client, go away
                    if not session.alive:
                        quiet += 1
                        if quiet == 2:
                            ws.send_json({"type": "exit", "code": session.exit_code})
                            break
                except (ConnectionClosed, OSError, ValueError):
                    break
        finally:
            stop.set()
            session.unsubscribe(q)

    threading.Thread(target=pump, name=f"ws-pump-{session.id}", daemon=True).start()
    try:
        ws.send_json({"type": "hello", "session": session.meta()})
        ws.send_json({"type": "replay", "data": session.replay()})
        while not stop.is_set():
            try:
                msg = ws.recv_text(timeout_s=30.0)
            except TimeoutError:
                ws.ping()                              # dead-peer detection
                continue
            except ConnectionClosed:
                break
            try:
                obj = json.loads(msg)
            except json.JSONDecodeError:
                continue
            kind = str(obj.get("type", ""))
            if kind == "input":
                data = str(obj.get("data", ""))
                if 0 < len(data) <= MAX_INPUT_CHUNK:
                    try:
                        session.write(data)
                    except (OSError, ValueError):
                        break
            elif kind == "resize":
                try:
                    session.resize(int(obj.get("cols", 100)), int(obj.get("rows", 30)))
                except (OSError, ValueError):
                    pass
            # ping / unknown kinds: pong handled inside recv()
    except (ConnectionClosed, OSError):
        pass
    finally:
        stop.set()
        session.unsubscribe(q)


def agent_ws_session(ws: WebSocketConnection, bus: "AgentEventBus") -> None:
    """Push new engine events to an Agent Console connection (backlog first)."""
    q = bus.subscribe()
    quiet = 0
    try:
        for item in bus.tail(100).get("feed", []):
            ws.send_json({"type": "backlog", "record": item})
        while True:
            try:
                ws.send_text(q.get(timeout=0.5))
                quiet = 0
            except queue.Empty:
                quiet += 1
                if quiet % 60 == 0:                    # ~30s liveness ping
                    ws.ping()
            except (ConnectionClosed, OSError):
                break
    except (ConnectionClosed, OSError):
        pass
    finally:
        bus.unsubscribe(q)


# ------------------------------------------------------------- agent control --
class AgentControlError(Exception):
    def __init__(self, msg: str, hint: str = ""):
        super().__init__(msg)
        self.hint = hint


def agent_control(engagement_dir: Path, action: str, reason: str = "",
                  signer: "OperatorSigner | None" = None) -> dict:
    """Drive the agent through ITS OWN lifecycle — engine.mission_control and the
    daemon's DAEMON_STOP kill switch. The dashboard invents no new states:
      pause → mission_control(action="pause")  (soft pause reason, engine logs it)
      resume → mission_control(action="resume") + clear DAEMON_STOP
               (hard pauses are resolved FIRST with a signature-verified
                operator authorization — one click for the operator, unforgeable
                for the agent)
      stop  → mission pause + DAEMON_STOP kill switch (the documented kill path)
    """
    from aobh.orchestrator.engine import MissionCore, MissionError

    if action not in ("pause", "resume", "stop"):
        raise AgentControlError(f"unknown action {action!r}", "use pause | resume | stop")
    mc = MissionCore(engagement_dir)
    out: dict = {"action": action}
    try:
        if action == "resume":
            hard = mc._unresolved_hard(mc.store.mission())
            if hard and signer is not None:
                auth = signer.sign_auth(
                    mission_id=mc.store.mission().get("mission_id", ""),
                    approval_id="HARD-PAUSE", operation="pause.resolve",
                    target=",".join(sorted(r["id"] for r in hard)),
                    permission="hard_pause", engagement=Path(engagement_dir).name)
                mc.mission_control(action="resolve_pause", operator_reference="dashboard (operator click)",
                                   operator_auth=auth)
            res = mc.mission_control(action="resume", operator_reference="dashboard")
            out.update({"status": res.get("status", "active")})
            if hard and signer is not None:
                out["hard_pauses_resolved"] = [r["id"] for r in hard]
            kill = Path(engagement_dir) / "DAEMON_STOP"
            if kill.exists():
                kill.unlink()
                out["daemon_kill_switch"] = "cleared"
            return out
        res = mc.mission_control(action="pause",
                                 reason=reason or ("stopped from Mission Control" if action == "stop"
                                                   else "paused from Mission Control"),
                                 operator_reference="dashboard")
        out.update({"status": res.get("status", "paused")})
        if action == "stop":
            (Path(engagement_dir) / "DAEMON_STOP").write_text("", encoding="utf-8")
            out["daemon_kill_switch"] = "set"
            out["note"] = "mission paused + daemon kill switch set — both are existing lifecycle mechanisms"
        return out
    except MissionError as exc:
        raise AgentControlError(str(exc), getattr(exc, "hint", "")) from exc


# ------------------------------------------------------------- agent event bus --
class AgentEventBus:
    """Tails the engine's own logs (events.jsonl, notifications.jsonl,
    daemon_log.jsonl) and pushes new records to subscribers. Read-only:
    this bus never writes agent state. First sighting starts at EOF so a
    fresh server does not replay an old engagement at every console open —
    the console fetches a bounded tail instead."""

    FILES = ("events.jsonl", "notifications.jsonl", "daemon_log.jsonl")

    def __init__(self, engagement_dir: Path, poll_s: float = 1.0):
        self.dir = Path(engagement_dir)
        self.poll_s = poll_s
        self._subs: set[queue.Queue] = set()
        self._lock = threading.Lock()
        self._offsets: dict[str, int] = {}
        self._start_watcher()

    def tail(self, n: int = 120) -> dict:
        """Merged recent feed (oldest→newest) + live counts for the console header."""
        merged = []
        for name in self.FILES:
            recs = _read_jsonl_tail(self.dir / name, MAX_EVENTS_TAIL)
            for rec in recs[-n:]:
                merged.append({"kind": name.split(".")[0], "record": rec})
        merged.sort(key=lambda item: str(item["record"].get("created_at", "")))
        return {"feed": merged[-n:],
                "mission": _read_mission(self.dir),
                "tasks": _counts(_read_json_doc(self.dir / "tasks.json"), "status"),
                "findings": _counts(_read_json_doc(self.dir / "findings.json"), "severity")}

    def subscribe(self) -> queue.Queue:
        q: queue.Queue = queue.Queue()
        with self._lock:
            self._subs.add(q)
        return q

    def unsubscribe(self, q: queue.Queue) -> None:
        with self._lock:
            self._subs.discard(q)

    def _start_watcher(self) -> None:
        def _loop():
            while True:
                time.sleep(self.poll_s)
                try:
                    self._poll_once()
                except Exception:
                    pass

        threading.Thread(target=_loop, name="agent-bus", daemon=True).start()

    def _poll_once(self) -> None:
        for name in self.FILES:
            path = self.dir / name
            try:
                size = path.stat().st_size
            except OSError:
                self._offsets.pop(name, None)
                continue
            offset = self._offsets.get(name)
            if offset is None:
                offset = 0                          # first sighting: broadcast what exists now
            if size < offset:                       # truncated/rotated
                self._offsets[name] = size
                continue
            if size == offset:
                continue
            try:
                with path.open("r", encoding="utf-8", errors="replace") as fh:
                    fh.seek(offset)
                    new_text = fh.read()
            except OSError:
                continue
            self._offsets[name] = size
            for line in new_text.splitlines():
                if not line.strip():
                    continue
                try:
                    rec = json.loads(line)
                except (json.JSONDecodeError, ValueError):
                    continue
                if isinstance(rec, dict):
                    wire = json.dumps({"type": "event", "record":
                                       {"kind": name.split(".")[0], "record": rec}})
                    with self._lock:
                        subs = list(self._subs)
                    for q in subs:
                        try:
                            if q.qsize() > 300:
                                q.get_nowait()
                            q.put_nowait(wire)
                        except Exception:
                            pass


# ------------------------------------------------------------------ helpers --
def _read_jsonl_tail(path: Path, cap: int) -> list[dict]:
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()[-cap:]
    except OSError:
        return []
    out = []
    for line in lines:
        try:
            rec = json.loads(line)
            if isinstance(rec, dict):
                out.append(rec)
        except (json.JSONDecodeError, ValueError):
            continue
    return out


def _read_json_doc(path: Path) -> list:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except (OSError, json.JSONDecodeError, ValueError):
        return []


def _read_mission(dir_path: Path) -> dict | None:
    try:
        doc = json.loads((dir_path / "mission.json").read_text(encoding="utf-8"))
        if not isinstance(doc, dict):
            return None
        return {"present": True, "mission_id": doc.get("mission_id", ""),
                "target": doc.get("target", ""), "status": doc.get("status", "absent"),
                "phase": doc.get("phase", "absent")}
    except (OSError, json.JSONDecodeError, ValueError):
        return None


def _counts(items: list, key: str) -> dict:
    out: dict[str, int] = {}
    for item in items:
        k = str(item.get(key, "unknown")) if isinstance(item, dict) else "unknown"
        out[k] = out.get(k, 0) + 1
    return out


def providers_doc() -> dict:
    """LLM provider info from opencode.json (apiKey VALUES stripped — names only).
    Switching providers happens in OpenCode config; the engine logs no provider
    switch events, and the console says so instead of inventing them."""
    path = _REPO_ROOT / "opencode.json"
    try:
        cfg = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, ValueError):
        return {"present": False,
                "note": "no opencode.json at the repository root — provider switching happens in OpenCode config"}
    providers = {}
    for pid, prov in (cfg.get("providers") or {}).items():
        if not isinstance(prov, dict):
            continue
        settings = {k: ("«stripped»" if any(s in k.lower() for s in ("key", "secret")) else v)
                    for k, v in (prov.get("settings") or {}).items()}
        providers[pid] = {"name": prov.get("name", pid), "env": prov.get("env", []),
                          "package": prov.get("package", ""), "settings": settings,
                          "models": list((prov.get("models") or {}).keys())}
    return {"present": True, "model": cfg.get("model", ""), "default_agent": cfg.get("default_agent", ""),
            "providers": providers,
            "note": "provider switching is configured in opencode.json (OpenCode); the engine emits no provider-switch events"}


def serve(engagement_dir: str | Path, host: str = "127.0.0.1", port: int = 8391,
          bridge_client=None) -> int:
    """Blocking serve loop (terminal manager + agent bus live inside)."""
    engagement_dir = Path(engagement_dir).resolve()
    manager = TerminalManager(default_cwd=str(_REPO_ROOT))
    handler = make_handler(engagement_dir, bridge_client, manager=manager)
    httpd = ThreadingHTTPServer((host, port), handler)
    bound = httpd.server_address[1]
    print(f"AOBH Mission Control — engagement {engagement_dir}")
    print(f"open: http://127.0.0.1:{bound}/   (Ctrl-C to stop; Terminal and Agent "
          "Console live in the sidebar)")
    manager.start_reaper()                     # idle sessions actually expire now
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
        manager.shutdown()                     # no orphaned child shells on exit
    return bound


def main(argv: list[str] | None = None) -> int:
    import argparse
    from aobh.core.config import get_config
    ap = argparse.ArgumentParser(prog="aobh.dashboard",
                                 description="AOBH Mission Control — dashboard, terminal, agent console")
    ap.add_argument("--engagement", default=None, help="engagement dir (default: ATAP_ENGAGEMENT_DIR or ./engagement)")
    ap.add_argument("--host", default="127.0.0.1", help="bind address (default 127.0.0.1 — keep it that way)")
    ap.add_argument("--port", type=int, default=8391, help="port (default 8391)")
    args = ap.parse_args(argv)
    engagement = args.engagement or str(get_config().engagement_dir)
    serve(engagement, host=args.host, port=args.port)
    return 0
