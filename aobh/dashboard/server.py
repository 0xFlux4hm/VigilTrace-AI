"""dashboard/server.py — local HTTP host for the Mission Control page.

Routes (all loopback by default, same trust model as the Burp bridge):
    GET  /                the self-contained page
    GET  /state           one snapshot JSON of every agent subsystem
    GET  /healthz         liveness for scripts
    POST /api/approval    {id, decision: approved|denied, note?} — writes the SAME
                          approvals.json the engine reads, through MissionStore,
                          so a decision made here is the engine's decision.

It is a stdlib http.server on purpose: the agent side of AOBH carries no web
framework, and the dashboard must run anywhere the agent runs.
"""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from aobh.dashboard.page import PAGE
from aobh.dashboard.state import snapshot
from aobh.orchestrator.store import MissionStore

MAX_REQUEST_BODY = 8 * 1024


def make_handler(engagement_dir: Path, bridge_client=None) -> type:
    store = MissionStore(engagement_dir)
    snap_lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):     # one line, method path status — no bodies
            pass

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

        def do_GET(self) -> None:
            path = self.path.split("?", 1)[0]
            if path == "/":
                self._send(200, PAGE.encode("utf-8"), "text/html; charset=utf-8")
            elif path == "/state":
                with snap_lock:
                    self._json(200, snapshot(engagement_dir, bridge_client=bridge_client))
            elif path == "/healthz":
                self._json(200, {"ok": True, "service": "aobh-dashboard"})
            else:
                self._json(404, {"ok": False, "error": "not_found",
                                 "hint": "GET / (page), GET /state, GET /healthz, POST /api/approval"})

        def do_POST(self) -> None:
            if self.path.split("?", 1)[0] != "/api/approval":
                self._json(404, {"ok": False, "error": "not_found",
                                 "hint": "POST /api/approval is the only write route"})
                return
            peer = self.client_address[0] if self.client_address else ""
            if peer not in ("127.0.0.1", "::1", "localhost"):
                self._json(403, {"ok": False, "error": "forbidden",
                                 "hint": "approval decisions are accepted from loopback only"})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                length = -1
            if not 0 < length <= MAX_REQUEST_BODY:
                self._json(400, {"ok": False, "error": "bad_request",
                                 "hint": f"body must be 1..{MAX_REQUEST_BODY} bytes"})
                return
            try:
                payload = json.loads(self.rfile.read(length).decode("utf-8"))
                approval_id = str(payload["id"])
                decision = str(payload["decision"])
            except (json.JSONDecodeError, KeyError, ValueError, UnicodeDecodeError):
                self._json(400, {"ok": False, "error": "bad_request",
                                 "hint": "expected JSON {id, decision: approved|denied, note?}"})
                return
            if decision not in ("approved", "denied"):
                self._json(400, {"ok": False, "error": "bad_request",
                                 "hint": "decision must be 'approved' or 'denied'"})
                return
            try:
                fields = {"status": decision, "decided_at": _now(), "decided_by": "dashboard",
                          "note": str(payload.get("note", ""))[:200]}
                updated = store.update_approval(approval_id, **fields)
            except Exception as exc:
                self._json(404, {"ok": False, "error": "unknown_approval",
                                 "hint": f"{type(exc).__name__}: {exc}"})
                return
            self._json(200, {"ok": True, "decision": decision, "approval": {
                "id": updated.get("id"), "status": updated.get("status"),
                "title": updated.get("title", ""), "decided_at": updated.get("decided_at")}})

    return Handler


def _now() -> str:
    import time
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime())


def serve(engagement_dir: str | Path, host: str = "127.0.0.1", port: int = 8391,
          bridge_client=None, open_browser_hint: bool = True) -> int:
    """Blocking serve loop. Returns the bound port (never returns normally on success)."""
    engagement_dir = Path(engagement_dir).resolve()
    handler = make_handler(engagement_dir, bridge_client)
    httpd = ThreadingHTTPServer((host, port), handler)
    bound = httpd.server_address[1]
    print(f"AOBH Mission Control — engagement {engagement_dir}")
    if open_browser_hint:
        print(f"open: http://127.0.0.1:{bound}/   (Ctrl-C to stop)")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return bound


def main(argv: list[str] | None = None) -> int:
    import argparse
    from aobh.core.config import get_config
    ap = argparse.ArgumentParser(prog="aobh.dashboard",
                                 description="AOBH Mission Control — live dashboard of the agent's state")
    ap.add_argument("--engagement", default=None, help="engagement dir (default: ATAP_ENGAGEMENT_DIR or ./engagement)")
    ap.add_argument("--host", default="127.0.0.1", help="bind address (default 127.0.0.1)")
    ap.add_argument("--port", type=int, default=8391, help="port (default 8391)")
    args = ap.parse_args(argv)
    engagement = args.engagement or str(get_config().engagement_dir)
    serve(engagement, host=args.host, port=args.port)
    return 0
