#!/usr/bin/env python3
"""dummy_target.py — a deliberately weak LOCAL notes API for the dress rehearsal.

Loopback-only (127.0.0.1:8099), all data fake. Three honest, findable flaws so
the autonomous hunter has something real to confirm without touching any
external host:
  1. reflected input in HTML search results (XSS class)
  2. GET /api/notes/<id> with no ownership check (access-control class)
  3. GET /api/debug/env dumping a fake-looking secret (info disclosure)
"""
import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

NOTES = {1: {"id": 1, "owner": "alice", "body": "groceries: milk, eggs"},
         2: {"id": 2, "owner": "bob", "body": "password reset hint: my first pet"},
         3: {"id": 3, "owner": "carol", "body": "dentist friday 14:00"}}
NEXT = [4]


class Handler(BaseHTTPRequestHandler):
    def _send(self, code, body, ctype="application/json"):
        raw = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        path = self.path.split("?")[0]
        qs = dict(p.split("=", 1) for p in (self.path.split("?")[1].split("&") if "?" in self.path else []) if "=" in p)
        if path == "/":
            return self._send(200, b"<html><body><h1>Notes App</h1></body></html>", "text/html")
        if path == "/api/notes":
            return self._send(200, {"notes": list(NOTES.values())})
        m = re.fullmatch(r"/api/notes/(\d+)", path)
        if m:                                   # flaw 2: any id is readable
            note = NOTES.get(int(m.group(1)))
            return self._send(200, note) if note else self._send(404, {"error": "not found"})
        if path == "/api/search":
            q = qs.get("q", "")
            html = f"<html><body><p>results for: {q}</p></body></html>".encode()  # flaw 1: reflected
            return self._send(200, html, "text/html")
        if path == "/api/debug/env":            # flaw 3: fake secret dump
            return self._send(200, {"SESSION_SECRET": "dev-only-not-a-real-secret-31337",
                                    "DATABASE_URL": "sqlite:///notes.db"})
        return self._send(404, {"error": "not found"})

    def do_POST(self):
        if self.path.split("?")[0] == "/api/notes":
            n = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(n) if n else b"{}"
            try:
                data = json.loads(body.decode())
            except (ValueError, UnicodeDecodeError):
                return self._send(400, {"error": "bad json"})
            note = {"id": NEXT[0], "owner": data.get("owner", "anon"), "body": str(data.get("body", ""))}
            NOTES[NEXT[0]] = note
            NEXT[0] += 1
            return self._send(201, note)
        return self._send(404, {"error": "not found"})

    def log_message(self, fmt, *args):
        print("target:", fmt % args, flush=True)


if __name__ == "__main__":
    srv = ThreadingHTTPServer(("127.0.0.1", 8099), Handler)
    print("dummy target on http://127.0.0.1:8099", flush=True)
    srv.serve_forever()
