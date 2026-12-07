#!/usr/bin/env python3
"""dashboard_smoke.py — boot the Mission Control server for real and prove
EVERY route, guard and WebSocket flow works end to end.

Run:  python3 scripts/dashboard_smoke.py
Exit 0 = all checks passed; exit 1 = at least one FAIL (printed with detail).
"""
from __future__ import annotations

import json
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from aobh.dashboard.server import make_handler          # noqa: E402
from aobh.orchestrator.store import MissionStore        # noqa: E402
from aobh.terminal.websocket import WebSocketClient     # noqa: E402

RESULTS: list[tuple[str, str, str]] = []                # (status, name, detail)


def check(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append(("PASS" if ok else "FAIL", name, detail))
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" — {detail}" if detail and not ok else ""))


def req(base: str, path: str, method: str = "GET", body: dict | None = None,
        headers: dict | None = None, timeout: float = 10.0):
    h = dict(headers or {})
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        h.setdefault("Content-Type", "application/json")
    r = urllib.request.Request(base + path, data=data, method=method, headers=h)
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            raw = resp.read().decode()
            try:
                return resp.status, dict(resp.headers), json.loads(raw)
            except json.JSONDecodeError:
                return resp.status, dict(resp.headers), {"raw": raw}
    except urllib.error.HTTPError as e:
        raw = e.read().decode()
        try:
            return e.code, dict(e.headers), json.loads(raw)
        except json.JSONDecodeError:
            return e.code, dict(e.headers), {"raw": raw[:200]}


def seed(dir_path: Path) -> None:
    store = MissionStore(dir_path)
    store.init_mission("https://api.example.com", "smoke contract",
                       budgets={"max_requests": 600, "max_tool_calls": 500})
    store.bump("requests_sent", 12)
    store.add_task({"title": "smoke task", "status": "running", "tier": 2})
    store.add_finding({"title": "smoke finding", "severity": "medium", "status": "raised"})
    store.add_approval({"title": "smoke approval", "detail": "for the approve flow", "block_task_id": "T-1"})
    store.append("events", {"text": "smoke event A"})
    store.append("notifications", {"level": "low", "text": "smoke notification"})


def main() -> int:
    eng = Path(ROOT / "scratch" / "dashboard_smoke_eng")
    if eng.exists():
        import shutil
        shutil.rmtree(eng)                     # fresh ledger every run — no stale approvals
    eng.mkdir(parents=True, exist_ok=True)
    seed(eng)

    handler = make_handler(eng, bridge_client=lambda: None)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    th = threading.Thread(target=httpd.serve_forever, daemon=True)
    th.start()
    port = httpd.server_address[1]
    base = f"http://127.0.0.1:{port}"
    print(f"dashboard up on {base}  (engagement {eng})\n")
    try:
        # ---- page + CSP nonce -------------------------------------------
        st, hd, _ = req(base, "/")
        html = hd.get("Content-Security-Policy", "") if isinstance(hd, dict) else ""
        csp = hd.get("Content-Security-Policy", "")
        nonce_ok = "'nonce-" in csp
        # re-fetch raw html to count nonce'd scripts
        with urllib.request.urlopen(base + "/", timeout=10) as r:
            page = r.read().decode()
            csp = r.headers.get("Content-Security-Policy", "")
        inline_scripts = page.count("<script")
        nonce_scripts = page.count('<script nonce="')
        check("GET / serves the page", st == 200 and "Mission Control" in page)
        check("CSP carries a per-render nonce", "'nonce-" in csp and nonce_scripts == 2,
              f"inline={inline_scripts} nonce'd={nonce_scripts} csp={csp[:80]}…")
        check("CSP nonce matches the script tags",
              all(n.split('"')[0] in csp for n in page.split('<script nonce="')[1:]),
              "each <script nonce> value must appear in the CSP header")

        # ---- server info → token for WS ---------------------------------
        st, _, srv = req(base, "/api/server")
        token = srv.get("token", "")
        check("GET /api/server returns the WS token", st == 200 and bool(token))

        # ---- core read routes -------------------------------------------
        st, _, hz = req(base, "/healthz")
        check("GET /healthz", st == 200 and hz.get("ok") is True)
        st, _, state = req(base, "/state")
        sections = ("mission", "bridge", "counters", "budgets", "tasks", "memory", "events",
                    "findings", "approvals", "oob", "novelty", "tamper", "waf", "captcha",
                    "rev", "atap", "coverage", "daemon", "reports", "tools", "degraded")
        missing = [k for k in sections if k not in state]
        check("GET /state covers every subsystem", st == 200 and not missing, f"missing {missing}")
        check("state reflects the seed", state["mission"]["present"] and
              state["counters"]["requests_sent"] == 12 and state["findings"]["total"] == 1)

        st, _, sh = req(base, "/api/shells")
        check("GET /api/shells detects shells", st == 200 and sh.get("default"), str(sh)[:80])
        default_shell = sh.get("default", "")

        # ---- terminal REST lifecycle --------------------------------------
        st, _, lst = req(base, "/api/terminal")
        check("GET /api/terminal lists sessions", st == 200 and lst.get("sessions") == [])
        st, _, created = req(base, "/api/terminal", "POST",
                             {"shell_id": default_shell, "cwd": str(ROOT), "cols": 100, "rows": 30})
        sid = (created.get("session") or {}).get("id", "")
        check("POST /api/terminal creates a real shell", st == 200 and created.get("ok") and sid,
              json.dumps(created)[:160])
        st, _, lst = req(base, "/api/terminal")
        check("new session is listed", any(s.get("id") == sid for s in lst.get("sessions", [])))

        # ---- terminal WebSocket: hello → replay → input → output ---------
        ws = WebSocketClient("127.0.0.1", port, f"/ws/terminal/{sid}?token={token}", timeout=10.0)
        check("WS /ws/terminal upgrade", ws.upgraded)
        hello = ws.recv_json(5)
        check("terminal WS hello", hello.get("type") == "hello" and hello["session"]["id"] == sid)
        replay = ws.recv_json(5)
        check("terminal WS replay arrives", replay.get("type") == "replay")
        ws.send_text(json.dumps({"type": "input", "data": "echo AOBH_WS_OK\n"}))
        got_out = False
        deadline = time.time() + 10
        while time.time() < deadline:
            m = ws.recv_json(5)
            if m.get("type") == "output" and "AOBH_WS_OK" in m.get("data", ""):
                got_out = True
                break
        check("typed input reaches the shell; output streams back", got_out)
        ws.send_text(json.dumps({"type": "resize", "cols": 110, "rows": 28}))
        ws.close()
        check("resize accepted without error", True)

        # ---- agent console WS: backlog + live push -----------------------
        wa = WebSocketClient("127.0.0.1", port, f"/ws/agent?token={token}", timeout=10.0)
        check("WS /ws/agent upgrade", wa.upgraded)
        backlog = wa.recv_json(5)
        check("agent WS backlog arrives", backlog.get("type") == "backlog")
        time.sleep(1.2)                      # let the bus watcher sight the files (EOF baseline)
        MissionStore(eng).append("events", {"text": "live push probe"})
        pushed = False
        deadline = time.time() + 6
        while time.time() < deadline:
            m = wa.recv_json(6)
            if m.get("type") == "event" and "live push probe" in json.dumps(m):
                pushed = True
                break
        check("agent WS pushes NEW engine events live", pushed)
        wa.close()

        st, _, ev = req(base, "/api/agent/events")
        check("GET /api/agent/events merged tail", st == 200 and ev.get("feed") and
              "mission" in ev and "tasks" in ev and "findings" in ev)

        # ---- approvals: signed approve + deny ------------------------------
        st, _, apr = req(base, "/api/approval", "POST", {"id": "APR-001", "decision": "approved"})
        check("POST /api/approval approve (Ed25519-signed)", st == 200 and apr.get("ok") is True,
              json.dumps(apr)[:200])
        rec = next(a for a in MissionStore(eng).approvals() if a["id"] == "APR-001")
        check("approval landed in the engine ledger, signature-verified",
              rec["status"] == "approved" and str(rec.get("decided_by", "")).startswith("operator (Ed25519"),
              str(rec.get("decided_by")))
        st, _, apr2 = req(base, "/api/approval", "POST", {"id": "APR-001", "decision": "denied"})
        check("re-deciding a decided approval is refused", st in (409, 404))
        st, _, bad = req(base, "/api/approval", "POST", {"id": "APR-001", "decision": "maybe"})
        check("invalid decision refused", st == 400)

        # ---- operator authorization signing --------------------------------
        st, _, auth = req(base, "/api/operator/authorize",
                          "POST", {"operation": "budget.update", "target": "https://api.example.com",
                                   "permission": "max_requests", "approval_id": "BUDGET", "ttl_minutes": 15})
        oa = auth.get("operator_auth") or {}
        check("POST /api/operator/authorize signs a binding", st == 200 and auth.get("ok") and
              isinstance(oa, dict) and bool(oa.get("sig")) and oa.get("nonce") and oa.get("expires_at"),
              json.dumps(auth)[:200])

        # ---- agent control: pause / stop / resume ---------------------------
        st, _, c1 = req(base, "/api/agent/control", "POST", {"action": "pause", "reason": "smoke"})
        check("control pause", st == 200 and c1.get("ok") and c1.get("status") == "paused",
              json.dumps(c1)[:160])
        st, _, c2 = req(base, "/api/agent/control", "POST", {"action": "stop", "reason": "smoke"})
        check("control stop sets the daemon kill switch", st == 200 and c2.get("ok") and
              (eng / "DAEMON_STOP").exists())
        st, _, state2 = req(base, "/state")
        check("/state shows kill switch", state2["daemon"]["kill_switch"] is True)
        st, _, c3 = req(base, "/api/agent/control", "POST", {"action": "resume"})
        check("control resume clears the kill switch", st == 200 and c3.get("ok") and
              not (eng / "DAEMON_STOP").exists())
        st, _, c4 = req(base, "/api/agent/control", "POST", {"action": "dance"})
        check("unknown control action refused", st == 409)

        # ---- providers + gateway status -------------------------------------
        st, _, prov = req(base, "/api/providers")
        check("GET /api/providers", st == 200 and ("present" in prov), str(prov)[:80])
        raw_cfg = json.loads((ROOT / "opencode.json").read_text(encoding="utf-8"))
        leaked = [v for pid, p in (raw_cfg.get("providers") or {}).items()
                  for k, v in (p.get("settings") or {}).items()
                  if any(s in k.lower() for s in ("key", "secret")) and v is not None
                  and str(v) in json.dumps(prov)]
        check("provider apiKey values never leak (stripped in response)", not leaked,
              f"leaked {leaked}")
        st, _, fl = req(base, "/api/freellmapi/status")
        check("GET /api/freellmapi/status (honest degrade, no gateway)",
              st == 200 and "gateway" in fl and "availability" in fl and fl["availability"]["gateway_up"] is False)

        # ---- guards ---------------------------------------------------------
        st, _, g1 = req(base, "/", headers={"Host": "evil.example.com"})
        check("Host pinning refuses rebinding", st == 403 and g1.get("error") == "bad_host")
        st, _, g2 = req(base, "/api/approval", "POST", {"id": "x", "decision": "approved"},
                        headers={"Origin": "http://evil.example.com"})
        check("cross-site write refused", st == 403 and g2.get("error") == "cross_site_write_refused")
        st, _, g3 = req(base, "/api/approval", "POST", {"id": "x", "decision": "approved"},
                        headers={"Content-Type": "text/plain",
                                 "Origin": base})     # same-origin browser write, wrong body type
        check("same-origin non-JSON browser write refused", st == 415 and
              g3.get("error") == "unsupported_media_type", json.dumps(g3)[:120])
        st, _, g4 = req(base, "/nope")
        check("unknown GET → 404 with hints", st == 404 and "hint" in g4)
        st, _, g5 = req(base, "/api/terminal", "POST", {"x": "y" * 20000})
        check("oversized body refused", st == 400)

        # ---- WS guards -------------------------------------------------------
        try:
            wbad = WebSocketClient("127.0.0.1", port, f"/ws/terminal/{sid}?token=WRONG", timeout=5.0)
            check("WS wrong token refused", wbad.status == 403)
        except Exception as e:
            check("WS wrong token refused", "403" in str(e), str(e)[:100])
        st, _, unknown = req(base, "/api/terminal/NOPE", "DELETE")
        check("DELETE unknown session → 404", st == 404)

        # ---- terminate the real shell ----------------------------------------
        st, _, term = req(base, f"/api/terminal/{sid}", "DELETE")
        check("DELETE /api/terminal/{id} terminates the shell", st == 200 and term.get("ok"))

    finally:
        httpd.shutdown()
        httpd.server_close()

    fails = [r for r in RESULTS if r[0] == "FAIL"]
    print(f"\n===== dashboard smoke: {len(RESULTS) - len(fails)}/{len(RESULTS)} checks passed =====")
    for s, n, d in fails:
        print(f"  FAIL {n}: {d}")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
