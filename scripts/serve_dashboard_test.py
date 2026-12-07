#!/usr/bin/env python3
"""serve_dashboard_test.py — seed a fresh engagement and serve Mission Control
on a fixed port for the browser smoke test (kept running by the caller)."""
import shutil
import sys
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from aobh.dashboard.server import make_handler
from aobh.orchestrator.store import MissionStore

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8397
eng = (Path(sys.argv[2]) if len(sys.argv) > 2
       else ROOT / "scratch" / "dashboard_browser_eng")
if eng.exists() and len(sys.argv) <= 2:
    shutil.rmtree(eng)                     # demo mode reseeds; explicit dirs are live state
eng.mkdir(parents=True, exist_ok=True)

if len(sys.argv) <= 2:                     # demo seed only in default mode
    store = MissionStore(eng)
    store.init_mission("https://api.example.com", "browser smoke contract",
                       budgets={"max_requests": 600, "max_tool_calls": 500})
    store.bump("requests_sent", 137)
    store.bump("tool_calls", 21)
    store.add_task({"title": "Fuzz /api/v2/search", "status": "running", "tier": 2})
    store.add_finding({"title": "SQLi — /api/v2/search", "severity": "high", "status": "confirmed"})
    store.add_approval({"title": "Tier-2 task T-1: fuzz auth endpoint",
                        "detail": "browser-smoke approval — click Approve", "block_task_id": "T-1"})
    store.append("events", {"text": "browser smoke event"})
    store.append("notifications", {"level": "medium", "text": "browser smoke notification"})

handler = make_handler(eng, bridge_client=lambda: None)
httpd = ThreadingHTTPServer(("127.0.0.1", PORT), handler)
print(f"serving http://127.0.0.1:{PORT}/  engagement={eng}", flush=True)
threading.Thread(target=httpd.serve_forever, daemon=True).start()

try:
    while True:
        threading.Event().wait(3600)
except KeyboardInterrupt:
    httpd.shutdown()
