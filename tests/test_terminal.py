#!/usr/bin/env python3
"""Terminal + Agent Console tests.

POSIX sessions are exercised for real (/bin/sh over a real pty); every
Windows-specific path (pywinpty, shell detection on win32) is mocked, per the
"CI cannot run Windows" constraint. The RFC 6455 implementation is tested both
at the frame level and end-to-end through the real HTTP server (handshake,
auth denial, output streaming, input, resize, disconnect).
"""
import json
import socket
import threading
import time
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

from aobh.dashboard.server import make_handler
from aobh.orchestrator.store import MissionStore
from aobh.terminal import security as sec
from aobh.terminal.manager import TerminalError, TerminalManager
from aobh.terminal.session import TerminalSession
from aobh.terminal.shell_detection import default_shell_id, detect_shells
from aobh.terminal.websocket import (ConnectionClosed, WebSocketClient,
                                     WebSocketConnection, accept_key)

TOKEN = "test-token-0123456789"
SH = {"id": "sh", "name": "sh", "command": "/bin/sh", "args": [], "kind": "posix"}


def _wait_for(session, needle: str, timeout_s: float = 8.0) -> bool:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        if needle in session.replay():
            return True
        time.sleep(0.1)
    return False


# ---------------------------------------------------------------- detection --
def test_shell_detection_posix_finds_a_real_shell():
    shells = detect_shells()
    assert shells, "POSIX detection must find at least one shell"
    assert default_shell_id(shells) in shells
    for sid, info in shells.items():
        assert info["command"] and Path(info["command"]).exists()


def test_shell_detection_windows(monkeypatch):
    paths = {"powershell.exe": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
             "pwsh.exe": r"C:\Program Files\PowerShell\7\pwsh.exe",
             "wsl.exe": r"C:\Windows\System32\wsl.exe",
             "cmd.exe": r"C:\Windows\System32\cmd.exe"}
    monkeypatch.setattr("aobh.terminal.shell_detection._wsl_distro_hint", lambda: True)
    shells = detect_shells(platform="win32", which=lambda n: paths.get(n),
                           environ={"LOCALAPPDATA": r"C:\Users\x\AppData\Local"})
    assert set(shells) == {"powershell", "pwsh", "wsl", "cmd"}
    assert shells["powershell"]["kind"] == "powershell"
    assert shells["wsl"]["kind"] == "wsl"
    assert default_shell_id(shells) == "pwsh"           # PowerShell 7 preferred


def test_shell_detection_wsl_requires_distro_hint(monkeypatch):
    paths = {"wsl.exe": r"C:\Windows\System32\wsl.exe",
             "powershell.exe": r"C:\Windows\powershell.exe"}
    monkeypatch.setattr("aobh.terminal.shell_detection._wsl_distro_hint", lambda: False)
    shells = detect_shells(platform="win32", which=lambda n: paths.get(n), environ={})
    assert "wsl" not in shells and "powershell" in shells


# ------------------------------------------------------------------ security --
def test_origin_validation():
    assert sec.origin_allowed("", "127.0.0.1:8391")          # non-browser client
    assert sec.origin_allowed("http://127.0.0.1:8391", "127.0.0.1:8391")
    assert sec.origin_allowed("http://localhost:8391", "localhost:8391")
    assert not sec.origin_allowed("http://evil.example:8391", "127.0.0.1:8391")
    assert not sec.origin_allowed("http://127.0.0.1:9999", "127.0.0.1:8391")  # port differs
    assert not sec.origin_allowed("not-a-url", "127.0.0.1:8391")


def test_child_env_strips_secrets_keeps_shell_vars():
    import os
    env = dict(os.environ)
    env["BURP_BRIDGE_TOKEN"] = "supersecret123"
    env["AWS_SECRET_ACCESS_KEY"] = "s3cret"
    env["MY_API_KEY"] = "key123456"
    env["TERM"] = "xterm-256color"
    out = sec.child_env() if False else None   # child_env reads real os.environ
    monkey = pytest.MonkeyPatch()
    for k, v in env.items():
        monkey.setenv(k, v)
    out = sec.child_env()
    monkey.undo()
    assert "BURP_BRIDGE_TOKEN" not in out and "AWS_SECRET_ACCESS_KEY" not in out
    assert "MY_API_KEY" not in out
    assert out.get("PATH") and out.get("TERM")
    assert out["AOBH_TERMINAL"] == "1"


def test_redaction_masks_known_values_and_patterns():
    out = sec.redact("token=abcdef1234567890 and Bearer eyJhbGciOiJIUzI1Npp9x",
                     known_values=["supersecret123"])
    assert "supersecret123" not in out
    assert "abcdef1234567890" not in out and "eyJhbGciOiJIUzI1Npp9x" not in out
    assert "token=" in out and "Bearer" in out
    assert "«redacted»" in out


def test_tokens_unique_and_loopback_check():
    assert sec.new_token() != sec.new_token()
    assert sec.is_loopback("127.0.0.1") and sec.is_loopback("127.9.9.9")
    assert sec.is_loopback("::1") and sec.is_loopback("localhost")
    assert not sec.is_loopback("192.168.1.10") and not sec.is_loopback("")
    assert sec.validate_cwd("/nonexistent-xyz", "/fallback") == "/fallback"


# ------------------------------------------------------------------ protocol --
def test_accept_key_rfc6455_vector():
    assert accept_key("dGhlIHNhbXBsZSBub25jZQ==") == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="


def test_frame_roundtrip_masked_and_large():
    import io
    class FakeSock:
        def __init__(self, data): self._io = io.BytesIO(data)
        def makefile(self, *_): return self._io
        def sendall(self, b): self.sent = b
    # build a masked client text frame (as a browser would send)
    payload = "echo hi".encode()
    mask = b"\x01\x02\x03\x04"
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    frame = bytes([0x81, 0x80 | len(payload)]) + mask + masked
    conn = WebSocketConnection(FakeSock(frame))
    op, got = conn.recv()
    assert op == 0x1 and got == payload
    # 16-bit length path
    big = b"x" * 300
    mask2 = b"\x00" * 4
    frame2 = bytes([0x81, 0x80 | 126]) + (300).to_bytes(2, "big") + mask2 + big
    conn2 = WebSocketConnection(FakeSock(frame2))
    op2, got2 = conn2.recv()
    assert op2 == 0x1 and got2 == big
    # fragmentation: text start (FIN=0) + final continuation (FIN=1)
    frame3 = bytes([0x01, 0x02]) + b"AB" + bytes([0x80, 0x02]) + b"CD"
    conn3 = WebSocketConnection(FakeSock(frame3))
    assert conn3.recv()[1] == b"ABCD"


# ------------------------------------------------------------------ sessions --
def test_session_exec_output_and_termination():
    s = TerminalSession("t1", SH, "/tmp")
    try:
        assert s.alive and s.mode == "pty"
        s.write("echo AOBH_EXEC_OK\n")
        assert _wait_for(s, "AOBH_EXEC_OK"), "command output must stream into the buffer"
        s.terminate()
        assert not s.alive
        assert s.exit_code is not None
    finally:
        s.terminate()


def test_session_interactive_input_via_cat():
    s = TerminalSession("t2", SH, "/tmp")
    try:
        time.sleep(0.3)
        s.write("cat\n")                       # interactive echo program
        time.sleep(0.4)
        s.write("AOBH_INTERACTIVE_42\n")
        assert _wait_for(s, "AOBH_INTERACTIVE_42")
    finally:
        s.terminate()


def test_session_cwd_persistence_and_isolation():
    a = TerminalSession("a", SH, "/tmp")
    b = TerminalSession("b", SH, "/")
    try:
        a.write("cd /usr\npwd\n")
        b.write("pwd\n")
        assert _wait_for(a, "/usr")
        assert _wait_for(b, "/\r\n")               # pty output is CRLF
        # isolation: b never sees /usr as its cwd
        b.write("pwd\n")
        time.sleep(0.5)
        assert "/usr\n" not in b.replay()
        assert a.cwd_now() == "/usr"
    finally:
        a.terminate(); b.terminate()


def test_session_resize_and_replay_buffer():
    s = TerminalSession("t3", SH, "/tmp", cols=110, rows=28)
    try:
        s.write("echo REPLAY_MARKER\n")
        assert _wait_for(s, "REPLAY_MARKER")
        s.resize(80, 24)                       # must not raise on a live pty
        assert s.cols == 80 and s.rows == 24
        assert "REPLAY_MARKER" in s.replay()   # new subscribers get history
    finally:
        s.terminate()


# ------------------------------------------------------------------- manager --
def test_manager_caps_unknown_shell_and_reaper(tmp_path):
    m = TerminalManager(default_cwd=str(tmp_path), max_sessions=2, idle_timeout_s=60)
    m.create("sh", cwd=str(tmp_path), shells={"sh": SH})
    m.create("sh", cwd=str(tmp_path), shells={"sh": SH})
    with pytest.raises(TerminalError):
        m.create("sh", cwd=str(tmp_path), shells={"sh": SH})
    with pytest.raises(TerminalError):
        m.create("nope", cwd=str(tmp_path), shells={"sh": SH})
    with pytest.raises(TerminalError):
        m.create("sh", cwd="/nonexistent-dir-xyz")   # bad cwd → refused (fallback also bad)
    for meta in m.list():
        m.terminate(meta["id"])
    assert m.list() == []


def test_manager_reaps_idle_sessions(tmp_path):
    m = TerminalManager(default_cwd=str(tmp_path), idle_timeout_s=0)
    m.create("sh", cwd=str(tmp_path), shells={"sh": SH})
    time.sleep(0.4)
    reaped = m.reap_once()
    assert reaped, "idle-timeout reaper must terminate idle sessions"
    assert m.list() == []


# -------------------------------------------------- HTTP/WS end-to-end server --
@pytest.fixture()
def server(tmp_path):
    MissionStore(tmp_path).init_mission("https://api.example.com", "ref-1")
    mgr = TerminalManager(default_cwd=str(tmp_path), max_sessions=4, idle_timeout_s=3600)
    handler = make_handler(tmp_path, token=TOKEN, manager=mgr)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    th = threading.Thread(target=httpd.serve_forever, daemon=True)
    th.start()
    yield {"base": f"http://127.0.0.1:{httpd.server_address[1]}",
           "host": "127.0.0.1", "port": httpd.server_address[1], "mgr": mgr,
           "eng": tmp_path}
    mgr.shutdown()
    httpd.shutdown(); httpd.server_close()


def _get(base, path):
    with urllib.request.urlopen(base + path, timeout=10) as r:
        return r.status, json.load(r)


def test_rest_surface(server):
    base = server["base"]
    status, shells = _get(base, "/api/shells")
    assert status == 200 and shells["shells"] and shells["default"] in shells["shells"]
    status, terms = _get(base, "/api/terminal")
    assert status == 200 and terms["sessions"] == []
    status, ev = _get(base, "/api/agent/events?tail=50")
    assert status == 200 and ev["feed"] == [] and ev["mission"]["present"]


def test_terminal_create_stream_input_and_delete(server):
    base = server["base"]
    req = urllib.request.Request(base + "/api/terminal", method="POST",
                                 data=json.dumps({"shell_id": "sh", "cwd": "/tmp",
                                                  "cols": 100, "rows": 30}).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as r:
        body = json.load(r)
    assert body["ok"] and body["session"]["mode"] == "pty"
    sid = body["session"]["id"]

    client = WebSocketClient(server["host"], server["port"],
                             f"/ws/terminal/{sid}?token={TOKEN}")
    assert client.upgraded
    hello = client.recv_json(timeout=10)
    assert hello["type"] == "hello" and hello["session"]["id"] == sid
    replay = client.recv_json(timeout=10)
    assert replay["type"] == "replay"

    client.send_json({"type": "input", "data": "echo WS_STREAM_OK\n"})
    got = _recv_until(client, "WS_STREAM_OK", timeout_s=10)
    assert got, "terminal output must stream over the WebSocket"

    client.send_json({"type": "resize", "cols": 90, "rows": 26})
    client.send_json({"type": "input", "data": "echo AFTER_RESIZE=$PWD\n"})
    got = _recv_until(client, "AFTER_RESIZE", timeout_s=10)
    assert got

    # disconnecting keeps the shell alive (reconnectable)
    client.close()
    time.sleep(0.6)
    terms = _get(base, "/api/terminal")[1]["sessions"]
    assert [s for s in terms if s["id"] == sid][0]["alive"]

    req = urllib.request.Request(base + f"/api/terminal/{sid}", method="DELETE")
    with urllib.request.urlopen(req, timeout=10) as r:
        assert json.load(r)["ok"]
    assert _get(base, "/api/terminal")[1]["sessions"] == []


def _recv_until(client: WebSocketClient, needle: str, timeout_s: float) -> str:
    deadline = time.time() + timeout_s
    acc = ""
    while time.time() < deadline:
        try:
            m = client.recv_json(timeout=1.0)
        except socket.timeout:
            continue
        except ConnectionClosed:
            break
        acc += str(m.get("data", ""))
        if needle in acc:
            return acc
    return ""


def test_ws_unauthorized_and_bad_origin(server):
    host, port = server["host"], server["port"]
    # no token → 403 before any upgrade
    c1 = WebSocketClient(host, port, "/ws/agent")
    assert c1.status == 403 and not c1.upgraded
    c1.close()
    # wrong token
    c2 = WebSocketClient(host, port, f"/ws/agent?token=wrong-token")
    assert c2.status == 403 and not c2.upgraded
    c2.close()
    # cross-origin page (drive-by WebSocket) → 403 even with the token: raw socket,
    # full handshake with an Origin from another site
    raw = socket.create_connection((host, port), timeout=5)
    raw.sendall(b"GET /ws/agent?token=" + TOKEN.encode() + b" HTTP/1.1\r\n"
                b"Host: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                b"Sec-WebSocket-Version: 13\r\nOrigin: http://evil.example\r\n\r\n")
    data = raw.recv(4096)
    assert b"403" in data.split(b"\r\n", 1)[0]
    raw.close()


def test_ws_unknown_session(server):
    c = WebSocketClient(server["host"], server["port"], f"/ws/terminal/t-nope?token={TOKEN}")
    assert c.status == 404 and not c.upgraded
    c.close()


def test_agent_console_events_and_control(server):
    base, eng = server["base"], server["eng"]
    store = MissionStore(eng)
    store.append("events", {"text": "console test event"})
    store.append("notifications", {"level": "warn", "subject": "needs ack"})
    status, ev = _get(base, "/api/agent/events?tail=50")
    kinds = [item["kind"] for item in ev["feed"]]
    assert "events" in kinds and "notifications" in kinds
    assert ev["mission"]["present"] and ev["mission"]["status"] == "active"

    def post(path, obj):
        req = urllib.request.Request(base + path, method="POST",
                                     data=json.dumps(obj).encode(),
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=15) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:        # 4xx bodies carry {"ok": false, ...}
            return json.loads(e.read().decode("utf-8"))

    res = post("/api/agent/control", {"action": "pause", "reason": "night"})
    assert res["ok"] and res["status"] == "paused"
    assert json.loads((eng / "mission.json").read_text())["status"] == "paused"
    res = post("/api/agent/control", {"action": "stop"})
    assert res["ok"] and (eng / "DAEMON_STOP").exists()
    res = post("/api/agent/control", {"action": "resume"})
    assert res["ok"] and res["status"] == "active"
    assert not (eng / "DAEMON_STOP").exists()          # resume clears the kill switch
    bad = post("/api/agent/control", {"action": "explode"})
    assert bad["ok"] is False and bad["error"] and "pause | resume | stop" in bad["hint"]


def test_agent_ws_pushes_new_events(server):
    client = WebSocketClient(server["host"], server["port"], f"/ws/agent?token={TOKEN}")
    assert client.upgraded
    # backlog first, then a live push
    for _ in range(10):
        try:
            m = client.recv_json(timeout=1.0)
            if m.get("type") == "backlog":
                break
        except socket.timeout:
            break
    MissionStore(server["eng"]).append("events", {"text": "WS_PUSH_MARKER_9"})
    deadline = time.time() + 10
    pushed = False
    while time.time() < deadline and not pushed:
        try:
            m = client.recv_json(timeout=1.0)
        except socket.timeout:
            continue
        rec = (m.get("record") or {}).get("record", {})
        if m.get("type") == "event" and "WS_PUSH_MARKER_9" in str(rec.get("text", "")):
            pushed = True
    assert pushed, "new engine events must push to /ws/agent subscribers"
    client.close()
