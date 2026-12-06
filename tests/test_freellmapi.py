#!/usr/bin/env python3
"""FreeLLMAPI integration tests.

Covers: provider configuration, alias mapping (modelID), missing key,
gateway unavailable, auth failure, successful /v1/models probe, the
dashboard status endpoint, key redaction, Z.ai preservation, and overall
OpenCode configuration validity (including per-agent model references).

The gateway is faked with a local stdlib HTTP server; nothing here touches a
real network beyond 127.0.0.1.
"""
import json
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from aobh.dashboard.freellm import (DEFAULT_BASE_URL, redact_auth_header, read_config,
                                    status)
from aobh.dashboard.server import make_handler

REPO = Path(__file__).resolve().parent.parent


# ----------------------------------------------------------------- fixtures --
class FakeGateway:
    """Minimal /v1/models stand-in that records the Authorization header."""

    def __init__(self, code=200, body=None):
        self.code = code
        self.body = body if body is not None else {"data": [
            {"id": "auto:smart"}, {"id": "auto:fast"},
            {"id": "gpt-5-mini"}, {"id": "deepseek-v4"}]}
        self.seen_auth = []
        self.port = None

    def start(self):
        gw = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                if self.path.rstrip("/").endswith("/models"):
                    gw.seen_auth.append(self.headers.get("Authorization", ""))
                    raw = json.dumps(gw.body).encode()
                    self.send_response(gw.code)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                else:
                    self.send_response(404)
                    self.end_headers()

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        return self

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()


@pytest.fixture()
def clean_env(monkeypatch, tmp_path):
    monkeypatch.delenv("FREELLMAPI_API_KEY", raising=False)
    monkeypatch.delenv("FREELLMAPI_BASE_URL", raising=False)
    monkeypatch.setattr("aobh.dashboard.freellm._state",
                        {"last_check_at": None, "last_success_at": None, "last_result": None})
    return tmp_path


@pytest.fixture()
def cfg_path():
    return REPO / "opencode.json"


# ------------------------------------------------- 1. provider configuration --
def test_provider_configuration(cfg_path):
    cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    prov = cfg["providers"]["freellmapi"]
    assert prov["name"] == "FreeLLMAPI Gateway"
    assert "FREELLMAPI_API_KEY" in prov["env"]
    assert prov["package"] == "@opencode/ai/providers/openai-compatible"
    assert prov["settings"]["baseURL"] == "{env:FREELLMAPI_BASE_URL}"
    assert prov["settings"]["apiKey"] == "{env:FREELLMAPI_API_KEY}"
    assert cfg["model"] == "freellmapi/auto-smart"


def test_default_base_url_matches_env_example():
    example = (REPO / ".env.example").read_text(encoding="utf-8")
    assert "FREELLMAPI_BASE_URL=http://127.0.0.1:3001/v1" in example
    assert "FREELLMAPI_API_KEY=" in example
    assert "FREELLMAPI_DEFAULT_MODEL=auto:smart" in example
    assert DEFAULT_BASE_URL == "http://127.0.0.1:3001/v1"


# ------------------------------------------------------ 2. alias mapping ----
def test_model_alias_mapping(cfg_path):
    cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    models = cfg["providers"]["freellmapi"]["models"]
    assert models["auto-smart"]["modelID"] == "auto:smart"
    assert models["auto-fast"]["modelID"] == "auto:fast"
    assert models["auto-reliable"]["modelID"] == "auto:reliable"
    for m in models.values():
        # conservative limits, explicitly declared tool support
        assert m["capabilities"]["tools"] is True
        assert 0 < m["limit"]["output"] <= 20000
        assert 0 < m["limit"]["context"] <= 200000


def test_read_config_exposes_aliases_and_zai(cfg_path):
    doc = read_config(cfg_path)
    assert doc["freellmapi"]["aliases"] == {"auto-smart": "auto:smart",
                                            "auto-fast": "auto:fast",
                                            "auto-reliable": "auto:reliable"}
    assert doc["zai"]["models"] == ["glm-4.6"]


# ------------------------------------------------------ 3. missing API key ---
def test_missing_api_key(clean_env, cfg_path):
    doc = status(clean_env, cfg_path=cfg_path,
                 probe={"reachable": True, "http_status": 200, "ok": True,
                        "error_kind": None, "error": None, "latency_ms": 1,
                        "models": {"count": 1, "auto_aliases": ["auto:smart"], "sample": []}})
    assert doc["auth"]["state"] == "missing_key"
    assert doc["auth"]["key_present"] is False
    assert doc["ok"] is True                     # gateway itself answered fine


# --------------------------------------------------- 4. gateway unavailable --
def test_gateway_unreachable(clean_env, cfg_path):
    # a port with nothing behind it: bind, close, then probe
    import socket
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    dead_port = s.getsockname()[1]
    s.close()
    monkey_base = f"http://127.0.0.1:{dead_port}/v1"
    doc = status(clean_env, cfg_path=cfg_path,
                 probe={"reachable": False, "http_status": None, "ok": False,
                        "error_kind": "gateway_unreachable", "error": "refused",
                        "latency_ms": 1, "models": None})
    assert doc["availability"]["gateway_up"] is False
    assert doc["availability"]["upstream_models_available"] is False
    assert doc["error"]["kind"] == "gateway_unreachable"
    # and the REAL probe path against the dead port classifies the same way
    import os
    os.environ["FREELLMAPI_BASE_URL"] = monkey_base
    doc2 = status(clean_env, cfg_path=cfg_path)
    assert doc2["availability"]["gateway_up"] is False
    assert doc2["auth"]["state"] == "missing_key"


# ---------------------------------------------------- 5. auth failure -------
def test_authentication_failure(clean_env, cfg_path, monkeypatch):
    gw = FakeGateway(code=401, body={"error": "bad unified key"}).start()
    try:
        monkeypatch.setenv("FREELLMAPI_BASE_URL", f"http://127.0.0.1:{gw.port}/v1")
        monkeypatch.setenv("FREELLMAPI_API_KEY", "freellmapi-wrong-key")
        doc = status(clean_env, cfg_path=cfg_path)
        assert doc["availability"]["gateway_up"] is True        # TCP/HTTP answered
        assert doc["availability"]["upstream_models_available"] is False
        assert doc["auth"]["state"] == "failed"
        assert doc["error"]["kind"] == "auth_failed"
        assert gw.seen_auth == ["Bearer freellmapi-wrong-key"]  # header WAS sent
    finally:
        gw.stop()


# ------------------------------------------- 6. successful /v1/models -------
def test_successful_models_probe(clean_env, cfg_path, monkeypatch):
    gw = FakeGateway().start()
    try:
        monkeypatch.setenv("FREELLMAPI_BASE_URL", f"http://127.0.0.1:{gw.port}/v1")
        monkeypatch.setenv("FREELLMAPI_API_KEY", "freellmapi-good-key")
        doc = status(clean_env, cfg_path=cfg_path)
        assert doc["ok"] is True
        assert doc["availability"]["gateway_up"] is True
        assert doc["availability"]["upstream_models_available"] is True
        assert doc["models"]["count"] == 4
        assert doc["models"]["auto_aliases"] == ["auto:fast", "auto:smart"]
        assert doc["checks"]["last_success_at"]
        assert doc["auth"]["state"] == "ok"
    finally:
        gw.stop()


def test_bad_response_shape_is_classified(clean_env, cfg_path, monkeypatch):
    gw = FakeGateway(code=200, body={"not_openai": True}).start()
    try:
        monkeypatch.setenv("FREELLMAPI_BASE_URL", f"http://127.0.0.1:{gw.port}/v1")
        monkeypatch.setenv("FREELLMAPI_API_KEY", "freellmapi-k")
        doc = status(clean_env, cfg_path=cfg_path)
        assert doc["ok"] is False
        assert doc["error"]["kind"] == "bad_response"
    finally:
        gw.stop()


# ---------------------------------------- 7. dashboard status endpoint ------
def test_dashboard_status_endpoint(tmp_path, monkeypatch, cfg_path):
    gw = FakeGateway().start()
    try:
        monkeypatch.setenv("FREELLMAPI_BASE_URL", f"http://127.0.0.1:{gw.port}/v1")
        monkeypatch.setenv("FREELLMAPI_API_KEY", "freellmapi-endpoint-test")
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(tmp_path, bridge_client=lambda: None))
        port = httpd.server_address[1]
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/freellmapi/status",
                                        timeout=10) as resp:
                assert resp.status == 200
                doc = json.loads(resp.read().decode())
            assert doc["gateway"]["url"].startswith(f"http://127.0.0.1:{gw.port}")
            assert doc["active_model"] == "freellmapi/auto-smart"
            assert doc["zai"]["configured"] is True
            assert "freellmapi-endpoint-test" not in json.dumps(doc)   # redaction law
        finally:
            httpd.shutdown()
            httpd.server_close()
    finally:
        gw.stop()


def test_status_endpoint_listed_in_404_hint(tmp_path):
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(tmp_path, bridge_client=lambda: None))
    port = httpd.server_address[1]
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/nope", timeout=10):
                pass
        except urllib.error.HTTPError as e:
            body = e.read().decode()
            assert "/api/freellmapi/status" in body
    finally:
        httpd.shutdown()
        httpd.server_close()


# --------------------------------------------------- 8. key redaction -------
def test_redact_auth_header():
    assert redact_auth_header("Bearer freellmapi-super-secret") == "Bearer «redacted»"
    assert redact_auth_header("freellmapi-bare") == "Bearer «redacted»"
    assert redact_auth_header("") == ""
    assert redact_auth_header(None) == ""


def test_key_never_appears_in_any_status_doc(clean_env, cfg_path, monkeypatch):
    monkeypatch.setenv("FREELLMAPI_API_KEY", "freellmapi-leak-check-9876")
    for probe in (
        {"reachable": True, "http_status": 200, "ok": True, "error_kind": None,
         "error": None, "latency_ms": 2, "models": {"count": 1, "auto_aliases": [], "sample": []}},
        {"reachable": False, "http_status": None, "ok": False,
         "error_kind": "gateway_unreachable", "error": "no route", "latency_ms": 2, "models": None},
        {"reachable": True, "http_status": 503, "ok": False,
         "error_kind": "http_error", "error": "HTTP 503", "latency_ms": 2, "models": None},
    ):
        doc = status(clean_env, cfg_path=cfg_path, probe=probe)
        assert "freellmapi-leak-check-9876" not in json.dumps(doc)


# --------------------------------------------- 9. Z.ai preservation ---------
def test_zai_configuration_preserved(cfg_path):
    cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    zai = cfg["providers"]["zai"]
    assert zai["name"] == "Z.ai GLM"
    assert zai["env"] == ["ZAI_API_KEY"]
    assert zai["settings"]["baseURL"] == "https://api.z.ai/api/paas/v4"
    assert zai["settings"]["apiKey"] == "{env:ZAI_API_KEY}"
    assert zai["models"]["glm-4.6"]["limit"] == {"context": 200000, "output": 32000}
    # still selectable: the provider is present and the doc exposes it
    doc = read_config(cfg_path)
    assert doc["zai"]["name"] == "Z.ai GLM"


# ------------------------------------- 10. OpenCode configuration validity --
def _frontmatter(path: Path) -> dict:
    text = path.read_text(encoding="utf-8")
    if not text.startswith("---"):
        return {}
    out = {}
    for line in text.split("---", 1)[1].split("---")[0].splitlines():
        if ":" in line and not line.startswith(" "):
            k, _, v = line.partition(":")
            out[k.strip()] = v.strip()
    return out


def test_opencode_config_validity(cfg_path):
    cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    assert cfg["$schema"] == "https://opencode.ai/config.json"
    assert set(cfg["providers"]) == {"zai", "freellmapi"}
    assert cfg["mcp"]["servers"]["aobh"]["enabled"] is True      # tool surface intact
    assert cfg["instructions"] == ["AGENTS.md"]                  # mission law intact
    # every model reference (primary + per-agent) resolves to a configured model
    refs = [cfg["model"]]
    for agent in (REPO / ".opencode" / "agents").glob("*.md"):
        fm = _frontmatter(agent)
        if "model" in fm:
            refs.append(fm["model"])
    for ref in refs:
        provider, _, model = ref.partition("/")
        assert provider in cfg["providers"], f"unknown provider in {ref}"
        assert model in cfg["providers"][provider]["models"], f"unknown model in {ref}"


def test_agent_model_routing():
    routing = {}
    for agent in (REPO / ".opencode" / "agents").glob("*.md"):
        routing[agent.name] = _frontmatter(agent).get("model")
    # subagents pinned to gateway aliases; orchestrator inherits the primary model
    assert routing["recon-triage.md"] == "freellmapi/auto-fast"
    assert routing["diff-analyst.md"] == "freellmapi/auto-fast"
    assert routing["validator.md"] == "freellmapi/auto-smart"
    assert "model" not in _frontmatter(REPO / ".opencode" / "agents" / "orchestrator.md")


def test_env_file_remains_gitignored():
    ignored = (REPO / ".gitignore").read_text(encoding="utf-8")
    assert ".env" in ignored.split()
