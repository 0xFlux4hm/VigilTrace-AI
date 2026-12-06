#!/usr/bin/env python3
"""Agent runner tests — the headless LLM agent behind daemon cycles.

The LLM transport is always faked here (deterministic scripted turns); the
real-LLM path is exercised in live demos, not CI.
"""
import json
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from aobh.daemon import daemon as daemon_mod  # noqa: E402
from aobh.daemon.agent_runner import (OpenAICompatTransport, TransportError,
                                      ZaiCliTransport, extract_json,
                                      run_agent_cycle, runner_from_env)
from aobh.tools.registry import reset


@pytest.fixture()
def eng(tmp_path):
    eng = tmp_path / "eng"
    eng.mkdir()
    os.environ["ATAP_ENGAGEMENT_DIR"] = str(eng)
    reset()
    yield eng
    os.environ.pop("ATAP_ENGAGEMENT_DIR", None)
    reset()


class ScriptedTransport:
    """Plays a fixed sequence of agent replies (JSON strings)."""

    def __init__(self, replies, fail_at=None):
        self.replies = list(replies)
        self.messages_seen = []
        self.fail_at = fail_at

    def chat(self, messages):
        self.messages_seen.append([dict(m) for m in messages])
        if self.fail_at is not None and len(self.messages_seen) == self.fail_at:
            raise TransportError("transport down")
        return self.replies.pop(0)


def test_extract_json_tolerant():
    assert extract_json('noise {"tool": "a"} trailing')["tool"] == "a"
    assert extract_json('{"tool": "b", "arguments": {"x": "has \\" quote } brace"}}')
    assert extract_json("no json") is None
    assert extract_json('{"done": true, "summary": "s"}')["done"] is True
    assert extract_json("prefix {\"a\": {\"b\": [1,2,{\"c\": 3}]}} suffix")["a"]["b"][2]["c"] == 3


def test_agent_cycle_tool_then_done(eng):
    seq = [json.dumps({"tool": "mission_status", "arguments": {"sections": ["queue"]}}),
           json.dumps({"done": True, "summary": "checked status, all healthy"})]
    t = ScriptedTransport(seq)
    res = run_agent_cycle("cycle prompt", 5, eng, transport=t, log_path=str(eng / "t.log"))
    assert res["ok"] is True and res["tool_calls"] == 1
    assert "healthy" in res["summary"]
    # the observation turn carries the real tool envelope
    obs = t.messages_seen[1][0]["content"]
    assert "mission" in obs or "result" in obs
    assert (eng / "t.log").exists()


def test_agent_cycle_unparseable_replies_end_the_cycle(eng):
    t = ScriptedTransport(["I am a helpful assistant!", "still not json",
                           "nope again", "nope 4"])
    res = run_agent_cycle("p", 5, eng, transport=t)
    assert res["ok"] is False and "non-JSON" in res["summary"]
    # one correction nudge per failure up to the retry cap
    nudged = [m for m in t.messages_seen[-1] if m["role"] == "user" and "Unparseable" in m["content"]]
    assert nudged


def test_agent_cycle_transport_failure_is_honest(eng):
    class AlwaysFail:
        def chat(self, messages):
            raise TransportError("transport down")
    res = run_agent_cycle("p", 5, eng, transport=AlwaysFail(), retry_sleep_s=(0, 0))
    assert res["ok"] is False and "aborted" in res["summary"]


def test_agent_cycle_env_restored(eng, tmp_path):
    os.environ["ATAP_ENGAGEMENT_DIR"] = str(tmp_path / "other")
    t = ScriptedTransport([json.dumps({"done": True, "summary": "done"})])
    res = run_agent_cycle("p", 5, eng, transport=t)
    assert res["ok"] is True
    assert os.environ["ATAP_ENGAGEMENT_DIR"] == str(tmp_path / "other")


def test_openai_transport_shape():
    seen = {}
    def post(url, payload):
        seen["url"], seen["payload"] = url, payload
        return {"choices": [{"message": {"content": "{\"done\": true, \"summary\": \"s\"}"}}]}
    t = OpenAICompatTransport(base="http://llm.test/v1", api_key="k", model="m", post=post)
    out = t.chat([{"role": "system", "content": "sys"}, {"role": "user", "content": "u"}])
    assert "done" in out
    assert seen["url"] == "http://llm.test/v1/chat/completions"
    assert seen["payload"]["model"] == "m" and seen["payload"]["messages"][0]["content"] == "sys"


def test_zai_transport_parses_envelope(tmp_path):
    def run(cmd):                        # emulate the CLI: write to --output
        out = Path(cmd[cmd.index("--output") + 1])
        out.write_text(json.dumps({"choices": [{"message": {"content": "{\"tool\": \"x\"}"}}]}))
    t = ZaiCliTransport(run=run)
    os.environ["AOBH_LLM_TMP"] = str(tmp_path)
    try:
        reply = t.chat([{"role": "system", "content": "s"}, {"role": "user", "content": "u"}])
    finally:
        os.environ.pop("AOBH_LLM_TMP", None)
    assert json.loads(reply)["tool"] == "x"
    sys_, user = ZaiCliTransport._flatten([{"role": "system", "content": "S"},
                                           {"role": "user", "content": "U1"},
                                           {"role": "assistant", "content": "A1"}])
    assert "S" in sys_ and "USER:" in user and "YOUR LAST REPLY:" in user


def test_runner_selection_matrix(eng, monkeypatch):
    monkeypatch.setenv("AOBH_LLM_TRANSPORT", "openai")   # no base URL → honest abort
    monkeypatch.setenv("AOBH_AGENT_RETRY_SLEEP", "0,0")  # no backoff in tests
    monkeypatch.setenv("AOBH_CYCLE_RUNNER", "agent")
    r = runner_from_env(eng, eng / "sessions")
    res = r("p", 1)
    assert res["ok"] is False and "aborted" in res["summary"]

    monkeypatch.setenv("AOBH_CYCLE_RUNNER", "bogus")
    res = runner_from_env(eng, eng / "sessions")("p", 1)
    assert res["ok"] is False and "not a runner" in res["summary"]

    monkeypatch.setenv("AOBH_CYCLE_RUNNER", "cmd:true")
    res = runner_from_env(eng, eng / "sessions")("p", 1)
    assert res["ok"] is True


def test_daemon_uses_env_runner_and_books_cycle(tmp_path, monkeypatch):
    """Full daemon integration: VigilDaemon with the env-selected agent runner."""
    eng = tmp_path / "eng"
    eng.mkdir()
    scope = eng / "scope.md"
    scope.write_text("# lab\n- target: http://127.0.0.1:1 (nothing there)\n")
    daemon_mod.add_target(eng, "http://127.0.0.1:1", authorization_reference="lab",
                          scope_file=str(scope))
    monkeypatch.setenv("AOBH_CYCLE_RUNNER", "agent")
    monkeypatch.setenv("AOBH_AGENT_RETRY_SLEEP", "0,0")
    monkeypatch.setenv("AOBH_LLM_TRANSPORT", "openai")   # no base → transport abort
    monkeypatch.delenv("AOBH_LLM_BASE_URL", raising=False)
    d = daemon_mod.VigilDaemon(eng, max_cycles=1, cycle_minutes=1)
    out = d.tick()
    assert out["ran"] is True and out["ok"] is False
    st = daemon_mod.load_state(eng)
    # tick mutates the QUEUE entry; st["campaigns"] is a JSON-parsed mirror copy
    entry = st["queue"][0]
    assert entry["cycles"] == 1 and entry["state"] == "failed"
    assert "aborted" in entry["last_result"]


def test_daemon_default_runner_is_opencode_when_env_unset(tmp_path, monkeypatch):
    eng = tmp_path / "eng"
    eng.mkdir()
    monkeypatch.delenv("AOBH_CYCLE_RUNNER", raising=False)
    d = daemon_mod.VigilDaemon(eng)
    # opencode not on PATH in CI → the default runner must still return an
    # honest failed result (never raise)
    res = d.runner("p", 1)
    assert res["ok"] is False
