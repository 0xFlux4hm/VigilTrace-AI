"""agent_runner.py — the headless LLM agent behind VigilTrace daemon cycles.

The daemon composes a cycle prompt (target, hit-list, matrix gaps, open
hypotheses) and hands it to a runner. The production runner was hard-wired to
one CLI (`opencode run`). This module makes the agent itself a first-class,
self-contained part of the repo: a tool-calling ReAct loop over the 72-tool
surface, speaking to any chat-completion provider.

Protocol (per turn):
    model replies with ONE JSON object:
      {"tool": "<tool name>", "arguments": {...}}   → dispatch via registry
      {"done": true, "summary": "..."}              → cycle finished
    observation (tool envelope JSON, truncated) goes back as the next user turn.

Transports (``AOBH_LLM_TRANSPORT`` / ``--transport``):
    openai  any OpenAI-compatible /chat/completions endpoint (base URL, API key
            and model from AOBH_LLM_BASE_URL / AOBH_LLM_API_KEY / AOBH_LLM_MODEL;
            the opencode.json zai provider is a straight fit)
    zai     the local `z-ai chat` CLI (writes a chat.completion-shaped JSON)
    auto    OpenAI when AOBH_LLM_BASE_URL+key are set, else the z-ai CLI

Guards (unattended law, mirrors the daemon's):
    * hard turn cap and wall-clock budget (cycle minutes minus safety margin);
    * tool-call cap; every dispatch goes through registry.dispatch which never
      raises and returns honest error envelopes;
    * the transcript log records ACTIONS and tool envelopes only — no model
      chain-of-thought is written to disk;
    * engagement-scoped dispatch: ATAP_ENGAGEMENT_DIR points at the daemon's
      engagement dir for the duration of the cycle, then is restored.

Runner selection lives in the daemon: ``AOBH_CYCLE_RUNNER`` env —
    unset/``opencode``  production default (opencode run)
    ``agent``/``zai``/``openai``  this module (transport as named or auto)
    ``cmd:<template>``  any headless CLI; {prompt} placeholder or prompt on stdin
"""
from __future__ import annotations

import json
import os
import shlex
import subprocess
import sys
import time
from pathlib import Path
from typing import Callable

from aobh.core.redact import redact_text, sanitize_for_llm
from aobh.tools.registry import dispatch, manifest, reset

TURN_CAP = 14
TOOL_CALL_CAP = 40
OBSERVATION_CAP = 2000          # chars of tool envelope fed back per turn
SUMMARY_CAP = 1500
MARGIN_S = 45                   # keep this much of the time budget in reserve
MAX_PARSE_RETRIES = 2


class TransportError(Exception):
    pass


# ---------------------------------------------------------------- transports --
class OpenAICompatTransport:
    """POST {base}/chat/completions with a messages array (stdlib only)."""

    name = "openai"

    def __init__(self, base: str | None = None, api_key: str | None = None,
                 model: str | None = None, post: Callable | None = None):
        self.base = (base or os.environ.get("AOBH_LLM_BASE_URL", "")).rstrip("/")
        self.api_key = api_key or os.environ.get("AOBH_LLM_API_KEY", "")
        self.model = model or os.environ.get("AOBH_LLM_MODEL", "glm-4.6")
        self._post = post                       # injectable for tests
        self.last_usage: dict | None = None     # provider-reported usage, if any

    def chat(self, messages: list[dict]) -> str:
        if not self.base and self._post is None:
            raise TransportError("AOBH_LLM_BASE_URL not set for the openai transport")
        payload = {"model": self.model, "messages": messages, "temperature": 0.2}
        body = json.dumps(payload).encode()
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = "Bearer " + self.api_key
        env = None
        try:
            if self._post is not None:              # test path
                env = self._post(f"{self.base}/chat/completions", payload)
            else:
                import urllib.request
                req = urllib.request.Request(f"{self.base}/chat/completions",
                                             data=body, headers=headers, method="POST")
                with urllib.request.urlopen(req, timeout=120) as resp:
                    env = json.loads(resp.read().decode())
        except Exception as e:
            # Stage 6: EVERY provider failure is a TransportError — an HTTP 429,
            # a refused socket or a timeout must never kill the daemon process
            # (classification/cooldown happens in the ProviderManager). The HTTP
            # status travels on .code so rate-limit vs auth stays distinguishable.
            te = TransportError(f"openai transport failure: {type(e).__name__}: {e}")
            te.code = getattr(e, "code", None)
            raise te from e
        try:
            self.last_usage = env.get("usage") if isinstance(env, dict) else None
            return str(env["choices"][0]["message"]["content"] or "")
        except (KeyError, IndexError, TypeError) as e:
            raise TransportError(f"malformed chat.completion response: {e}") from e


class ZaiCliTransport:
    """Local `z-ai chat` CLI. Single-shot: the transcript is flattened into the
    user turn; --output writes a chat.completion-shaped JSON we parse."""

    name = "zai"

    def __init__(self, cli: str = "z-ai", run: Callable | None = None):
        self.cli = cli
        self._run = run                         # injectable for tests

    @staticmethod
    def _flatten(messages: list[dict]) -> tuple[str, str]:
        system = "\n".join(m["content"] for m in messages if m["role"] == "system")
        parts = []
        for m in messages:
            if m["role"] == "user":
                parts.append("USER:\n" + m["content"])
            elif m["role"] == "assistant":
                parts.append("YOUR LAST REPLY:\n" + m["content"])
        return system, "\n\n".join(parts) + "\n\nReply now with ONE JSON object."

    def chat(self, messages: list[dict]) -> str:
        if self._run is None:
            import shutil
            if not shutil.which(self.cli):
                raise TransportError(f"{self.cli} executable not found on PATH")
        system, user = self._flatten(messages)
        out = Path(os.environ.get("AOBH_LLM_TMP", "/tmp")) / f"zai-{time.time_ns()}.json"
        try:
            out.chmod(0o600)                    # provider responses can quote target data — no world-readable spill
        except OSError:
            pass
        cmd = [self.cli, "chat", "-p", user, "-s", system, "--output", str(out)]
        last_err = ""
        for attempt in (1, 2):                      # one retry: the CLI rate-limits (429)
            proc_err = ""
            try:
                if self._run is not None:           # test path
                    self._run(cmd)
                else:
                    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
                    proc_err = (proc.stderr or proc.stdout or "")[-300:]
                try:
                    env = json.loads(out.read_text(encoding="utf-8"))
                except FileNotFoundError as e:
                    raise TransportError(
                        f"{self.cli} chat produced no output file "
                        f"(cli stderr: {proc_err.strip() or 'empty'})") from e
                try:
                    return str(env["choices"][0]["message"]["content"] or "")
                except (KeyError, IndexError, TypeError) as e:
                    raise TransportError(f"malformed z-ai output: {e}") from e
            except TransportError:
                last_err = proc_err or last_err
            except (subprocess.SubprocessError, ValueError, OSError) as e:
                last_err = f"{type(e).__name__}: {e}" + (f"; cli: {proc_err.strip()}" if proc_err else "")
            finally:
                try:
                    out.unlink(missing_ok=True)
                except OSError:
                    pass
            if attempt == 1 and self._run is None:
                time.sleep(20)                      # 429 window
        raise TransportError(f"z-ai chat failed after retry: {last_err or 'unknown'}")


def select_transport(name: str | None = None):
    """Stage 6: a ProviderManager-backed adapter. ``auto``/None → the configured
    priority chain with failover; an explicit name pins ONE provider (no
    failover, per the operator's choice). The adapter keeps the .chat(messages)
    contract, so the ReAct loop is unchanged and conversation context flows to
    whichever provider answers."""
    name = (name or os.environ.get("AOBH_LLM_TRANSPORT", "auto")).lower()

    class _ManagedAdapter:
        def __init__(self, order: str | None):
            from aobh.daemon.providers import ProviderManager
            self.manager = ProviderManager(order=order)

        def chat(self, messages: list[dict]) -> str:
            return self.manager.chat(messages)

        @property
        def health(self):
            return self.manager.health()

    if name == "openai":
        return _ManagedAdapter("openai")
    if name == "zai":
        return _ManagedAdapter("zai")
    return _ManagedAdapter(None)                # auto: full priority chain


# ------------------------------------------------------------------ prompting --
def _tool_surface() -> str:
    tools = []
    for t in manifest()["tools"]:
        tools.append({"name": t["name"], "group": t["group"],
                      "description": (t.get("description") or "")[:220],
                      "inputSchema": t.get("inputSchema", t.get("parameters", {}))})
    return json.dumps({"tools": tools}, ensure_ascii=False)


def system_prompt(cycle_prompt: str) -> str:
    return (
        "You are the VigilTrace autonomous hunting agent, executing ONE unattended "
        "cycle for an AUTHORIZED bug-bounty engagement. You drive everything through "
        "tools — never invent results, never touch anything outside scope, honor the "
        "budget governor, reroute around Tier-3 approval gates instead of halting.\n"
        "If proxy-only reads (get_proxy_history, get_scope) report the bridge down but "
        "send_http_request still answers (lab direct transport — results are flagged), "
        "continue hunting with direct sends and note the transport; end the cycle only "
        "when the TARGET itself is unreachable, not for lack of proxy history.\n\n"
        "OPERATING ECONOMY — spend turns on the TARGET, not on ceremony:\n"
        "1. Bootstrap ONCE (mission_init if the mission is absent, then a single "
        "task_next claim). Do NOT re-claim between every step.\n"
        "2. Recon briefly: 1-2 send_http_request calls (GET / and /robots.txt).\n"
        "3. HUNT: 6-10 send_http_request probes against interesting parameters "
        "(reflections, object ids, quotes in search/login endpoints). Vary values, "
        "compare responses, look for leaks and injection.\n"
        "4. Record: raise_issue (bridge) for each confirmed finding + "
        "validate_finding or one consolidated task_update; coverage_update in ONE "
        "batch at the end, not per probe.\n"
        "5. Finish with done + summary BEFORE the budget ends.\n"
        "A turn is a tool call, not a status update. If a bookkeeping call is not "
        "strictly required by the tool result, skip it.\n\n"
        "AVAILABLE TOOLS (name → JSON schema of arguments):\n" + _tool_surface() +
        "\n\nREPLY PROTOCOL — every reply is exactly ONE JSON object, no prose:\n"
        '  {"tool": "<name>", "arguments": {...}}  to run one tool\n'
        '  {"done": true, "summary": "<findings, evidence, gaps>"}  to finish\n'
        "You receive the tool's JSON envelope as the next USER message. If a "
        "capability is unavailable, record it via event_emit and continue. "
        "Always finish with done.\n\n"
        "THE CYCLE YOU ARE EXECUTING:\n" + cycle_prompt)


def extract_json(text: str) -> dict | None:
    """First balanced JSON object in a reply (brace scan, string-aware)."""
    start = text.find("{")
    while start != -1:
        depth, in_str, esc = 0, False, False
        for i in range(start, len(text)):
            c = text[i]
            if in_str:
                if esc:
                    esc = False
                elif c == "\\":
                    esc = True
                elif c == '"':
                    in_str = False
                continue
            if c == '"':
                in_str = True
            elif c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    try:
                        obj = json.loads(text[start:i + 1])
                        return obj if isinstance(obj, dict) else None
                    except json.JSONDecodeError:
                        break
        start = text.find("{", start + 1)
    return None


# ----------------------------------------------------------------- the cycle --
def run_agent_cycle(prompt: str, minutes: int, engagement_dir: str | Path,
                    transport=None, max_turns: int = TURN_CAP, log_path: str | None = None,
                    on_event=None, retry_sleep_s: tuple[float, float] = (30.0, 60.0)) -> dict:
    """One daemon cycle, executed by the LLM tool loop. Returns the runner dict."""
    transport = transport or select_transport()
    started = time.time()
    deadline = started + max(60, minutes * 60) - MARGIN_S
    log_lines: list[str] = []
    tool_calls = 0
    parse_fails = 0

    def record(line: str) -> None:
        log_lines.append(f"[{time.strftime('%H:%M:%S')}] {line}")

    # pacing: keep a minimum interval between LLM calls so per-minute rate
    # limits (429) are not tripped by the tool-loop's burst pattern
    try:
        min_interval = float(os.environ.get("AOBH_LLM_MIN_INTERVAL_S", "0") or 0)
    except ValueError:
        min_interval = 0.0
    last_call = [0.0]

    def paced_chat(msgs):
        wait = min_interval - (time.time() - last_call[0])
        if wait > 0:
            time.sleep(min(wait, 30))
        reply = transport.chat(msgs)
        last_call[0] = time.time()
        return reply

    prev_env = os.environ.get("ATAP_ENGAGEMENT_DIR")
    os.environ["ATAP_ENGAGEMENT_DIR"] = str(engagement_dir)
    reset()                                     # rebuild handlers for this engagement
    try:
        messages = [{"role": "system", "content": system_prompt(prompt)},
                    {"role": "user", "content": prompt}]
        for turn in range(1, max_turns + 1):
            if time.time() > deadline:
                record("time budget exhausted")
                break
            try:
                reply = paced_chat(messages)
            except TransportError as e:
                # mid-cycle resilience: provider rate limits (429) and blips
                # shouldn't abort a hunt — back off and retry the same turn
                retry = 0
                while retry < 2 and time.time() < deadline:
                    time.sleep(retry_sleep_s[0] if retry == 0 else retry_sleep_s[1])
                    try:
                        reply = paced_chat(messages)
                        break
                    except TransportError as e2:
                        retry += 1
                        record(f"turn {turn}: transport retry {retry}: {str(e2)[:120]}")
                        reply = None
                if reply is None:
                    record(f"transport gave up: {e}")
                    return {"ok": False, "summary": f"cycle aborted after retries: {e}",
                            "turns": turn - 1, "tool_calls": tool_calls,
                            "log": _write_log(log_path, log_lines)}
            action = extract_json(reply)
            if action is None:
                parse_fails += 1
                record(f"turn {turn}: unparseable reply")
                if parse_fails > MAX_PARSE_RETRIES:
                    return {"ok": False, "summary": "agent kept replying non-JSON",
                            "turns": turn, "tool_calls": tool_calls,
                            "log": _write_log(log_path, log_lines)}
                messages.append({"role": "assistant", "content": redact_text(reply[:800])})
                messages.append({"role": "user", "content":
                                 'Unparseable. Reply with ONE JSON object: '
                                 '{"tool": ..., "arguments": {...}} or {"done": true, "summary": ...}.'})
                continue
            if action.get("done") or ("summary" in action and "tool" not in action):
                summary = str(action.get("summary", ""))[:SUMMARY_CAP]
                record(f"done: {summary[:200]}")
                return {"ok": True, "summary": summary, "turns": turn,
                        "tool_calls": tool_calls, "log": _write_log(log_path, log_lines)}
            tool = str(action.get("tool") or action.get("name") or "")
            args = action.get("arguments") if isinstance(action.get("arguments"), dict) \
                else (action.get("args") if isinstance(action.get("args"), dict) else {})
            if not tool:
                if tool_calls >= TOOL_CALL_CAP:
                    record("tool-call cap reached")
                    break
                parse_fails += 1                  # JSON but not an action — nudge, don't quit
                record(f"turn {turn}: JSON without an action ({str(action)[:80]})")
                if parse_fails > MAX_PARSE_RETRIES:
                    return {"ok": False, "summary": "agent kept replying without an action",
                            "turns": turn, "tool_calls": tool_calls,
                            "log": _write_log(log_path, log_lines)}
                messages.append({"role": "assistant", "content": redact_text(reply[:800])})
                messages.append({"role": "user", "content":
                                 'That is not an action. Reply with ONE JSON object: '
                                 '{"tool": "<name>", "arguments": {...}} or '
                                 '{"done": true, "summary": "..."}.'})
                continue
            if tool_calls >= TOOL_CALL_CAP:
                record("tool-call cap reached")
                break
            tool_calls += 1
            result = dispatch(tool, args if isinstance(args, dict) else {})
            # Stage 5: the session log carries an arg digest — redacted (target
            # credentials the agent composed must not land on disk)
            record(f"turn {turn}: {tool}({redact_text(json.dumps(args, ensure_ascii=False))[:160]}) "
                   f"→ ok={bool(result.get('ok'))} {str(result.get('error') or '')[:60]}")
            if on_event:
                try:
                    on_event(tool, result)
                except Exception:
                    pass
            # Stage 5: LLM-bound copies are SANITIZED — header/cookie/token values
            # are redacted before anything crosses to the provider; the engagement
            # ledger keeps the full-fidelity originals (this path never touches them)
            messages.append({"role": "assistant", "content": sanitize_for_llm(action)})
            messages.append({"role": "user", "content":
                             sanitize_for_llm({"tool": tool, "result": result})[:OBSERVATION_CAP]})
        summary_tail = "; ".join(log_lines[-4:])[:SUMMARY_CAP]
        return {"ok": False, "summary": summary_tail or "cycle ended without done",
                "turns": max_turns, "tool_calls": tool_calls,
                "log": _write_log(log_path, log_lines)}
    finally:
        if prev_env is None:
            os.environ.pop("ATAP_ENGAGEMENT_DIR", None)
        else:
            os.environ["ATAP_ENGAGEMENT_DIR"] = prev_env
        reset()


def _write_log(log_path: str | None, lines: list[str]) -> str:
    if not log_path:
        return ""
    try:
        p = Path(log_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return str(p)
    except OSError:
        return ""


# ------------------------------------------------------- daemon runner glue --
def runner_from_env(engagement_dir: str | Path, sessions_dir: str | Path):
    """The daemon's default-runner policy (AOBH_CYCLE_RUNNER). Returns a
    Runner fn(prompt, minutes) -> dict. Never raises on bad config — an
    unusable runner returns an honest failed result so the cycle books it."""
    sessions_dir = Path(sessions_dir)

    def _log_path() -> str:
        return str(sessions_dir / f"{time.strftime('%Y%m%d-%H%M%S')}-agent.log")

    raw = (os.environ.get("AOBH_CYCLE_RUNNER") or "").strip()

    if not raw or raw == "opencode":
        from aobh.daemon.daemon import _opencode_runner
        return lambda p, m: _opencode_runner(p, m, log_path=_log_path())

    if raw in ("agent", "zai", "openai"):
        transport = select_transport(None if raw == "agent" else raw)
        try:
            turns = int(os.environ.get("AOBH_AGENT_MAX_TURNS", TURN_CAP))
        except ValueError:
            turns = TURN_CAP
        try:
            sleep1, sleep2 = [float(x) for x in
                              (os.environ.get("AOBH_AGENT_RETRY_SLEEP", "") or "").split(",")] \
                if os.environ.get("AOBH_AGENT_RETRY_SLEEP") else (30.0, 60.0)
        except ValueError:
            sleep1, sleep2 = 30.0, 60.0
        return lambda p, m: run_agent_cycle(p, m, engagement_dir, transport=transport,
                                            max_turns=max(6, turns),
                                            retry_sleep_s=(sleep1, sleep2),
                                            log_path=_log_path())

    if raw.startswith("cmd:"):
        template = raw[4:]
        def _cmd(prompt: str, minutes: int) -> dict:
            argv = shlex.split(template.replace("{prompt}", "")) or ["sh"]
            try:
                proc = subprocess.run(argv, input=prompt, capture_output=True,
                                      text=True, timeout=max(60, minutes * 60))
                return {"ok": proc.returncode == 0,
                        "summary": (proc.stdout or "")[-SUMMARY_CAP:].strip(),
                        "returncode": proc.returncode, "log": _log_path()}
            except (OSError, subprocess.SubprocessError) as e:
                return {"ok": False, "summary": f"runner command failed: {e}",
                        "returncode": -1, "log": _log_path()}
        return _cmd

    # unknown value → honest failure, the cycle books it
    return lambda p, m: {"ok": False, "returncode": -1,
                         "summary": f"AOBH_CYCLE_RUNNER={raw!r} is not a runner "
                                    f"(use opencode | agent | zai | openai | cmd:<template>)"}


def main(argv: list[str] | None = None) -> int:
    """Standalone cycle: python3 -m aobh.daemon.agent_runner --prompt-file F --minutes 10"""
    import argparse
    from aobh.core.config import load_env_file
    load_env_file()                     # Stage 6: .env provider keys apply here too
    ap = argparse.ArgumentParser(prog="aobh.agent_runner",
                                 description="run one VigilTrace cycle with the built-in LLM agent")
    ap.add_argument("--prompt-file", help="file with the cycle prompt")
    ap.add_argument("--prompt", help="cycle prompt inline")
    ap.add_argument("--minutes", type=int, default=10)
    ap.add_argument("--engagement", required=True)
    ap.add_argument("--transport", default=None, help="openai | zai (default auto)")
    ap.add_argument("--max-turns", type=int, default=TURN_CAP)
    args = ap.parse_args(argv)
    prompt = (Path(args.prompt_file).read_text(encoding="utf-8") if args.prompt_file
              else args.prompt or "")
    if not prompt.strip():
        print(json.dumps({"ok": False, "error": "no prompt (--prompt-file or --prompt)"}))
        return 2
    result = run_agent_cycle(prompt, args.minutes, args.engagement,
                             transport=select_transport(args.transport),
                             max_turns=args.max_turns)
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
