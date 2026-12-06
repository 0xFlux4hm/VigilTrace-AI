"""providers.py — centralized multi-provider LLM orchestration (Stage 6).

One provider failing (rate limit, quota exhaustion, network blip, bad key)
never stalls the hunt: the manager walks the configured priority order, skips
providers in cooldown, and fails over to the next eligible one. Conversation
state (the messages list) is passed to WHICHEVER provider answers, so context
is preserved across switches — the provider change is an event, not a reset.

Error classification (honest, not optimistic):
  429 / "rate limit"          → rate_limit   (cooldown grows with streak)
  "insufficient_quota"/quota  → quota        (long cooldown)
  401 / 403                   → auth         (very long cooldown — retrying a
                                               bad key is pure noise)
  timeouts / URLError / 5xx   → transient    (short backoff, exponential)
  malformed response          → transient

Usage tracking: provider-reported token usage is accumulated per provider
when the upstream includes it. No API key is ever logged or stored beyond
memory — ``health()`` reports presence, never values.

Configuration (unified; see .env.example and docs/PROVIDER_CONFIGURATION.md):
  AOBH_LLM_PROVIDER_ORDER   comma list, default "openai,zai"
  AOBH_LLM_BASE_URL         openai-compat base (falls back to FREELLMAPI_BASE_URL)
  AOBH_LLM_API_KEY          openai-compat key (falls back to FREELLMAPI_API_KEY,
                            then ZAI_API_KEY — one key namespace, not three)
  AOBH_LLM_MODEL            model (falls back to FREELLMAPI_DEFAULT_MODEL, then glm-4.6)
  ZAI_API_KEY               also drives the z-ai CLI transport's gate
"""
from __future__ import annotations

import json
import os
import time
import urllib.error
from typing import Callable

from aobh.daemon.agent_runner import OpenAICompatTransport, TransportError, ZaiCliTransport

DEFAULT_PROVIDER_ORDER = "openai,zai"
BASE_COOLDOWN_S = 5.0
MAX_COOLDOWN_S = 300.0
AUTH_COOLDOWN_S = 600.0
QUOTA_COOLDOWN_S = 600.0


class _Provider:
    """One configured endpoint + its failure/health bookkeeping."""

    def __init__(self, name: str, transport):
        self.name = name
        self.transport = transport
        self.consecutive_failures = 0
        self.cooldown_until = 0.0
        self.last_error = ""
        self.last_error_kind = ""
        self.last_ok_at = 0.0
        self.requests = 0
        self.failures = 0
        self.rate_limited = 0
        self.quota_events = 0
        self.tokens_in = 0
        self.tokens_out = 0

    def in_cooldown(self, now: float | None = None) -> bool:
        return time.time() < self.cooldown_until

    def cooldown_remaining(self) -> float:
        return max(0.0, self.cooldown_until - time.time())

    def note_success(self, usage: dict | None):
        self.requests += 1
        self.consecutive_failures = 0
        self.cooldown_until = 0.0
        self.last_error = ""
        self.last_error_kind = ""
        self.last_ok_at = time.time()
        if isinstance(usage, dict):
            try:
                self.tokens_in += int(usage.get("prompt_tokens", 0) or 0)
                self.tokens_out += int(usage.get("completion_tokens", 0) or 0)
            except (TypeError, ValueError):
                pass

    def note_failure(self, kind: str, message: str):
        self.failures += 1
        self.consecutive_failures += 1
        self.last_error = str(message)[:200]
        self.last_error_kind = kind
        if kind == "rate_limit":
            self.rate_limited += 1
            base = BASE_COOLDOWN_S * (2 ** min(self.consecutive_failures - 1, 6))
            self.cooldown_until = time.time() + min(base, MAX_COOLDOWN_S)
        elif kind == "quota":
            self.quota_events += 1
            self.cooldown_until = time.time() + QUOTA_COOLDOWN_S
        elif kind == "auth":
            self.cooldown_until = time.time() + AUTH_COOLDOWN_S
        else:  # transient / unknown
            base = BASE_COOLDOWN_S * (2 ** min(self.consecutive_failures - 1, 5))
            self.cooldown_until = time.time() + min(base, MAX_COOLDOWN_S)


def classify_provider_error(exc: Exception) -> tuple[str, str]:
    """(kind, message) from a transport exception — HTTP status when present."""
    code = getattr(exc, "code", None)
    text = str(getattr(exc, "reason", exc) or exc)
    low = text.lower()
    if code == 429 or "rate limit" in low or "http error 429" in low:
        return "rate_limit", f"HTTP {code or '429'}: {text[:160]}"
    if "insufficient_quota" in text.lower() or "quota exceeded" in text.lower() or code == 402:
        return "quota", text[:160]
    if code in (401, 403):
        return "auth", f"HTTP {code}: {text[:160]}"
    if code is not None:
        return "transient", f"HTTP {code}: {text[:160]}"
    return "transient", text[:160]


class ProviderManager:
    """Priority-ordered provider chain with cooldowns, failover and usage tracking."""

    def __init__(self, order: str | None = None, providers: list | None = None,
                 verbose: bool = False):
        self.verbose = verbose
        if providers:
            self.providers = [_Provider(n, t) for n, t in providers]
        else:
            self.providers = self._from_env(order)
        self.active = self.providers[0].name if self.providers else ""
        self.last_switch_note = ""

    # ---------------------------------------------------------------- config --
    @staticmethod
    def _resolve_openai_env() -> dict:
        """One honest namespace for the OpenAI-compatible transport: AOBH_LLM_*
        wins, FREELLMAPI_* and ZAI_API_KEY fall through (fixes the ZAI_API_KEY
        keyless-401 trap)."""
        base = (os.environ.get("AOBH_LLM_BASE_URL", "")
                or os.environ.get("FREELLMAPI_BASE_URL", "")).strip()
        key = (os.environ.get("AOBH_LLM_API_KEY", "")
               or os.environ.get("FREELLMAPI_API_KEY", "")
               or os.environ.get("ZAI_API_KEY", "")).strip()
        model = (os.environ.get("AOBH_LLM_MODEL", "")
                 or os.environ.get("FREELLMAPI_DEFAULT_MODEL", "")
                 or "glm-4.6").strip()
        return {"base": base, "key": key, "model": model}

    def _from_env(self, order: str | None) -> list[_Provider]:
        order = [p.strip().lower() for p in
                 (order or os.environ.get("AOBH_LLM_PROVIDER_ORDER", DEFAULT_PROVIDER_ORDER)
                  ).split(",") if p.strip()]
        out: list[_Provider] = []
        for name in order:
            if name == "openai":
                cfg = self._resolve_openai_env()
                if cfg["base"]:
                    out.append(_Provider("openai", OpenAICompatTransport(
                        base=cfg["base"], api_key=cfg["key"], model=cfg["model"])))
            elif name == "zai":
                out.append(_Provider("zai", ZaiCliTransport()))
            elif name.startswith("cmd:"):
                out.append(_Provider(name, _CmdTransport(name[4:])))
        return out

    # ------------------------------------------------------------------ chat --
    def chat(self, messages: list[dict]) -> str:
        """Failover walk: skip cooled-down providers, try in priority order,
        return the FIRST answer (context preserved — the caller's messages list
        goes to whichever provider responds). All exhausted → TransportError."""
        now = time.time()
        errors: list[str] = []
        tried_any = False
        for prov in self.providers:
            if prov.in_cooldown(now):
                errors.append(f"{prov.name}: cooldown {prov.cooldown_remaining():.0f}s "
                              f"({prov.last_error_kind}: {prov.last_error[:80]})")
                continue
            tried_any = True
            try:
                reply = prov.transport.chat(messages)
                usage = getattr(prov.transport, "last_usage", None)
                prov.note_success(usage if isinstance(usage, dict) else None)
                if self.active and prov.name != self.active:
                    self.last_switch_note = (f"provider failover: {self.active} → {prov.name} "
                                             "(conversation context preserved)")
                self.active = prov.name
                return reply
            except TransportError as e:
                kind, msg = classify_provider_error(e)
                prov.note_failure(kind, msg)
                errors.append(f"{prov.name}: {kind}: {msg[:100]}")
            except Exception as e:                       # never let one provider kill the cycle
                kind, msg = classify_provider_error(e)
                prov.note_failure(kind, f"{type(e).__name__}: {e}")
                errors.append(f"{prov.name}: {kind}: {msg[:100]}")
        if not tried_any and errors:
            raise TransportError("all configured providers are in cooldown — " + "; ".join(errors)[:400])
        raise TransportError("all configured providers failed — " + "; ".join(errors)[:400])

    # ----------------------------------------------------------------- health --
    def health(self) -> dict:
        return {"active": self.active, "last_switch_note": self.last_switch_note,
                "providers": [{
                    "name": p.name,
                    "healthy": not p.in_cooldown(),
                    "cooldown_remaining_s": round(p.cooldown_remaining(), 1),
                    "consecutive_failures": p.consecutive_failures,
                    "requests": p.requests, "failures": p.failures,
                    "rate_limited": p.rate_limited, "quota_events": p.quota_events,
                    "tokens_in": p.tokens_in, "tokens_out": p.tokens_out,
                    "last_error_kind": p.last_error_kind,
                    "last_error": p.last_error if p.last_error_kind != "auth" else "(auth error — not echoed)",
                    "last_ok_at": p.last_ok_at,
                } for p in self.providers]}


class _CmdTransport:
    """cmd:<template> runner (parity with the previous runner_from_env path)."""

    def __init__(self, template: str):
        self.template = template

    def chat(self, messages: list[dict]) -> str:
        import subprocess
        blob = json.dumps(messages)
        cmd = self.template.replace("{messages}", blob)
        proc = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=300)
        if proc.returncode != 0:
            raise TransportError(f"cmd transport failed: {(proc.stderr or '')[:200]}")
        return proc.stdout.strip()


def provider_manager_from_env(order: str | None = None, verbose: bool = False) -> ProviderManager:
    return ProviderManager(order=order, verbose=verbose)
