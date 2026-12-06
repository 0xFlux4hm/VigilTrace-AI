"""FreeLLMAPI gateway status for Mission Control's LLM Providers view.

FreeLLMAPI (https://github.com/tashfeenahmed/freellmapi) is a self-hosted,
OpenAI-compatible gateway that aggregates free upstream tiers behind one
unified bearer key and router aliases (``auto``, ``auto:smart``, ``auto:fast``,
``auto:<profile>``). It is a personal-experimentation gateway, NOT a production
SLA — the dashboard reports its availability so operators are never surprised.

Security laws enforced here (Phase 6 of the integration):
  * the unified API key is read from the environment (FREELLMAPI_API_KEY) and
    NEVER appears in any returned document, log line, or error message;
  * the probe is an authenticated GET /v1/models with short timeouts — no
    prompts or engagement content ever leave the machine through this path;
  * gateway availability (TCP/HTTP answered) is reported SEPARATELY from
    upstream model availability (a 200 with a non-empty catalog);
  * responses from the gateway are treated as untrusted input: only a bounded,
    type-checked subset (model id strings) is echoed back.

The whole module never raises: every failure becomes an honest status field.
"""
from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from pathlib import Path

DEFAULT_BASE_URL = "http://127.0.0.1:3001/v1"
PROBE_TIMEOUT_S = 3.0            # short on purpose: the dashboard must stay snappy
MAX_MODEL_IDS_ECHOED = 40
_CACHE_FILE = "freellmapi_status.json"

_state: dict = {"last_check_at": None, "last_success_at": None, "last_result": None}


def redact_auth_header(value: str | None) -> str:
    """Any Authorization header value collapses to a scheme marker — the token
    itself is never echoed (defense in depth for future log surfaces)."""
    if not value:
        return ""
    scheme = value.split(" ", 1)[0] if " " in value else "Bearer"
    return f"{scheme} «redacted»"


def _load_cache(engagement_dir: str | Path | None) -> None:
    if not engagement_dir:
        return
    p = Path(engagement_dir) / _CACHE_FILE
    try:
        cached = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(cached, dict):
            _state.update({"last_check_at": cached.get("last_check_at"),
                           "last_success_at": cached.get("last_success_at")})
    except (OSError, json.JSONDecodeError, ValueError):
        pass


def _save_cache(engagement_dir: str | Path | None) -> None:
    if not engagement_dir:
        return
    p = Path(engagement_dir) / _CACHE_FILE
    try:
        p.write_text(json.dumps({"last_check_at": _state["last_check_at"],
                                 "last_success_at": _state["last_success_at"]}) + "\n",
                     encoding="utf-8")
    except OSError:
        pass


def _probe_models(base_url: str, api_key: str) -> dict:
    """One authenticated GET {base}/v1/models. Returns a classification, not
    raw output. Untrusted-response law: parse defensively, echo only ids."""
    url = base_url.rstrip("/") + "/models"
    headers = {"Accept": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    req = urllib.request.Request(url, headers=headers, method="GET")
    started = time.time()
    try:
        with urllib.request.urlopen(req, timeout=PROBE_TIMEOUT_S) as resp:
            code = int(resp.status)
            body = resp.read(262144)
    except urllib.error.HTTPError as e:
        body = b""
        try:
            body = e.read(65536)
        except Exception:
            pass
        kind = "auth_failed" if e.code in (401, 403) else "http_error"
        return {"reachable": True, "http_status": int(e.code), "ok": False,
                "error_kind": kind, "error": f"gateway answered HTTP {e.code}",
                "latency_ms": round((time.time() - started) * 1000), "models": None}
    except (urllib.error.URLError, OSError, TimeoutError) as e:
        reason = str(getattr(e, "reason", e))[:160]
        return {"reachable": False, "http_status": None, "ok": False,
                "error_kind": "gateway_unreachable", "error": reason,
                "latency_ms": round((time.time() - started) * 1000), "models": None}
    except Exception as e:                                  # never raise past here
        return {"reachable": False, "http_status": None, "ok": False,
                "error_kind": "unexpected", "error": f"{type(e).__name__}"[:160],
                "latency_ms": round((time.time() - started) * 1000), "models": None}

    if code != 200:
        return {"reachable": True, "http_status": code, "ok": False,
                "error_kind": "http_error", "error": f"gateway answered HTTP {code}",
                "latency_ms": round((time.time() - started) * 1000), "models": None}
    try:
        doc = json.loads(body.decode("utf-8", errors="replace"))
        raw = doc.get("data") if isinstance(doc, dict) else doc
        if not isinstance(raw, list):
            return {"reachable": True, "http_status": 200, "ok": False,
                    "error_kind": "bad_response",
                    "error": "gateway returned a non-OpenAI-shaped catalog",
                    "latency_ms": round((time.time() - started) * 1000), "models": None}
        ids = []
        for entry in raw[:1000]:
            mid = entry.get("id") if isinstance(entry, dict) else entry
            if isinstance(mid, str) and mid:
                ids.append(mid)
        return {"reachable": True, "http_status": 200, "ok": True, "error_kind": None,
                "error": None, "latency_ms": round((time.time() - started) * 1000),
                "models": {"count": len(ids),
                           "auto_aliases": sorted(i for i in ids if i.startswith("auto")),
                           "sample": ids[:MAX_MODEL_IDS_ECHOED]}}
    except (json.JSONDecodeError, ValueError, AttributeError):
        return {"reachable": True, "http_status": 200, "ok": False,
                "error_kind": "bad_response",
                "error": "gateway returned a non-OpenAI-shaped catalog",
                "latency_ms": round((time.time() - started) * 1000), "models": None}


def read_config(cfg_path: str | Path | None = None) -> dict:
    """Provider facts from opencode.json (values only — no secrets live there:
    apiKey fields hold {env:...} interpolation references, which stay as-is)."""
    path = Path(cfg_path) if cfg_path else Path(__file__).resolve().parents[2] / "opencode.json"
    try:
        cfg = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, ValueError):
        return {"present": False}
    provs = cfg.get("providers") or {}
    out: dict = {"present": True, "model": cfg.get("model", "")}
    fl = provs.get("freellmapi")
    if isinstance(fl, dict):
        out["freellmapi"] = {
            "name": fl.get("name", "freellmapi"),
            "env": fl.get("env", []),
            "aliases": {k: (v.get("modelID", k) if isinstance(v, dict) else k)
                        for k, v in (fl.get("models") or {}).items()},
        }
    zai = provs.get("zai")
    if isinstance(zai, dict):
        out["zai"] = {"name": zai.get("name", "zai"), "env": zai.get("env", []),
                      "models": list((zai.get("models") or {}).keys()),
                      "baseURL": (zai.get("settings") or {}).get("baseURL", "")}
    return out


def status(engagement_dir: str | Path | None = None, cfg_path: str | Path | None = None,
           probe: dict | None = None) -> dict:
    """Full status document for GET /api/freellmapi/status. ``probe`` injects a
    fake probe result for tests. Never raises; never contains key material."""
    _load_cache(engagement_dir)
    cfg = read_config(cfg_path)
    base_url = (os.environ.get("FREELLMAPI_BASE_URL", "") or DEFAULT_BASE_URL).strip()
    api_key = (os.environ.get("FREELLMAPI_API_KEY", "") or "").strip()
    now = time.strftime("%Y-%m-%dT%H:%M:%S")

    if probe is None:
        result = _probe_models(base_url, api_key)
    else:
        result = dict(probe)

    _state["last_check_at"] = now
    if result.get("ok"):
        _state["last_success_at"] = now
    _save_cache(engagement_dir)

    auth = "missing_key" if not api_key else ("ok" if result.get("ok") else
                                              ("failed" if result.get("error_kind") == "auth_failed"
                                               else "unknown"))
    models = result.get("models")
    aliases = cfg.get("freellmapi", {}).get("aliases", {}) if cfg.get("present") else {}
    zai_cfg = cfg.get("zai", {}) if cfg.get("present") else {}
    return {
        "ok": bool(result.get("ok")),
        "gateway": {
            "url": base_url,
            "reachable": bool(result.get("reachable")),
            "http_status": result.get("http_status"),
            "latency_ms": result.get("latency_ms"),
        },
        "auth": {
            "state": auth,
            "key_env": "FREELLMAPI_API_KEY",
            "key_present": bool(api_key),
            "note": "the key value is never echoed by this endpoint",
        },
        "availability": {
            # the two questions are distinct and answered separately:
            "gateway_up": bool(result.get("reachable")),
            "upstream_models_available": bool(result.get("ok") and models
                                              and models.get("count", 0) > 0),
        },
        "models": models if isinstance(models, dict) else None,
        "aliases": aliases,
        "active_model": cfg.get("model", "") if cfg.get("present") else "",
        "checks": {"last_check_at": _state["last_check_at"],
                   "last_success_at": _state["last_success_at"]},
        "error": {"kind": result.get("error_kind"), "message": result.get("error")},
        "zai": {
            "configured": bool(zai_cfg),
            "name": zai_cfg.get("name", ""),
            "models": zai_cfg.get("models", []),
            "baseURL": zai_cfg.get("baseURL", ""),
            "key_env": (zai_cfg.get("env") or ["ZAI_API_KEY"])[0],
            "key_present": bool((os.environ.get("ZAI_API_KEY", "") or "").strip()),
        },
        "note": "FreeLLMAPI is a personal experimentation gateway — not a production SLA",
    }


def selfcheck() -> dict:
    """Config-only snapshot (no network): used by tests and the dashboard's
    degraded mode when even the loopback probe should not run."""
    cfg = read_config()
    return {"config_present": bool(cfg.get("present")),
            "base_url": (os.environ.get("FREELLMAPI_BASE_URL", "") or DEFAULT_BASE_URL).strip(),
            "key_present": bool((os.environ.get("FREELLMAPI_API_KEY", "") or "").strip())}
