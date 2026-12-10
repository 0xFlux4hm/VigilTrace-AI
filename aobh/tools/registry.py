"""registry.py — name→handler map for the tool surface (85 tools across 15 groups).

``dispatch(name, arguments)`` is the single choke point the MCP server, the
CLI and the tests all go through:

  * ``burp_bridge`` group → proxied to the Java extension via
    aobh.core.bridge.BridgeClient.call() (env-wired; a clean error envelope
    when the bridge is down so local work can continue first),
  * everything else → a local engine handler from the package registers.

Privilege gates run HERE, before any bridge call (Stage 2/3): scope expansion
via ``bootstrap_override`` and Burp issue creation both demand engine-verified
authorization — the Python gate refuses first, then the Java ScopeGuard
re-checks (the AGENTS.md defense-in-depth claim, now actually true).

Local handlers are built lazily and re-buildable (``reset()``) so tests can
point the engines at a fresh engagement dir via the environment. Handlers have
signature ``handler(args: dict) -> dict`` — one positional dict, the contract
every engine package registered against.
"""

from __future__ import annotations

import json
import os
from dataclasses import asdict
from pathlib import Path
from typing import Callable

from aobh.core.authz import ScopeRegistry
from aobh.core.bridge import BridgeClient, BridgeError
from aobh.core.config import get_config

MANIFEST_PATH = Path(__file__).resolve().parent / "tools.json"

_manifest: dict | None = None
_local: dict[str, Callable[[dict], dict]] | None = None
_bridge_client: BridgeClient | None = None


def manifest() -> dict:
    """Load and validate the tool manifest (cached). meta.surface must equal
    the number of unique tool names — the single source of truth holds."""
    global _manifest
    if _manifest is None:
        doc = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        names = [t["name"] for t in doc["tools"]]
        surface = doc["meta"].get("surface")
        if not surface or doc["meta"].get("surface") != len(set(names)):
            raise SystemExit(f"manifest at {MANIFEST_PATH}: meta.surface={surface} "
                             f"!= {len(set(names))} tool names")
        _manifest = doc
    return _manifest


def tool_group(name: str) -> str | None:
    for t in manifest()["tools"]:
        if t["name"] == name:
            return t["group"]
    return None


def bridge_client() -> BridgeClient:
    global _bridge_client
    if _bridge_client is None:
        _bridge_client = BridgeClient()
    return _bridge_client


def _lab_scope_registry() -> ScopeRegistry:
    """The engagement's LOCAL scope registry (<engagement>/scope.json). The
    Burp extension owns scope in production; this file is its lab stand-in."""
    return ScopeRegistry(Path(get_config().engagement_dir) / "scope.json")


def _lab_fallback(name: str, args: dict) -> dict | None:
    """LOCAL LABS ONLY (ATAP_ALLOW_DIRECT=1) — bridge down, two tools keep
    working so a rehearsal/lab run is not dead on arrival:

      * send_http_request → BridgeClient.request(), which falls back to direct
        HTTP and flags every result transport=direct. Scope is re-enforced
        HERE against the LOCAL registry first: the extension normally gates
        sends, so the fallback must never become a scope bypass (fail closed
        on an empty/corrupt registry — ScopeRegistry refuses by default).
      * get_scope → answered from the same local registry, source-labelled.
      * raise_issue → recorded into the engine's own findings ledger (the
        dashboard's Findings panel) with source="lab_fallback" — the hunt's
        results are never lost just because Burp is down; no Burp issue is
        created and the record says so.

    Every other bridge tool stays bridge-only (a clean error envelope)."""
    if os.environ.get("ATAP_ALLOW_DIRECT") != "1":
        return None
    scope = _lab_scope_registry()
    if name == "get_scope":
        urls = args.get("check_urls") or []
        return {"ok": True, "data": {
            "scope": [asdict(e) for e in scope.entries],
            "exclusions": list(scope.exclusions),
            "checks": [{"url": u, "in_scope": scope.covers(u)} for u in urls],
            "source": "local_scope_registry"},
            "note": "bridge down — served from the LOCAL scope registry (lab mode)"}
    if name == "send_http_request":
        url = str(args.get("url") or "")
        if not url:
            return {"ok": False, "error": "bad_arguments", "hint": "send_http_request needs url"}
        if not scope.covers(url):
            return {"ok": False, "error": "out_of_scope",
                    "hint": f"{url} is not covered by the local scope registry — "
                            "an operator must add it (with the authorization "
                            "reference) before the lab fallback may touch it."}
        try:
            data = bridge_client().request(
                str(args.get("method") or "GET"), url,
                headers=args.get("headers") or [], body=args.get("body"),
                note=str(args.get("note") or ""),
                timeout=int(args.get("timeout_seconds") or 60))
            return {"ok": True, "data": data, "note": "lab fallback — direct transport, not Burp-proxied"}
        except BridgeError as e:
            return {"ok": False, "error": e.error, "hint": e.hint or str(e)}
        except Exception as e:  # never crash the server on one call
            return {"ok": False, "error": "direct_request_failed",
                    "hint": f"{type(e).__name__}: {e}"[:300]}
    if name == "raise_issue":
        # The privilege gate binds raise_issue to a validated/confirmed finding
        # (Stage 2/3). The lab fallback enforces the SAME binding against the
        # LOCAL ledger — lab mode never lowers the bar, it relocates the check.
        from aobh.orchestrator.store import MissionStore
        store = MissionStore(get_config().engagement_dir)
        vid = str(args.get("validated_finding_id") or "")
        src = next((f for f in store.findings() if f["id"] == vid), None) if vid else None
        if not src or src.get("status") not in ("validated", "confirmed"):
            return {"ok": False, "error": "issue_requires_validated_finding", "gated": True,
                    "hint": "raise_issue needs validated_finding_id of a finding whose "
                            "status is validated or confirmed — lab mode checks the same "
                            "binding against the local ledger."}
        url = str(args.get("url") or "")
        if url and not scope.covers(url):
            return {"ok": False, "error": "out_of_scope",
                    "hint": f"{url} is not covered by the local scope registry — "
                            "an operator must add it before findings may reference it."}
        rec = store.add_finding({
            "title": str(args.get("title") or "unlabeled issue"),
            "severity": str(args.get("severity") or "unrated"),
            "status": "raised",
            "target": url,
            "vuln_class": str(args.get("issue_type") or args.get("vuln_class") or "unknown"),
            "detail": str(args.get("description") or ""),
            "evidence": args.get("evidence") or [],
            "validated_finding_id": vid,
            "source": "lab_fallback (bridge down) — engine ledger record, no Burp issue created"})
        return {"ok": True, "data": {"recorded_local": True, "finding_id": rec["id"],
                                     "burp_issue": False},
                "note": "lab fallback — finding recorded to findings.json; "
                        "create the Burp issue manually if needed"}
    return None


def local_handlers() -> dict[str, Callable[[dict], dict]]:
    """All local (non-bridge) handlers, keyed by tool name. Built lazily from
    the engine packages' register() factories against the current environment."""
    global _local
    if _local is None:
        from aobh.orchestrator import tools as orchestrator_tools
        from aobh.orchestrator.oob_tools import register_oob_handlers
        from aobh.rag import tools as rag_tools
        from aobh.atap import tools as atap_tools
        from aobh.waf import tools as waf_tools
        from aobh.recaptcha import tools as captcha_tools
        from aobh.tamper import tools as tamper_tools
        from aobh.daemon import tools as daemon_tools
        from aobh.novelty import tools as novelty_tools
        from aobh.veteran import tools as veteran_tools
        from aobh.rev import tools as rev_tools
        from aobh.transport.agent_transport import register as register_agent_transport
        from aobh.identity import tools as identity_tools

        cfg = get_config()
        handlers: dict[str, Callable[[dict], dict]] = {}
        handlers.update(orchestrator_tools.register(str(cfg.engagement_dir)))
        handlers.update(register_oob_handlers(str(cfg.engagement_dir)))
        handlers.update(rag_tools.register(None))
        handlers.update(atap_tools.register(None))
        handlers.update(waf_tools.register(None))
        handlers.update(captcha_tools.register(None))
        handlers.update(tamper_tools.register(str(cfg.engagement_dir)))
        handlers.update(daemon_tools.register(str(cfg.engagement_dir)))
        handlers.update(novelty_tools.register(str(cfg.engagement_dir)))
        handlers.update(veteran_tools.register(str(cfg.engagement_dir)))
        handlers.update(rev_tools.register(str(cfg.engagement_dir)))
        handlers.update(register_agent_transport(str(cfg.engagement_dir)))
        handlers.update(identity_tools.register())
        # Layer 16: the named-agent pipeline gets its own MissionCore over the
        # same engagement dir (all state is file-backed, so the two instances
        # stay equivalent) — manifest group "agents", separate from mission_control
        from aobh.orchestrator.agents import register_pipeline_handlers
        from aobh.orchestrator.engine import MissionCore
        handlers.update(register_pipeline_handlers(MissionCore(cfg.engagement_dir)))
        _local = handlers
    return _local


def reset() -> None:
    """Drop the cached registries (tests call this after changing the env)."""
    global _local, _bridge_client
    _local = None
    _bridge_client = None


def dispatch(name: str, arguments: dict | None) -> dict:
    """One tool call → response envelope. Never raises."""
    tool = None
    for t in manifest()["tools"]:
        if t["name"] == name:
            tool = t
            break
    if tool is None:
        return {"ok": False, "error": "unknown_tool",
                "hint": f"No tool named {name!r}; the tool surface lives in aobh/tools/tools.json."}
    if tool["group"] == "burp_bridge":
        args = dict(arguments or {})
        gate = _privileged_bridge_gate(name, args)
        if gate is not None:
            # Lab mode may serve the privileged call from the LOCAL ledger, but
            # only if the fallback enforces the same binding (it re-checks the
            # validated_finding_id itself); otherwise the gate stands.
            lab = _lab_fallback(name, args) if os.environ.get("ATAP_ALLOW_DIRECT") == "1" else None
            if lab is not None:
                return lab
            return gate
        try:
            return bridge_client().call(name, args)
        except BridgeError as e:
            lab = _lab_fallback(name, args)
            if lab is not None:
                return lab
            return {"ok": False, "error": e.error,
                    "hint": e.hint or "Is Burp running with the AI Agent Bridge extension? "
                                      "Set BURP_BRIDGE_URL and BURP_BRIDGE_TOKEN."}
        except Exception as e:  # never crash the server on one call
            return {"ok": False, "error": "bridge_error", "hint": f"{type(e).__name__}: {e}"[:300]}
    try:
        handler = local_handlers().get(name)
        if handler is None:
            return {"ok": False, "error": "unknown_tool",
                    "hint": f"Tool {name!r} is in the manifest but no local handler is registered."}
        return handler(dict(arguments or {}))
    except Exception as e:  # never crash the server on one call
        return {"ok": False, "error": f"tool_error in {name}",
                "hint": f"{type(e).__name__}: {e}"[:300]}


# --------------------------------------------------------------------------
# privilege gates (run BEFORE the Java bridge sees the call)
# --------------------------------------------------------------------------

def _gate_envelope(error: str, hint: str) -> dict:
    return {"ok": False, "error": error, "hint": hint,
            "gated": True,
            "note": "autonomy preserved: request the authorization, continue other "
                    "authorized tasks meanwhile — a block is a reroute, never a halt"}


def _privileged_bridge_gate(name: str, args: dict) -> dict | None:
    """Returns an error envelope when a privileged bridge call lacks valid
    operator authorization; None when the call may proceed. Refuses FIRST (the
    Java ScopeGuard then re-checks as the second enforcement point)."""
    if name == "add_to_scope" and args.get("bootstrap_override"):
        return _gate_scope_expansion(args)
    if name == "raise_issue":
        return _gate_raise_issue(args)
    return None


def _gate_scope_expansion(args: dict) -> dict | None:
    """Scope expansion is a privilege boundary (AGENTS.md law 1). Autonomous
    endpoint discovery inside the authorized scope needs NO approval — only
    WIDENING the registry does, and only with an Ed25519 operator signature
    bound to an approved scope.expansion approval. The signature is consumed
    here, at the actual privileged call."""
    from aobh.orchestrator.operator_auth import OperatorAuthority, OP_SCOPE_EXPANSION
    from aobh.orchestrator.store import MissionStore

    auth = args.get("operator_auth")
    prefix = str(args.get("url_prefix", ""))
    try:
        store = MissionStore(get_config().engagement_dir)
    except Exception as e:
        return _gate_envelope("scope_gate_unavailable", f"{type(e).__name__}: {e}"[:200])
    apr = None
    if isinstance(auth, dict):
        apr = next((a for a in store.approvals() if a["id"] == auth.get("approval_id")), None)
    if apr is None or apr.get("status") != "approved":
        return _gate_envelope(
            "scope_expansion_not_authorized",
            "bootstrap_override widens the authorized scope — request it first: "
            "request_approval(title=..., action='scope.expansion', "
            "params={url_prefix: ...}), let the operator approve it in Mission Control, "
            "then pass the approval's auth_sig as operator_auth. Endpoint discovery "
            "inside the EXISTING scope needs no approval at all.")
    if apr.get("action") != "scope.expansion":
        return _gate_envelope("scope_expansion_wrong_approval",
                              f"approval {apr['id']} is not a scope.expansion approval")
    approved_prefix = str((apr.get("params") or {}).get("url_prefix", ""))
    if approved_prefix and not prefix.startswith(approved_prefix):
        return _gate_envelope(
            "scope_expansion_prefix_mismatch",
            f"operator approved widening to {approved_prefix!r}, not {prefix!r}")
    authority = OperatorAuthority(store.dir)
    try:
        authority.verify(auth, dict(apr.get("auth") or {}))
        authority.consume_nonce(auth["nonce"])
    except PermissionError as e:
        return _gate_envelope("scope_expansion_unauthorized", str(e)[:300])
    # authorized: mark the approval consumed so the same signature cannot be re-used
    try:
        store.update_approval(apr["id"], scope_auth_consumed=True)
    except Exception:
        pass
    return None


def _gate_raise_issue(args: dict) -> dict | None:
    """A Burp issue is an externally visible claim: creating one requires a
    finding that the validation engine marked validated/confirmed — a finding
    id the agent cannot conjure (validate_finding derives it from evidence)."""
    from aobh.orchestrator.store import MissionStore

    fid = str(args.get("validated_finding_id", "") or args.get("finding_id", ""))
    try:
        store = MissionStore(get_config().engagement_dir)
    except Exception as e:
        return _gate_envelope("issue_gate_unavailable", f"{type(e).__name__}: {e}"[:200])
    finding = next((f for f in store.findings() if f["id"] == fid), None) if fid else None
    if finding is None or finding.get("status") not in ("validated", "confirmed"):
        return _gate_envelope(
            "issue_requires_validated_finding",
            "raise_issue needs validated_finding_id of a finding whose status is "
            "validated or confirmed (validate_finding derives that from evidence "
            "artifacts, not from agent claims). Inconclusive or suspected signals "
            "stay findings, not Burp issues.")
    # carry the finding reference through for honest provenance in Burp
    args.setdefault("provenance", f"validated:{fid}")
    args["validated_finding_id"] = fid
    return None
