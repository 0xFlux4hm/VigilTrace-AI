"""matrix.py — the full vulnerability-class matrix (Layer 14 accounting).

Three detectability tiers, honestly labeled:

  * ``mechanical``      — an engine path in this repo proves or refutes it
                          (S2 8-step ladders, Layer 12 tamper classes, OOB
                          callbacks, res_diff classification);
  * ``heuristic``       — surfaced by probes, confirmed only through
                          ``validate_finding`` (>=90) — reported as
                          ``suspected`` until then;
  * ``hypothesis_only`` — no canned probe exists; the novelty loop generates
                          a falsifiable plan per occurrence.

``status(coverage)`` computes the tested/n_a/untested accounting against the
engagement's coverage.json, and ``gaps(coverage)`` returns the untested
mechanical/heuristic classes for a daemon cycle prompt. Every class is
enumerated here — "we didn't test that" must at least be written down.
"""
from __future__ import annotations

TIERS = ("mechanical", "heuristic", "hypothesis_only")

CLASSES: list[dict] = [
    # ---- mechanical: engine-proven or engine-refuted ----
    {"id": "reflected_xss", "name": "Reflected XSS", "cwe": "79", "tier": "mechanical", "probe": "S2 ladder"},
    {"id": "stored_xss", "name": "Stored XSS", "cwe": "79", "tier": "mechanical", "probe": "S2 ladder"},
    {"id": "dom_xss", "name": "DOM-based XSS", "cwe": "79", "tier": "mechanical", "probe": "S2 ladder + JS review"},
    {"id": "sqli_error", "name": "SQLi (error-based)", "cwe": "89", "tier": "mechanical", "probe": "S2 ladder"},
    {"id": "sqli_boolean", "name": "SQLi (boolean-based)", "cwe": "89", "tier": "mechanical", "probe": "S2 res_diff pairs"},
    {"id": "sqli_time", "name": "SQLi (time-based)", "cwe": "89", "tier": "mechanical", "probe": "S2 timing"},
    {"id": "ssrf_blind", "name": "Blind SSRF", "cwe": "918", "tier": "mechanical", "probe": "OOB canary"},
    {"id": "xxe", "name": "XML External Entity", "cwe": "611", "tier": "mechanical", "probe": "OOB canary"},
    {"id": "idor", "name": "IDOR / broken object authz", "cwe": "639", "tier": "mechanical", "probe": "tamper:identity + canary"},
    {"id": "bola", "name": "BOLA (API objects)", "cwe": "639", "tier": "mechanical", "probe": "tamper:identity + canary"},
    {"id": "mass_assignment", "name": "Mass assignment", "cwe": "915", "tier": "mechanical", "probe": "tamper:authz"},
    {"id": "privilege_escalation", "name": "Privilege escalation (role tamper)", "cwe": "269", "tier": "mechanical", "probe": "tamper:authz + canary"},
    {"id": "open_redirect", "name": "Open redirect", "cwe": "601", "tier": "mechanical", "probe": "tamper:value"},
    {"id": "hpp", "name": "HTTP parameter pollution", "cwe": "235", "tier": "mechanical", "probe": "tamper:value"},
    {"id": "path_traversal", "name": "Path traversal / LFI", "cwe": "22", "tier": "mechanical", "probe": "S2 ladder"},
    {"id": "ssti", "name": "Server-side template injection", "cwe": "1336", "tier": "mechanical", "probe": "S2 ladder"},
    {"id": "cmdi_blind", "name": "Command injection (blind)", "cwe": "78", "tier": "mechanical", "probe": "OOB canary + timing"},
    {"id": "cors_misconfig", "name": "CORS misconfiguration", "cwe": "942", "tier": "mechanical", "probe": "passive + probe"},
    {"id": "jwt_flaws", "name": "JWT alg/kid confusion", "cwe": "347", "tier": "mechanical", "probe": "tamper:identity"},
    {"id": "graphql_introspection", "name": "GraphQL introspection + BIDOR", "cwe": "200", "tier": "mechanical", "probe": "probe + tamper:identity"},
    {"id": "secrets_exposure", "name": "Secrets / keys exposure", "cwe": "798", "tier": "mechanical", "probe": "passive dorks + JS parse (report-only)"},
    {"id": "info_disclosure", "name": "Verbose errors / debug surface", "cwe": "209", "tier": "mechanical", "probe": "S2 error-based"},
    {"id": "rate_limit_absent", "name": "Missing rate limiting", "cwe": "770", "tier": "mechanical", "probe": "metered probe bursts"},
    {"id": "subdomain_takeover", "name": "Subdomain takeover", "cwe": "350", "tier": "mechanical", "probe": "dangling CNAME check"},
    {"id": "upload_bypass", "name": "Upload validation bypass", "cwe": "434", "tier": "mechanical", "probe": "S2 ladder + parser matrix"},
    # ---- heuristic: surfaced by probes, confirmed via validator ----
    {"id": "race_condition", "name": "Race condition (single-event)", "cwe": "362", "tier": "heuristic", "probe": "parallel tamper burst + timing"},
    {"id": "business_logic_pricing", "name": "Price/quantity/currency logic", "cwe": "840", "tier": "heuristic", "probe": "tamper:value + canary"},
    {"id": "workflow_bypass", "name": "Workflow / step bypass", "cwe": "841", "tier": "heuristic", "probe": "state_change diffing"},
    {"id": "coupon_abuse", "name": "Coupon / refund abuse", "cwe": "840", "tier": "heuristic", "probe": "tamper:value + state"},
    {"id": "oauth_flow_flaw", "name": "OAuth flow flaw", "cwe": "303", "tier": "heuristic", "probe": "tamper:identity + redirect diffs"},
    {"id": "password_reset_flaw", "name": "Password reset flaw", "cwe": "640", "tier": "heuristic", "probe": "differential + OOB"},
    {"id": "mfa_gap", "name": "MFA enforcement gap", "cwe": "308", "tier": "heuristic", "probe": "auth-context matrix"},
    {"id": "cache_deception", "name": "Web cache deception", "cwe": "441", "tier": "heuristic", "probe": "path variants + cache headers"},
    {"id": "request_smuggling", "name": "Request smuggling (differential)", "cwe": "444", "tier": "heuristic", "probe": "timing differential (careful, budgeted)"},
    {"id": "prototype_pollution", "name": "Prototype pollution (client)", "cwe": "1321", "tier": "heuristic", "probe": "param ladder + JS review"},
    {"id": "upload_parser_confusion", "name": "Parser confusion on ingest", "cwe": "436", "tier": "heuristic", "probe": "polyglot ladders"},
    {"id": "api_versioning_gap", "name": "Old API version still live", "cwe": "1104", "tier": "heuristic", "probe": "version walk"},
    {"id": "shadow_endpoint", "name": "Shadow / undocumented endpoint", "cwe": "200", "tier": "heuristic", "probe": "param_discover + JS mining"},
    {"id": "clickjacking", "name": "Clickjacking (frameable state change)", "cwe": "1021", "tier": "heuristic", "probe": "passive header check"},
    # ---- hypothesis_only: the novelty loop owns these ----
    {"id": "parser_confusion", "name": "Cross-parser differential behavior", "cwe": "436", "tier": "hypothesis_only", "probe": "novelty loop"},
    {"id": "cache_key_ambiguity", "name": "Cache-key ambiguity", "cwe": "441", "tier": "hypothesis_only", "probe": "novelty loop"},
    {"id": "header_normalization_diff", "name": "Header normalization divergence", "cwe": "436", "tier": "hypothesis_only", "probe": "novelty loop"},
    {"id": "double_decode_injection", "name": "Double-decode injection windows", "cwe": "177", "tier": "hypothesis_only", "probe": "novelty loop"},
    {"id": "state_machine_abuse", "name": "Multi-endpoint state machine abuse", "cwe": "841", "tier": "hypothesis_only", "probe": "novelty loop"},
    {"id": "spec_divergence", "name": "Spec-vs-implementation divergence", "cwe": "288", "tier": "hypothesis_only", "probe": "novelty loop"},
]

_BY_ID = {c["id"]: c for c in CLASSES}


def matrix() -> dict:
    by_tier = {t: [c["id"] for c in CLASSES if c["tier"] == t] for t in TIERS}
    return {"total": len(CLASSES), "tiers": {t: len(v) for t, v in by_tier.items()},
            "classes": CLASSES, "by_tier": by_tier}


def get(class_id: str) -> dict | None:
    return _BY_ID.get(class_id)


def _coverage_cells(coverage: dict) -> dict[str, dict]:
    """Tolerant read: coverage.json shapes vary; find the class-keyed cells."""
    for key in ("classes", "cells", "vuln_classes"):
        v = coverage.get(key)
        if isinstance(v, dict) and v:
            return v
    out = {}
    for v in (coverage.get("endpoints") or {}).values() if isinstance(coverage.get("endpoints"), dict) else []:
        if isinstance(v, dict):
            for cid, cell in (v.get("classes") or {}).items():
                out.setdefault(cid, {"tested": 0, "n_a": 0})
                st = str(cell.get("status", "")) if isinstance(cell, dict) else str(cell)
                if st.startswith("n_a"):
                    out[cid]["n_a"] += 1
                elif st in ("tested", "complete", "hit"):
                    out[cid]["tested"] += 1
    return out


def status(coverage: dict) -> dict:
    cells = _coverage_cells(coverage or {})
    rows = []
    for c in CLASSES:
        cell = cells.get(c["id"]) or {}
        tested, n_a = int(cell.get("tested", 0) or 0), int(cell.get("n_a", 0) or 0)
        rows.append({"id": c["id"], "tier": c["tier"], "cwe": c["cwe"],
                     "state": "tested" if tested else ("n_a(justified)" if n_a else "untested"),
                     "tested": tested, "n_a": n_a})
    covered = sum(1 for r in rows if r["state"] != "untested")
    return {"total": len(CLASSES), "covered": covered, "untested": len(CLASSES) - covered,
            "rows": rows,
            "note": "untested is legal only with an n_a(justification) in coverage — "
                    "silently skipped classes fail the closure gate"}


def gaps(coverage: dict) -> list[str]:
    """Untested classes for cycle prompts: mechanical first, then heuristic."""
    st = status(coverage)
    rank = {"mechanical": 0, "heuristic": 1, "hypothesis_only": 2}
    untested = [r for r in st["rows"] if r["state"] == "untested"]
    untested.sort(key=lambda r: (rank.get(r["tier"], 9), r["id"]))
    return [f"{r['id']} ({r['tier']}, CWE-{r['cwe']})" for r in untested]
