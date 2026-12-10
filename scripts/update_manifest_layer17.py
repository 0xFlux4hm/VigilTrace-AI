#!/usr/bin/env python3
"""update_manifest_layer17.py — add the Layer 16/17 tool groups to tools.json.

Idempotent: adds group "agents" (4 pipeline tools, schemas from
aobh.orchestrator.agents.AGENTS_TOOLS) and group "identity" (7 tools, schemas
from aobh.identity.tools.IDENTITY_TOOLS), then recomputes meta.surface,
meta.groups, groups_count and reorders the group list alphabetically. The
manifest stays the single source of truth (registry.manifest() validates the
surface count on every load; both new groups drift-check against these very
schema lists at register() time).
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

MANIFEST = ROOT / "aobh" / "tools" / "tools.json"

from aobh.orchestrator.agents import AGENTS_TOOLS          # noqa: E402
from aobh.identity.tools import IDENTITY_TOOLS             # noqa: E402

NEW_GROUPS = {"agents": AGENTS_TOOLS, "identity": IDENTITY_TOOLS}


def main() -> int:
    doc = json.loads(MANIFEST.read_text(encoding="utf-8"))
    existing = {t["name"] for t in doc["tools"]}
    added = refreshed = 0
    for group, tools in NEW_GROUPS.items():
        for t in tools:
            entry = {"name": t["name"], "group": group,
                     "description": t["description"],
                     "inputSchema": t["inputSchema"]}
            if t.get("example"):
                entry["example"] = t["example"]
            if t.get("returns"):
                entry["returns"] = t["returns"]
            if t["name"] in existing:
                # managed group: refresh the entry from the engine schema (the
                # single source of truth) so the manifest stays in lockstep
                # with the code when a schema grows (e.g. redirect_uri)
                for i, e in enumerate(doc["tools"]):
                    if e["name"] == t["name"]:
                        doc["tools"][i] = entry
                        break
                refreshed += 1
                continue
            doc["tools"].append(entry)
            existing.add(t["name"])
            added += 1
    names = [t["name"] for t in doc["tools"]]
    assert len(names) == len(set(names)), "duplicate tool names in manifest"
    groups: dict[str, dict] = {}
    for t in doc["tools"]:
        g = groups.setdefault(t["group"], {"count": 0, "tools": []})
        g["count"] += 1
        g["tools"].append(t["name"])
    doc["meta"]["groups"] = {k: groups[k] for k in sorted(groups)}
    doc["meta"]["groups_count"] = len(groups)
    doc["meta"]["surface"] = len(doc["tools"])
    doc["meta"]["version"] = "1.1.0"
    doc["meta"]["layer17"] = (
        "Layer 16 (aobh.orchestrator.agents): the 10-agent mission pipeline — "
        "structured handoffs (handoffs.jsonl), acceptance-criteria evaluation "
        "(completion is evaluated, not declared), adaptive returns with a "
        "stagnation guard, event-resume for parked tasks, restart recovery. "
        "Layer 17 (aobh.identity): the Account & Identity Agent — official Gmail "
        "API over OAuth 2.0 (gmail.modify), multi-mailbox manager (encrypted "
        "tokens), pre-approved-platform policy registry (default-deny), the "
        "UNREGISTERED->...->ACTIVE account lifecycle in an encrypted registry, "
        "email verification processing, session liveness with REAUTH_REQUIRED "
        "handling, and identity handoffs into the pipeline transcript. NO "
        "CAPTCHA/anti-bot circumvention; no duplicate accounts; no limit evasion.")
    MANIFEST.write_text(json.dumps(doc, indent=1, ensure_ascii=False) + "\n",
                        encoding="utf-8")
    print(f"added {added}, refreshed {refreshed}; surface={doc['meta']['surface']} "
          f"groups={doc['meta']['groups_count']}")
    print({g: v["count"] for g, v in doc["meta"]["groups"].items()})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
