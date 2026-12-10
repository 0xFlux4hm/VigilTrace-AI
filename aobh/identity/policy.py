#!/usr/bin/env python3
"""policy.py — PlatformPolicyRegistry: the pre-approved platform list.

The operator pre-approves platforms for automated account work (work order
Part 4: "explicitly pre-approved platforms"). The registry is the ONLY gate the
RegistrationAgent consults: a platform absent from it is refused with an honest
BLOCKED envelope — default-deny, fail-closed.

Rules per platform (all operator-set):
  allow_registration   registration may be automated at all
  allow_auto_verify    ordinary email verification may be completed automatically
  captcha_expected     the signup flow is known to include a CAPTCHA — the
                       RegistrationAgent still NEVER solves/bypasses it; the flag
                       just lets it park the account as waiting_external sooner
  phone_required       known to need phone verification — auto-registration is
                       out of reach; record only, hand off to the operator
  max_accounts         per-platform cap (enforced against the registry)
State: identity_policies.json in the engagement dir (operator data, not secret).
"""
from __future__ import annotations

import json
import time
from pathlib import Path

RULE_KEYS = ("allow_registration", "allow_auto_verify", "captcha_expected",
             "phone_required", "max_accounts", "notes")


class PolicyError(Exception):
    def __init__(self, error: str, hint: str = ""):
        super().__init__(error)
        self.error, self.hint = error, hint


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + "Z"


class PlatformPolicyRegistry:
    def __init__(self, engagement_dir: str | Path):
        self.dir = Path(engagement_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.path = self.dir / "identity_policies.json"

    def _load(self) -> dict:
        if not self.path.exists():
            return {"platforms": {}}
        try:
            return json.loads(self.path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            return {"platforms": {}}

    def _save(self, doc: dict) -> None:
        tmp = self.path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(doc, indent=1, ensure_ascii=False), encoding="utf-8")
        tmp.replace(self.path)

    # ---------- operator actions ----------

    def approve(self, platform: str, rules: dict | None = None,
                authorization_reference: str = "") -> dict:
        """Pre-approve a platform. Requires an operator reference citing where
        permission comes from — the same citation law ATAP create_account uses."""
        platform = (platform or "").strip().lower()
        if not platform:
            raise PolicyError("platform required", "e.g. 'scanme.nmap.org' or 'program-x.staging.example.com'")
        if len(authorization_reference or "") < 10:
            raise PolicyError("authorization_reference required",
                              "Cite the pre-approval (who authorized this platform for automated "
                              "registration, and where that permission is written down). "
                              "No reference — no approval.")
        doc = self._load()
        entry = {"platform": platform,
                 "allow_registration": bool((rules or {}).get("allow_registration", True)),
                 "allow_auto_verify": bool((rules or {}).get("allow_auto_verify", True)),
                 "captcha_expected": bool((rules or {}).get("captcha_expected", False)),
                 "phone_required": bool((rules or {}).get("phone_required", False)),
                 "max_accounts": max(1, min(10, int((rules or {}).get("max_accounts", 3)))),
                 "notes": str((rules or {}).get("notes", ""))[:300],
                 "authorization_reference": authorization_reference[:300],
                 "approved_at": _now()}
        doc["platforms"][platform] = entry
        self._save(doc)
        return entry

    # ---------- agent-side checks ----------

    def check(self, platform: str) -> dict:
        platform = (platform or "").strip().lower()
        entry = self._load()["platforms"].get(platform)
        if entry is None:
            return {"approved": False, "platform": platform,
                    "reason": "platform is not pre-approved (default-deny)",
                    "hint": "The operator pre-approves platforms via identity_policy action=approve "
                            "with an authorization_reference. Until then this platform is BLOCKED "
                            "for automated registration — no probing, no signup attempts.",
                    "lifecycle_state": "BLOCKED"}
        return {"approved": True, "platform": platform, **{k: entry[k] for k in RULE_KEYS if k in entry},
                "approved_at": entry.get("approved_at", "")}

    def list(self) -> dict:
        return {"platforms": sorted(self._load()["platforms"].values(),
                                    key=lambda e: e["platform"])}
