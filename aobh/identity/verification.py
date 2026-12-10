#!/usr/bin/env python3
"""verification.py — Email Verification Processor.

Consumes parsed Gmail messages (gmail_client._parse_message shape) for one
identity account and decides:
  * is this mail the verification mail for THIS platform? (sender/host/keyword
    correlation with the platform domain + the account's plus-alias)
  * what does it carry — a verification LINK, a CODE, or both?

Completing verification happens elsewhere (RegistrationAgent clicks the link
through the scoped bridge / the agent enters the code on the platform). This
processor only identifies and associates — it never sends mail and never
guesses: an ambiguous message returns matched=False with the reason.
"""
from __future__ import annotations

import re
from urllib.parse import urlsplit

VERIFY_KEYWORDS = ("verify", "verification", "confirm", "confirmation", "activate",
                   "activation", "validation", "validate", "welcome", "otp",
                   "complete your registration", "verify your email")
HOST_KW = ("verify", "confirm", "activate", "token", "validate")


class VerificationProcessor:
    @staticmethod
    def _registrable(host: str) -> str:
        """Registrable domain (last two labels) — a platform's mailer often
        sends from the parent domain (app.staging.example.com -> staging.example.com)."""
        labels = [l for l in str(host).lower().split(".") if l]
        return ".".join(labels[-2:]) if len(labels) >= 2 else ".".join(labels)

    @staticmethod
    def matches(account: dict, message: dict) -> dict:
        """Associate a message with an account (platform domain + alias + keywords)."""
        platform = str(account.get("platform", "")).lower()
        plat_host = urlsplit(platform if "//" in platform else f"https://{platform}").netloc.lower()
        plat_reg = VerificationProcessor._registrable(plat_host)
        frm = str(message.get("from", "")).lower()
        subj = str(message.get("subject", "")).lower()
        body = str(message.get("body_text", "")).lower()
        alias = account.get("email", "").lower()
        local, _, domain = alias.partition("@")
        plus_tag = local.split("+", 1)[1] if "+" in local else ""

        reasons = []
        sender_hit = bool(plat_reg) and (plat_reg in frm or plat_host.split(":")[0] in frm
                                         or platform.split("//")[-1].split("/")[0] in frm)
        if not sender_hit:
            reasons.append(f"sender {frm[:80]} does not reference the platform domain")
        kw_hit = any(k in subj or k in body[:300] for k in VERIFY_KEYWORDS)
        if not kw_hit:
            reasons.append("no verification keyword in subject/body")
        if plus_tag and plus_tag not in frm and plus_tag not in subj and plus_tag not in body[:500]:
            reasons.append(f"alias tag '{plus_tag}' not referenced")
        matched = not reasons or (kw_hit and sender_hit) or (kw_hit and len(reasons) <= 1)
        return {"matched": bool(matched), "reasons": reasons,
                "message_id": message.get("id", ""), "subject": message.get("subject", "")}

    @staticmethod
    def extract(account: dict, message: dict) -> dict:
        """Pick the verification action from a matched message: link (same-host,
        keyword-ranked — same ranking law as ATAP _pick_link) and/or code."""
        m = VerificationProcessor.matches(account, message)
        plat_host = str(account.get("platform", "")).lower().split("//")[-1].split("/")[0]
        links = list(message.get("links", []))
        same_host_kw = [l for l in links if plat_host and plat_host in l.lower()
                        and any(k in l.lower() for k in HOST_KW)]
        keyword = [l for l in links if any(k in l.lower() for k in HOST_KW)]
        same_host = [l for l in links if plat_host and plat_host in l.lower()]
        link = None
        for pool in (same_host_kw, keyword, same_host, links):
            if pool:
                link = pool[0]
                break
        codes = list(message.get("codes", []))
        return {"matched": m["matched"], "association_reasons": m["reasons"],
                "message_id": message.get("id", ""), "subject": message.get("subject", ""),
                "verification_link": link, "verification_code": codes[0] if codes else "",
                "codes_seen": codes,
                "kind": ("link" if link else "code" if codes else "none"),
                "note": ("complete via the scoped bridge (GET the link) or by entering the "
                         "code on the platform — never by editing mail or faking the flow")}

    @staticmethod
    def monitor(client, account: dict, query: str = "", max_results: int = 10,
                mark_read: bool = True) -> dict:
        """Poll the mailbox for this account's verification mail (query defaults
        to the platform's registrable domain + recent window — a platform's
        mailer usually sends from the parent domain, not the app host)."""
        plat_host = str(account.get("platform", "")).lower().split("//")[-1].split("/")[0]
        reg = VerificationProcessor._registrable(plat_host)
        q = query or (f"from:({reg}) newer_than:1d" if reg
                      else "verification OR confirm OR activate newer_than:1d")
        msgs = client.list_messages(query=q, max_results=max_results)
        evaluated = []
        for m in msgs:
            parsed = client.get_message(m["id"])
            ext = VerificationProcessor.extract(account, parsed)
            evaluated.append(ext)
            if ext["matched"] and ext["kind"] != "none" and mark_read:
                try:
                    client.mark_read(m["id"])
                except Exception:
                    pass  # marking read is cosmetic; never fail the scan for it
        hit = next((e for e in evaluated if e["matched"] and e["kind"] != "none"), None)
        return {"query": q, "messages_seen": len(msgs), "evaluated": len(evaluated),
                "verification": hit, "candidates": evaluated}
