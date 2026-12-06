"""playbook.py — veteran pattern data + prioritization (Layer: judgment).

``PLAYBOOK`` maps feature types to the bug classes a veteran expects there,
the probes worth running first and the traps worth naming. ``prioritize``
scores a surface inventory into a hit-list: impact x likelihood against
effort, with veteran bonuses (money paths, ID-like params, authenticated
state). Output is a ranked queue with reasons — the thing a fresh session or
a daemon cycle reads before choosing where to spend its budget.

This is judgment, not law: scores open doors, the sequence gates decide what
actually runs.
"""
from __future__ import annotations

PLAYBOOK: dict[str, dict] = {
    "payment_checkout": {
        "keywords": ("pay", "checkout", "cart", "order", "invoice", "charge", "currency", "price"),
        "classes": ("business_logic_pricing", "coupon_abuse", "race_condition", "mass_assignment"),
        "first_probes": ("tamper price/qty/currency to -1, 0, 0.0001, negatives, huge",
                         "tamper value fields while replaying: total vs line-item consistency",
                         "parallel tamper burst on redeem/apply endpoints (single-event race)"),
        "watch_out": "never complete a real purchase — stop at the state_change diff; "
                     "confirm through canary accounts only",
    },
    "auth_session": {
        "keywords": ("login", "signin", "auth", "session", "jwt", "token", "otp", "mfa", "2fa",
                     "password", "forgot", "reset"),
        "classes": ("jwt_flaws", "password_reset_flaw", "mfa_gap", "privilege_escalation", "idor"),
        "first_probes": ("JWT: alg none / HS256-vs-RS256 swap / kid path injection / no verify",
                         "reset flow: differential on host header, tampered reset token param",
                         "MFA: step-skip replay of post-2FA URLs, remember-device tamper"),
        "watch_out": "lockouts end your session — cap attempts, prefer token analysis over guessing",
    },
    "sso_oauth": {
        "keywords": ("oauth", "sso", "saml", "openid", "authorize", "redirect_uri", "callback", "state"),
        "classes": ("oauth_flow_flaw", "open_redirect", "privilege_escalation"),
        "first_probes": ("redirect_uri tamper: add params, swap scheme, path traversal variants",
                         "state/code param replay across accounts (canary A/B)",
                         "implicit-flow token leakage via Referer on client pages"),
        "watch_out": "replay only with your own canary accounts — never touch real users' codes",
    },
    "file_upload": {
        "keywords": ("upload", "import", "attachment", "avatar", "file", "media", "image"),
        "classes": ("upload_bypass", "upload_parser_confusion", "path_traversal", "ssrf_blind"),
        "first_probes": ("extension/content-type/magic-byte ladder on one variable per probe",
                         "SVG/HTML/PDF polyglots for stored XSS in viewers",
                         "archive imports for path traversal entries; URLs inside docs for blind SSRF (OOB first)"),
        "watch_out": "OOB register before any fetch-a-URL payload; delete your uploads at close-out",
    },
    "admin_panel": {
        "keywords": ("admin", "manage", "dashboard", "internal", "backoffice", "staff", "console"),
        "classes": ("privilege_escalation", "idor", "mass_assignment", "shadow_endpoint"),
        "first_probes": ("role/permission field tamper on profile and admin API bodies",
                         "admin verb/URL walk under the user's own session (403 vs 404 mapping)",
                         "param_discover for debug/impersonate/act-as parameters"),
        "watch_out": "impersonation tests only on canary accounts you created",
    },
    "graphql": {
        "keywords": ("graphql", "gql", "graphiql"),
        "classes": ("graphql_introspection", "bola", "mass_assignment", "rate_limit_absent"),
        "first_probes": ("introspection query; if blocked, field-suggestion probing and GET-based reuse",
                         "object-id tamper across nodes (canary A session, B object ids)",
                         "mutations with extra/unknown fields for mass assignment"),
        "watch_out": "batched queries multiply rate-limit absence — meter your own bursts",
    },
    "webhook_integration": {
        "keywords": ("webhook", "callback", "integration", "api-key", "connect", "notify-url"),
        "classes": ("ssrf_blind", "info_disclosure", "race_condition"),
        "first_probes": ("webhook URL to OOB canary, then internal-host canary paths (metadata canary only)",
                         "signature validation: accept-replay of a captured event (your own)",
                         "secret-in-URL review on your own webhook config (report-only)"),
        "watch_out": "cred_metadata_policy: detect reachability, never exfiltrate contents",
    },
    "profile_account": {
        "keywords": ("profile", "account", "settings", "user", "email", "invite", "member", "team"),
        "classes": ("idor", "bola", "mass_assignment", "privilege_escalation"),
        "first_probes": ("identity params (user_id, account_id, team_id) tamper with canary B ids",
                         "email/role fields mass-assignment on signup and profile-update bodies",
                         "team/tenant switch headers (X-Org-Id style) tamper"),
        "watch_out": "canary law: A's session, B's object, or it stays suspected",
    },
    "search_filter": {
        "keywords": ("search", "filter", "query", "sort", "list", "page", "q="),
        "classes": ("reflected_xss", "sqli_boolean", "sqli_error", "info_disclosure"),
        "first_probes": ("reflection context check before payloads (extract_parameters)",
                         "boolean pairs with res_diff, then error-based ladders",
                         "sort/order field tamper for ORM-level errors"),
        "watch_out": "search is the loudest endpoint — watch WAF blocks and budget early",
    },
    "export_report": {
        "keywords": ("export", "download", "report", "csv", "pdf", "print", "dump"),
        "classes": ("path_traversal", "idor", "ssrf_blind", "info_disclosure"),
        "first_probes": ("export-id tamper across canary accounts (B's export, A's session)",
                         "template/filename params for traversal and injection into generated files",
                         "async-export job replay for state_change"),
        "watch_out": "generated files often embed other tenants' data — confirm with canaries",
    },
    "messaging_notify": {
        "keywords": ("message", "notify", "mail", "invite", "share", "comment", "post", "feed"),
        "classes": ("stored_xss", "idor", "workflow_bypass"),
        "first_probes": ("stored payload ladder in message/comment bodies, view as canary B",
                         "message-id tamper across tenants (canary law)",
                         "notification-state tamper (read/unread, visibility) for state_change"),
        "watch_out": "stored payloads poison shared views — keep payloads marked, clean up",
    },
    "api_versioned": {
        "keywords": ("/api/", "v1", "v2", "v3", "rest", "rpc"),
        "classes": ("api_versioning_gap", "bola", "shadow_endpoint", "rate_limit_absent"),
        "first_probes": ("version walk: old versions on new payloads (authz often newer than handlers)",
                         "method swap GET/POST/PUT on the same path with the same body",
                         "JS-mined endpoint list vs sitemap — the missing ones are the queue"),
        "watch_out": "old-version 200s on new-object ids are your BOLA hunt, not a finding yet",
    },
    "render_preview": {
        "keywords": ("preview", "render", "html", "template", "wysiwyg", "markdown", "pdf"),
        "classes": ("ssti", "stored_xss", "ssrf_blind", "upload_parser_confusion"),
        "first_probes": ("template syntax ladder {{7*7}} ${7*7} <%= 7*7 %> one variable per probe",
                         "HTML/CSS/iframe allowance review in preview bodies (stored XSS)",
                         "URL-fetch features inside preview → OOB canary first"),
        "watch_out": "renderers often run privileged — prove impact with canaries, not claim volume",
    },
}

_MONEY = ("price", "amount", "total", "balance", "currency", "coupon", "refund", "discount",
          "pay", "checkout", "billing", "invoice", "wallet", "credit")
_IDLIKE = ("id", "uid", "uuid", "user_id", "account_id", "order_id", "org_id", "team_id",
           "invoice_id", "doc_id", "file_id", "message_id", "token")


def classify(url: str, text: str = "") -> str:
    """Best-matching feature type for a URL (and any snippet), '' if none."""
    blob = (url + " " + (text or "")).lower()
    best, score = "", 0
    for ftype, spec in PLAYBOOK.items():
        # distinct hits weighted by keyword length: longer (more specific)
        # matches win, so '/api/v2/graphql' lands on graphql (10) over the
        # generic api_versioned (7), and 'oauth/authorize' lands on sso_oauth
        s = sum(len(k) for k in spec["keywords"] if k in blob)
        if s > score:
            best, score = ftype, s
    return best


def _params_of(item: dict) -> list[str]:
    params = item.get("params")
    if isinstance(params, list):
        return [str(p).lower() for p in params]
    if isinstance(params, str) and params:
        return [p.strip().lower() for p in params.replace("?", "&").split("&") if p.strip()]
    return []


def prioritize(surface: list[dict]) -> list[dict]:
    """Score a surface inventory into a ranked hit-list with reasons.

    Each item: {url, params?, authenticated?, hints?}. Deterministic: ties
    break by url so daemon cycles and human runs agree.
    """
    ranked = []
    for item in surface or []:
        url = str(item.get("url") or "").strip()
        if not url:
            continue
        ftype = classify(url, str(item.get("hints") or ""))
        spec = PLAYBOOK.get(ftype)
        reasons: list[str] = []
        if spec:
            impact, likelihood, effort = 3, 3, 2
        else:
            impact, likelihood, effort = 2, 2, 3
        if spec:
            reasons.append(f"feature={ftype} -> classes {', '.join(spec['classes'][:3])}")
        params = _params_of(item)
        if params:
            impact += 1
            reasons.append(f"parameterized ({len(params)} params)")
        id_hits = [p for p in params if any(p == k or p.endswith("_" + k) for k in _IDLIKE)]
        if id_hits:
            likelihood += 2
            reasons.append(f"ID-like params: {', '.join(sorted(set(id_hits))[:4])}")
        blob = url.lower()
        money = [k for k in _MONEY if k in blob]
        if money:
            impact += 2
            likelihood += 1
            reasons.append(f"money path ({', '.join(sorted(set(money))[:4])})")
        if item.get("authenticated"):
            likelihood += 1
            reasons.append("authenticated context available")
        if not spec and not params:
            effort += 1
        score = impact * 2 + likelihood * 1.5 - effort
        ranked.append({"url": url, "feature": ftype or "generic",
                       "impact": min(impact, 5), "likelihood": min(likelihood, 5),
                       "effort": min(effort, 5), "score": round(score, 1),
                       "first_probes": list(spec["first_probes"]) if spec else [],
                       "reasons": reasons})
    ranked.sort(key=lambda r: (-r["score"], r["url"]))
    for i, r in enumerate(ranked, 1):
        r["rank"] = i
    return ranked


def lookup(feature: str) -> dict | None:
    f = (feature or "").strip().lower()
    if f in PLAYBOOK:
        return {"feature": f, **PLAYBOOK[f]}
    best = classify(f)
    if best:
        return {"feature": best, **PLAYBOOK[best]}
    return None
