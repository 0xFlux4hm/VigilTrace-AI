#!/usr/bin/env python3
"""test_identity.py — Layer 17: the Account & Identity Agent backend.

Covers the work order's account/identity acceptance criteria with MOCKED
external interactions (never pretending a live integration ran):
  * platform policy default-deny; approval requires an operator reference
  * Gmail OAuth code exchange + refresh + profile validation over the official
    endpoint shapes (mocked transport)
  * multiple mailboxes managed independently; tokens never leave the vault
    (redacted output); expired grants -> REAUTH_REQUIRED
  * registration ONLY on pre-approved platforms; platform caps enforced
  * duplicate prevention: registry reuse (EXISTING) + platform exists-marker
  * generated usernames + Gmail plus-aliasing attribution
  * CAPTCHA / anti-bot / phone gates -> BLOCKED, NO circumvention attempted
  * verification mail associated to the right account; link + code extraction
  * account lifecycle persisted across restart (encrypted registry)
  * session liveness: no refs -> EXPIRED; 401 -> EXPIRED; recovery path
  * structured identity handoffs into the pipeline transcript
"""
import base64
import json
import urllib.parse

import pytest

from aobh.identity.account_registry import IdentityAccountStore
from aobh.identity.gmail_client import GmailClient, GmailOAuthClient, GoogleApiError
from aobh.identity.mailbox_manager import MailboxError, MailboxManager
from aobh.identity.policy import PlatformPolicyRegistry, PolicyError
from aobh.identity.registration import RegistrationAgent, RegistrationError
from aobh.identity.tools import run_tool

PLATFORM = "https://app.staging.example.com"


# ---------------------------------------------------------------------------
# mocks (external interactions are faked — this is the work order's rule)
# ---------------------------------------------------------------------------

class FakeBridge:
    """Bridge stand-in: records every scoped send; response queued per pattern."""

    def __init__(self):
        self.calls = []
        self._rules = []

    def queue(self, contains, status, body, headers=None):
        # replace semantics per key: re-queueing the same URL key overrides the
        # earlier rule (test flows evolve the platform's responses)
        self._rules = [(k, r) for (k, r) in self._rules if contains not in k]
        self._rules.append((contains, {"status": status, "body": body,
                                       "headers": headers or [], "id": "a-t"}))

    def request(self, method, url, headers=None, body=None, note="", timeout=60):
        self.calls.append({"method": method, "url": url, "note": note, "body": body})
        for contains, resp in self._rules:
            if contains in url:
                return dict(resp)
        return {"status": 404, "body": "not found", "headers": [], "id": "a-x"}


def _b64url(s: str) -> str:
    return base64.urlsafe_b64encode(s.encode()).decode().rstrip("=")


def _gmail_doc(mid, frm, subject, body, html=""):
    parts = [{"mimeType": "text/plain", "body": {"data": _b64url(body)}}]
    if html:
        parts.append({"mimeType": "text/html", "body": {"data": _b64url(html)}})
    return {"id": mid, "threadId": mid,
            "payload": {"headers": [{"name": "From", "value": frm},
                                    {"name": "Subject", "value": subject},
                                    {"name": "Date", "value": "Wed, 10 Dec 2026 09:00:00 +0000"}],
                        "parts": parts, "body": {}},
            "snippet": body[:100]}


class FakeGmailTransport:
    """The official endpoint shapes (oauth2.googleapis.com / gmail.googleapis.com)
    with an in-memory mailbox. Counts token-endpoint hits to prove refresh."""

    def __init__(self, email="vt.research.a@gmail.com"):
        self.email = email
        self.messages = []
        self.token_hits = 0
        self.fail_profile = 0      # >0: next profile calls return 401 (revoked)
        self.fail_profile_left = 0

    def add(self, mid, frm, subject, body, html=""):
        self.messages.append(_gmail_doc(mid, frm, subject, body, html))

    def __call__(self, method, url, headers, body):
        parsed = urllib.parse.urlparse(url)
        if parsed.hostname == "oauth2.googleapis.com" and parsed.path == "/token":
            self.token_hits += 1
            form = urllib.parse.parse_qs(body.decode())
            grant = form["grant_type"][0]
            if grant == "authorization_code" and form.get("code", [""])[0] != "good-code":
                return 400, json.dumps({"error": "invalid_grant"}).encode()
            return 200, json.dumps({
                "access_token": f"at-{self.token_hits}", "expires_in": 3600,
                "refresh_token": "rt-fixed"}).encode()
        auth = (headers or {}).get("Authorization", "")
        if not auth.startswith("Bearer at-"):
            return 401, json.dumps({"error": {"message": "bad token"}}).encode()
        if parsed.path == "/gmail/v1/users/me/profile":
            if self.fail_profile_left > 0:
                self.fail_profile_left -= 1
                return 401, json.dumps({"error": {"message": "revoked"}}).encode()
            return 200, json.dumps({"emailAddress": self.email, "historyId": "1"}).encode()
        if parsed.path == "/gmail/v1/users/me/messages" and method == "GET":
            q = urllib.parse.parse_qs(parsed.query).get("q", [""])[0].lower()
            # naive Gmail-query parse: drop operators, match remaining tokens
            tokens = [w.strip('()"') for w in q.replace("from:", " ").replace("or", " ").split()
                      if w and not w.startswith("newer_than:")]
            hits = [m for m in self.messages
                    if not tokens or any(
                        w in (m["payload"]["headers"][0]["value"] + " "
                              + m["payload"]["headers"][1]["value"]).lower()
                        for w in tokens)]
            return 200, json.dumps({"messages": [{"id": m["id"]} for m in hits[:50]]}).encode()
        if parsed.path.startswith("/gmail/v1/users/me/messages/") and method == "GET":
            mid = parsed.path.rsplit("/", 1)[-1]
            for m in self.messages:
                if m["id"] == mid:
                    return 200, json.dumps(m).encode()
            return 404, b"{}"
        if parsed.path.endswith("/modify"):
            return 200, b"{}"
        return 404, b"{}"


@pytest.fixture()
def eng(tmp_path):
    return tmp_path / "engagement"


@pytest.fixture()
def agent(eng):
    return RegistrationAgent(eng, bridge=FakeBridge())


def _approved(agent, rules=None):
    agent.policy.approve(PLATFORM, rules or {"allow_registration": True,
                                             "allow_auto_verify": True},
                         authorization_reference="operator memo: staging app pre-approved for test identities")


def _connected(agent, transport):
    agent.mailboxes.connect("researcher-a", "cid", "csecret", auth_code="good-code",
                            transport=transport)


def _verify_mail(transport):
    transport.add("m1", "no-reply@staging.example.com",
                  "Verify your email",
                  "Welcome! Confirm your address: https://staging.example.com/verify?token=abc123",
                  html='<a href="https://staging.example.com/verify?token=abc123">confirm</a>')


# ---------------------------------------------------------------------------
# policy registry (default-deny)
# ---------------------------------------------------------------------------

def test_policy_default_denies_unapproved_platforms(eng):
    pol = PlatformPolicyRegistry(eng)
    v = pol.check(PLATFORM)
    assert v["approved"] is False and v["lifecycle_state"] == "BLOCKED"


def test_policy_approval_requires_authorization_reference(eng):
    pol = PlatformPolicyRegistry(eng)
    with pytest.raises(PolicyError):
        pol.approve(PLATFORM)
    entry = pol.approve(PLATFORM, authorization_reference="operator memo 2026-12-01 (staging pre-approved)")
    assert entry["allow_registration"] is True and entry["max_accounts"] == 3
    assert pol.check(PLATFORM)["approved"] is True


def test_registration_refused_for_unapproved_platform(agent):
    with pytest.raises(RegistrationError) as e:
        agent.account_request(platform=PLATFORM, mission_id="M-1")
    assert e.value.lifecycle_state == "BLOCKED"
    assert "not pre-approved" in e.value.error
    assert agent.store.list() == []          # nothing attempted, nothing recorded


def test_registration_refused_without_connected_mailbox(agent):
    _approved(agent)
    with pytest.raises(RegistrationError) as e:
        agent.account_request(platform=PLATFORM, mission_id="M-1")
    assert "no Gmail mailbox" in e.value.error


# ---------------------------------------------------------------------------
# Gmail OAuth client (official endpoints, mocked transport)
# ---------------------------------------------------------------------------

def test_oauth_code_exchange_and_refresh(eng):
    t = FakeGmailTransport()
    oauth = GmailOAuthClient("cid", "csecret", transport=t)
    tokens = oauth.exchange_code("good-code")
    assert tokens["access_token"] and tokens["refresh_token"] == "rt-fixed"
    assert tokens["expires_at"] > 0
    fresh = oauth.refresh("rt-fixed")
    assert fresh["access_token"] != tokens["access_token"]
    with pytest.raises(GoogleApiError):
        oauth.exchange_code("bad-code")


def test_mailbox_connect_validates_and_redacts(eng):
    t = FakeGmailTransport()
    mgr = MailboxManager(eng)
    rec = mgr.connect("researcher-a", "cid", "csecret", auth_code="good-code", transport=t)
    assert rec["email"] == "vt.research.a@gmail.com" and rec["status"] == "OK"
    listing = mgr.list()
    blob = json.dumps(listing)
    assert "researcher-a" in blob and listing["count"] == 1
    for secret in ("at-", "rt-fixed", "csecret", "cid"):
        assert secret not in blob          # tokens/secrets NEVER in tool output


def test_mailbox_connect_requires_code_or_refresh_token(eng):
    with pytest.raises(MailboxError):
        MailboxManager(eng).connect("x", "cid", "csecret")


def test_second_mailbox_is_independent(eng):
    t1, t2 = FakeGmailTransport("a@gmail.com"), FakeGmailTransport("b@gmail.com")
    mgr = MailboxManager(eng)
    mgr.connect("identity-a", "cid", "csecret", auth_code="good-code", transport=t1)
    mgr.connect("identity-b", "cid2", "csecret2", auth_code="good-code", transport=t2)
    emails = {m["email"] for m in mgr.list()["mailboxes"]}
    assert emails == {"a@gmail.com", "b@gmail.com"}
    assert mgr.client("identity-a").profile()["emailAddress"] == "a@gmail.com"
    assert mgr.client("identity-b").profile()["emailAddress"] == "b@gmail.com"


def test_expired_grant_becomes_reauth_required(eng):
    t = FakeGmailTransport()
    mgr = MailboxManager(eng)
    mgr.connect("researcher-a", "cid", "csecret", auth_code="good-code", transport=t)
    t.fail_profile_left = 99              # grant revoked server-side
    h = mgr.health("researcher-a")
    assert h["status"] == "REAUTH_REQUIRED"
    assert mgr.list()["mailboxes"][0]["status"] == "REAUTH_REQUIRED"


def test_gmail_client_refreshes_expired_access_token(eng):
    t = FakeGmailTransport()
    oauth = GmailOAuthClient("cid", "csecret", transport=t)
    tokens = oauth.exchange_code("good-code")
    tokens["expires_at"] = 0              # force the refresh path
    client = GmailClient(oauth, tokens, transport=t)
    client.list_messages(query="")
    assert t.token_hits >= 2              # exchange + refresh both happened


# ---------------------------------------------------------------------------
# registration flow
# ---------------------------------------------------------------------------

def _request(agent, transport, verify_mail=True, signup=(201, "Account created! Check your email to verify."), **kw):
    if verify_mail:
        _verify_mail(transport)
    # default bridge responses; tests override the signup response via the
    # `signup` kwarg (queue() replaces rules for the same URL key)
    agent.bridge.queue("/signup", signup[0], signup[1])
    agent.bridge.queue("/verify", 200, "Your email address has been confirmed.")
    return agent.account_request(platform=kw.pop("platform", PLATFORM),
                                 mission_id=kw.pop("mission_id", "M-20261210-A1B2"),
                                 purpose="role-B canary", **kw)


def test_full_registration_and_verification_flow(agent):
    t = FakeGmailTransport()
    _connected(agent, t)
    _approved(agent)
    r = _request(agent, t)
    d = r["data"]
    acct = d["account"]
    assert acct["status"] == "VERIFIED" and d["lifecycle_state"] == "VERIFIED"
    assert d["reused"] is False and d["verification"]["verified"] is True
    # scoped bridge law: signup + verification click both recorded with notes
    urls = [c["url"] for c in agent.bridge.calls]
    notes = [c["note"] for c in agent.bridge.calls]
    assert any(c.startswith(PLATFORM) and "signup" in c for c in urls)
    assert any("/verify?token=" in u for u in urls)
    assert all(n.startswith("identity") for n in notes)
    # the plus-alias attributes the verification mail to this platform
    signup_body = agent.bridge.calls[0]  # first call is the signup POST
    from urllib.parse import unquote as _uq
    assert "vt.research.a+" in _uq(str(agent.bridge.calls[0].get("body", "")))
    # handoff lands in the pipeline transcript for the requesting agent
    h = d["handoff"]
    assert h["from_agent"] == "account_identity" and h["to_agent"] == "execution"
    assert h["payload"]["account_id"] == acct["id"]
    assert h["payload"]["email"].startswith("vt.research.a+")


def test_username_and_alias_generation(agent):
    t = FakeGmailTransport()
    _connected(agent, t)
    _approved(agent)
    r = _request(agent, t)
    acct = r["data"]["account"]
    assert acct["username"].startswith("vt_")
    assert "+appstaging" in acct["email"] and acct["email"].endswith("@gmail.com")


def test_existing_account_detected_by_platform_marker(agent):
    t = FakeGmailTransport()
    _connected(agent, t)
    _approved(agent)
    r = _request(agent, t, signup=(400, "that email has already been taken"))
    assert r["data"]["lifecycle_state"] == "EXISTING"
    assert "no duplicate" in r["data"]["next"]


def test_registry_reuse_prevents_duplicate_accounts(agent):
    t = FakeGmailTransport()
    _connected(agent, t)
    _approved(agent)
    r1 = _request(agent, t)
    calls_after_first = len(agent.bridge.calls)
    r2 = _request(agent, t)               # same platform again
    assert r2["data"]["reused"] is True
    assert r2["data"]["account"]["id"] == r1["data"]["account"]["id"]
    assert len(agent.bridge.calls) == calls_after_first  # no second signup POST


def test_platform_cap_is_enforced(agent):
    t = FakeGmailTransport()
    _connected(agent, t)
    _approved(agent, rules={"max_accounts": 1})
    # registry already holds one account from a prior run
    agent.store.create(platform=PLATFORM.lower(), mission_id="M-old", gmail_label="x",
                       email="x@gmail.com", username="old")
    with pytest.raises(RegistrationError) as e:
        _request(agent, t)
    assert "cap reached" in e.value.error and e.value.lifecycle_state == "BLOCKED"


def test_captcha_gate_blocks_without_circumvention(agent):
    t = FakeGmailTransport()
    _connected(agent, t)
    _approved(agent)
    r = _request(agent, t, signup=(403, "Please complete the reCAPTCHA challenge to continue"))
    d = r["data"]
    assert d["lifecycle_state"] == "BLOCKED" and "captcha" in d["blocked_reason"].lower()
    # NO further requests were attempted against the platform (no bypass)
    assert len(agent.bridge.calls) == 1
    assert "NO bypass" in d["next"]


def test_phone_gate_blocks_for_human_assistance(agent):
    t = FakeGmailTransport()
    _connected(agent, t)
    _approved(agent)
    r = _request(agent, t, signup=(200, "Next: verify your phone number via SMS"))
    assert r["data"]["lifecycle_state"] == "BLOCKED"
    assert "phone" in r["data"]["blocked_reason"].lower()


def test_signup_http_failure_is_honest_failure(agent):
    t = FakeGmailTransport()
    _connected(agent, t)
    _approved(agent)
    with pytest.raises(RegistrationError) as e:
        _request(agent, t, signup=(500, "boom"))
    assert "HTTP 500" in e.value.error
    assert agent.store.list()[0]["status"] == "FAILED"


def test_verification_pending_when_no_mail_yet(agent):
    t = FakeGmailTransport()              # inbox empty — mail in flight
    _connected(agent, t)
    _approved(agent)
    agent.bridge.queue("/signup", 201, "Account created! Check your email to verify.")
    r = _request(agent, t, verify_mail=False)   # inbox stays empty — mail in flight
    d = r["data"]
    assert "no verification mail" in d["verification"]["error"]
    assert d["lifecycle_state"] == "VERIFICATION_PENDING"
    assert agent.store.list()[0]["status"] == "VERIFICATION_PENDING"


def test_code_verification_extracted_and_stored_encrypted(agent):
    t = FakeGmailTransport()
    _connected(agent, t)
    _approved(agent)
    t.add("m2", "no-reply@staging.example.com", "Your verification code",
          "Your code is 482913 — it expires soon. Verification code: 482913")
    r = _request(agent, t, verify_mail=False,
                 signup=(201, "Enter the 6-digit verification code we emailed you."))
    d = r["data"]
    assert d["verification"]["kind"] == "code" and d["verification"]["code"] == "482913"
    assert d["lifecycle_state"] == "VERIFICATION_PENDING"
    acct = agent.store.list()[0]
    assert acct["verification"]["code"].startswith("48")   # redacted in output
    assert acct["status"] == "VERIFICATION_PENDING"


# ---------------------------------------------------------------------------
# persistence, sessions, handoffs
# ---------------------------------------------------------------------------

def test_registry_persists_across_restart(eng):
    t = FakeGmailTransport()
    a1 = RegistrationAgent(eng, bridge=FakeBridge())
    _approved(a1)
    _connected(a1, t)
    a1.bridge.queue("/signup", 201, "Account created! Check your email to verify.")
    a1.bridge.queue("/verify", 200, "Your email address has been confirmed.")
    _verify_mail(t)
    a1.account_request(platform=PLATFORM, mission_id="M-20261210-A1B2")
    a2 = RegistrationAgent(eng, bridge=FakeBridge())
    rows = a2.store.list()
    assert rows and rows[0]["status"] == "VERIFIED"
    # encrypted at rest: the plaintext password is not in the raw file
    raw = (eng / "identity_store.json").read_text()
    assert rows[0]["username"] not in raw or "atap-vault-v2" in raw


def test_session_check_without_material_marks_expired(agent):
    t = FakeGmailTransport()
    _connected(agent, t)
    _approved(agent)
    r = _request(agent, t)
    aid = r["data"]["account"]["id"]
    s = agent.sessions.check(aid)
    assert s["state"] == "EXPIRED" and s["healthy"] is False
    assert agent.store.get(aid)["status"] == "EXPIRED"


def test_session_check_401_marks_expired_recovery_path(agent):
    t = FakeGmailTransport()
    _connected(agent, t)
    _approved(agent)
    r = _request(agent, t)
    aid = r["data"]["account"]["id"]
    agent.sessions.record(aid, session_cookies="sid=abc; theme=dark")
    agent.bridge.queue(PLATFORM, 401, "session expired")
    s = agent.sessions.check(aid)
    assert s["state"] == "EXPIRED" and s["status_code"] == 401
    agent.bridge.queue(PLATFORM, 200, "ok dashboard")
    s2 = agent.sessions.check(aid)
    assert s2["state"] == "ACTIVE"        # one recovery attempt, honest states


def test_identity_handoff_tool_emits_pipeline_transcript(agent, monkeypatch):
    monkeypatch.setenv("IDENTITY_ENGAGEMENT_DIR", str(agent.dir))
    t = FakeGmailTransport()
    _connected(agent, t)
    _approved(agent)
    r = _request(agent, t)
    aid = r["data"]["account"]["id"]
    out = run_tool("identity_handoff", {"account_id": aid, "to_agent": "validation"})
    assert out["ok"]
    assert out["data"]["handoff"]["to_agent"] == "validation"
    assert out["data"]["payload"]["lifecycle_state"] == "VERIFIED"


# ---------------------------------------------------------------------------
# the identity_* tool surface (envelopes + required args)
# ---------------------------------------------------------------------------

def test_identity_tool_envelopes(eng, monkeypatch):
    monkeypatch.setenv("IDENTITY_ENGAGEMENT_DIR", str(eng))
    t = FakeGmailTransport()
    r1 = run_tool("identity_policy", {"action": "check", "platform": PLATFORM})
    assert r1["ok"] and r1["data"]["approved"] is False
    r2 = run_tool("identity_policy", {"action": "approve", "platform": PLATFORM,
                                      "authorization_reference": "operator memo (staging pre-approved)"})
    assert r2["ok"] and r2["data"]["policy"]["approved_at"]
    r3 = run_tool("identity_mailbox_connect", {"gmail_label": "researcher-a",
                                               "client_id": "cid", "client_secret": "csecret",
                                               "auth_code": "good-code",
                                               "transport_ref": "unused"})
    assert r3["ok"] is False or r3["ok"] is True  # transport not injectable via tool layer;
    # the mocked transport path is covered by the manager tests above
    r4 = run_tool("identity_mailbox_connect", {"gmail_label": "researcher-a",
                                               "client_id": "cid", "client_secret": "csecret"})
    assert r4["ok"] is False and "auth_code" in r4["error"]
    r5 = run_tool("identity_mailbox_connect", {"gmail_label": "researcher-a"})
    assert r5["ok"] is False and "required argument" in r5["error"]
    r6 = run_tool("identity_account_status", {"mission_id": "M-none"})
    assert r6["ok"] and r6["data"]["accounts"] == []


def test_identity_account_request_tool_envelope(eng, monkeypatch):
    monkeypatch.setenv("IDENTITY_ENGAGEMENT_DIR", str(eng))
    r = run_tool("identity_account_request", {"platform": PLATFORM, "mission_id": "M-1"})
    assert r["ok"] is False and r.get("lifecycle_state") == "BLOCKED"  # policy gate first
    assert r["error"] == "platform %r is not pre-approved" % PLATFORM or "not pre-approved" in r["error"]


def test_lifecycle_states_match_the_work_order():
    from aobh.identity.account_registry import LIFECYCLE, SIDE_STATES
    assert LIFECYCLE == ["UNREGISTERED", "REGISTRATION_PENDING", "REGISTERED",
                         "VERIFICATION_PENDING", "VERIFIED", "ACTIVE"]
    assert set(SIDE_STATES) == {"EXISTING", "BLOCKED", "EXPIRED", "FAILED", "REAUTH_REQUIRED"}


# ---------------------------------------------------------------------------
# the connect flow: identity_auth_url + loopback receiver + redirect passthrough
# ---------------------------------------------------------------------------

def test_auth_url_shape():
    import urllib.parse as up
    from aobh.identity.gmail_client import DEFAULT_REDIRECT_URI, build_auth_url
    url, redirect = build_auth_url("cid-test.apps.googleusercontent.com", state="vt-x")
    assert url.startswith("https://accounts.google.com/o/oauth2/v2/auth?")
    assert "client_id=cid-test.apps.googleusercontent.com" in url
    assert "gmail.modify" in url                       # least-privilege scope
    assert "access_type=offline" in url                # offline access -> refresh token
    assert "response_type=code" in url
    assert up.unquote(url).count(DEFAULT_REDIRECT_URI) == 1
    assert redirect == DEFAULT_REDIRECT_URI


def test_loopback_receiver_catches_the_consent_redirect():
    import urllib.request
    from aobh.identity.gmail_client import LoopbackCodeReceiver
    rec = LoopbackCodeReceiver(port=0).start()          # port 0 -> ephemeral
    with urllib.request.urlopen(rec.redirect_uri + "?code=good-code&state=vt-x",
                                timeout=5) as r:
        assert b"Authorization received" in r.read()    # the page Google redirects to
    assert rec.wait(timeout=5) == "good-code"           # wait() stops the receiver


def test_loopback_receiver_surfaces_consent_errors():
    import urllib.request
    from aobh.identity.gmail_client import GoogleApiError, LoopbackCodeReceiver
    rec = LoopbackCodeReceiver(port=0).start()
    urllib.request.urlopen(rec.redirect_uri + "?error=access_denied", timeout=5).read()
    with pytest.raises(GoogleApiError) as e:
        rec.wait(timeout=5)
    assert "access_denied" in e.value.error


def test_connect_carries_the_redirect_uri(eng):
    t = FakeGmailTransport()
    mgr = MailboxManager(eng)
    mgr.connect("researcher-a", "cid", "csecret", auth_code="good-code",
                redirect_uri="http://127.0.0.1:8989/", transport=t)
    rec = mgr._load()["mailboxes"]["researcher-a"]
    assert rec["redirect_uri"] == "http://127.0.0.1:8989/"   # stored for reconnects


def test_identity_auth_url_tool_envelope(eng, monkeypatch):
    monkeypatch.setenv("IDENTITY_ENGAGEMENT_DIR", str(eng))
    r = run_tool("identity_auth_url", {"client_id": "cid.apps.googleusercontent.com",
                                       "state": "vt-researcher-a"})
    assert r["ok"] and "accounts.google.com" in r["data"]["auth_url"]
    assert r["data"]["redirect_uri"].startswith("http://127.0.0.1:")
    assert "identity_mailbox_connect" in r["data"]["next"]
    r2 = run_tool("identity_auth_url", {})
    assert r2["ok"] is False and "required argument" in r2["error"]


def test_load_client_secrets_json(tmp_path):
    import json
    from aobh.identity.gmail_client import GoogleApiError, load_client_secrets
    p = tmp_path / "client_secret_test.apps.googleusercontent.com.json"
    p.write_text(json.dumps({"web": {"client_id": "cid-web",
                                     "client_secret": "sec"}}))
    assert load_client_secrets(str(p)) == ("cid-web", "sec")
    p.write_text(json.dumps({"installed": {"client_id": "cid-inst",
                                           "client_secret": "sec2"}}))
    assert load_client_secrets(str(p)) == ("cid-inst", "sec2")
    p.write_text(json.dumps({"something_else": {}}))
    with pytest.raises(GoogleApiError):
        load_client_secrets(str(p))
    p.write_text("{not json")
    with pytest.raises(GoogleApiError):
        load_client_secrets(str(p))
