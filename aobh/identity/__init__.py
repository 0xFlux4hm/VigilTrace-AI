#!/usr/bin/env python3
"""identity — Account & Identity Agent backend (Layer 17).

Multiple Gmail identities over the OFFICIAL Gmail API (OAuth 2.0), a policy-
gated registration agent (pre-approved platforms only — never CAPTCHA/anti-abuse
circumvention), an encrypted account registry with the full lifecycle, and
structured identity handoffs into the same handoffs.jsonl transcript the agent
pipeline uses.

Modules:
  policy.py           PlatformPolicyRegistry  — operator-pre-approved platforms
  gmail_client.py     GmailOAuthClient/Client — official OAuth2 + gmail/v1 REST
  mailbox_manager.py  MailboxManager          — N independent Gmail identities
  account_registry.py IdentityAccountStore    — lifecycle + mission mapping (vault)
  verification.py     EmailVerificationProcessor — links/codes from mail
  sessions.py         SessionManager          — expiry detection, reauth state
  registration.py     RegistrationAgent       — the autonomous account workflow
  tools.py            the 7 identity_* registry handlers
"""
