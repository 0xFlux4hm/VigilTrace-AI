"""operator_auth.py — cryptographic operator authorization for privileged actions.

The AI can request privileged authorization, explain why, and keep working
while it waits. What it can NEVER do is mint the authorization itself:

  * at dashboard startup a fresh Ed25519 keypair is generated IN MEMORY;
  * only the public half lands on disk (`<engagement>/operator_authority.pub`);
  * a privileged action is executed only when a valid signature over a
    canonical binding is presented — binding = mission ID, approval ID,
    operation, target, permission, engagement, expiry, nonce;
  * challenges are short-lived (default 15 min), single-use (nonce ledger),
    and reject expired / replayed / altered / foreign-binding authorizations;
  * deny and other fail-safe (conservative) actions stay self-serve — an
    operator's *refusal* never needs proving.

The agent holds, at most, the public key and the public challenge fields.
Forging a signature would require breaking Ed25519, not reading a file.

This module decides; the store writes; the audit trail records every check.
"""
from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PrivateKey as _Priv, Ed25519PublicKey,
)

PUBKEY_FILE = "operator_authority.pub"
NONCES_FILE = "operator_nonces.json"
DEFAULT_TTL_S = 900          # 15 minutes — plenty for a human to click, short enough to matter
MAX_NONCE_LEDGER = 1000

# privileged operations and the binding they demand
OP_APPROVE = "approval.approve"
OP_SCOPE_EXPANSION = "scope.expansion"
OP_BUDGET_UPDATE = "budget.update"
OP_PAUSE_RESOLVE = "pause.resolve"


def _now() -> float:
    return time.time()


def canonical_binding(mission_id: str, approval_id: str, operation: str, target: str,
                      permission: str, engagement: str, expires_at: float, nonce: str) -> bytes:
    """The exact bytes a signature commits to. Any field altered → verify fails."""
    return "|".join([
        "vigiltrace-operator-auth-v1",
        str(mission_id), str(approval_id), str(operation), str(target),
        str(permission), str(engagement),
        repr(float(expires_at)), str(nonce),
    ]).encode("utf-8")


def sig_fingerprint(sig_b64: str) -> str:
    """sha256 of the signature — safe to store in ledgers (NOT the signature)."""
    return hashlib.sha256(sig_b64.encode("utf-8")).hexdigest()[:32]


class OperatorSigner:
    """The operator's side (dashboard process). Private key never leaves memory."""

    def __init__(self, private_key: _Priv):
        self._key = private_key
        self._pub = private_key.public_key()

    @classmethod
    def generate(cls) -> "OperatorSigner":
        return cls(Ed25519PrivateKey.generate())

    def public_pem(self) -> bytes:
        return self._pub.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo)

    def publish(self, engagement_dir: str | Path) -> Path:
        """Write the public half next to the engagement (0600). Safe to read by anyone."""
        p = Path(engagement_dir) / PUBKEY_FILE
        p.write_bytes(self.public_pem())
        try:
            p.chmod(0o600)
        except OSError:
            pass
        return p

    def sign_canonical(self, canonical: bytes) -> str:
        return base64.b64encode(self._key.sign(canonical)).decode("ascii")

    def sign_auth(self, mission_id: str = "", approval_id: str = "", operation: str = "",
                  target: str = "", permission: str = "", engagement: str = "",
                  ttl_s: int = DEFAULT_TTL_S,
                  nonce: str | None = None, expires_at: float | None = None,
                  approval_auth: dict | None = None) -> dict:
        """Produce a full operator_authorization document.

        Two modes: challenge-bound (pass ``approval_auth`` — the challenge block
        an approval record carries; nonce/expiry are then fixed, not chosen) or
        free-binding (operations with no pre-created approval: budget, pause).
        """
        if approval_auth:
            nonce = approval_auth["nonce"]
            expires_at = float(approval_auth["expires_at"])
            mission_id = approval_auth["mission_id"]
            target = approval_auth["target"]
            permission = approval_auth["permission"]
            engagement = approval_auth["engagement"]
            operation = approval_auth["operation"]
            approval_id = approval_auth.get("approval_id", approval_id)
        else:
            nonce = nonce or secrets.token_urlsafe(16)
            expires_at = expires_at if expires_at is not None else _now() + ttl_s
        canonical = canonical_binding(mission_id, approval_id, operation, target,
                                      permission, engagement, expires_at, nonce)
        return {"mission_id": mission_id, "approval_id": approval_id,
                "operation": operation, "target": target, "permission": permission,
                "engagement": engagement, "expires_at": expires_at, "nonce": nonce,
                "sig": self.sign_canonical(canonical)}


class OperatorAuthority:
    """The engine's side: verify authorizations against the published public key."""

    def __init__(self, engagement_dir: str | Path):
        self.dir = Path(engagement_dir)
        self._pub_path = self.dir / PUBKEY_FILE
        self._pub: Ed25519PublicKey | None = None
        self._pub_mtime: float = 0.0

    # ---- public key (reload if the dashboard restarted with a new key) ----
    def _public_key(self) -> Ed25519PublicKey:
        try:
            mtime = self._pub_path.stat().st_mtime
        except OSError:
            raise PermissionError(
                "no operator authority published — the Mission Control dashboard must be "
                "running once (it publishes operator_authority.pub) before privileged "
                "actions can be authorized")
        if self._pub is None or mtime != self._pub_mtime:
            self._pub = serialization.load_pem_public_key(self._pub_path.read_bytes())
            self._pub_mtime = mtime
        return self._pub

    # ---- nonce ledger (single-use, atomic, capped) ----
    def _nonces(self) -> dict:
        try:
            doc = json.loads((self.dir / NONCES_FILE).read_text(encoding="utf-8"))
            return doc if isinstance(doc, dict) else {}
        except (OSError, json.JSONDecodeError, ValueError):
            return {}

    def consume_nonce(self, nonce: str) -> None:
        ledger = self._nonces()
        if nonce in ledger:
            raise PermissionError("authorization replayed — this nonce was already consumed")
        ledger[nonce] = _now()
        while len(ledger) > MAX_NONCE_LEDGER:
            oldest = min(ledger, key=lambda k: ledger[k])
            del ledger[oldest]
        tmp = self.dir / (NONCES_FILE + ".tmp")
        tmp.write_text(json.dumps(ledger) + "\n", encoding="utf-8")
        tmp.replace(self.dir / NONCES_FILE)

    # ---- verification ----
    def verify(self, auth: dict | None, expected: dict) -> dict:
        """Check an operator_authorization against the binding ``expected``.
        Returns {"ok": True, ...} or raises PermissionError with an honest reason.
        NEVER raises anything else. Does not consume the nonce — callers do that
        after the privileged action is committed."""
        if not isinstance(auth, dict):
            raise PermissionError("operator_authorization required for this action — "
                                  "the operator signs it in Mission Control; the agent cannot mint it")
        for k in ("mission_id", "approval_id", "operation", "target", "permission",
                  "engagement", "expires_at", "nonce", "sig"):
            if k not in auth:
                raise PermissionError(f"operator_authorization missing field {k!r} — "
                                      "use the full document the dashboard's sign endpoint returns")
        # 1. binding fields must match what the engine expects (altered → reject).
        #    Only the CANONICAL fields participate — display extras like
        #    expires_iso are not part of the signed binding.
        for k in ("mission_id", "approval_id", "operation", "target", "permission", "engagement"):
            if str(auth.get(k)) != str(expected.get(k)):
                raise PermissionError(
                    f"authorization binding mismatch on {k!r}: presented {str(auth.get(k))[:80]!r}, "
                    f"expected {str(expected.get(k))[:80]!r} — the challenge was altered or belongs to another action")
        # 2. expiry
        try:
            exp = float(auth["expires_at"])
        except (TypeError, ValueError):
            raise PermissionError("authorization expires_at is not a number")
        if _now() > exp:
            raise PermissionError(f"authorization expired at {exp:.0f} — request a fresh challenge")
        # 3. signature
        canonical = canonical_binding(auth["mission_id"], auth["approval_id"],
                                      auth["operation"], auth["target"], auth["permission"],
                                      auth["engagement"], float(auth["expires_at"]), auth["nonce"])
        try:
            self._public_key().verify(base64.b64decode(auth["sig"]), canonical)
        except (InvalidSignature, ValueError, TypeError):
            raise PermissionError("operator signature invalid — rejected (not signed by the operator's key)")
        return {"ok": True, "sig_fingerprint": sig_fingerprint(auth["sig"]), "verified_at": _now()}


def attach_challenge(record: dict, engagement_dir: str | Path, mission_id: str, target: str,
                     operation: str, permission: str, approval_id: str | None = None,
                     ttl_s: int = DEFAULT_TTL_S) -> dict:
    """Stamp the public, non-secret challenge block onto an approval record.
    The signature is produced later, by the operator — the challenge itself
    carries nothing confidential."""
    record = dict(record)
    record["auth"] = {
        "mission_id": mission_id,
        "approval_id": approval_id or record.get("id", ""),
        "operation": operation,
        "target": target,
        "permission": permission,
        "engagement": Path(engagement_dir).name,
        "nonce": secrets.token_urlsafe(16),
        "expires_at": _now() + ttl_s,
    }
    record["auth"]["expires_iso"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(record["auth"]["expires_at"]))
    return record
