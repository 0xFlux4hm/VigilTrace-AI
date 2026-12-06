#!/usr/bin/env python3
"""vault.py — encrypted credential store for ATAP (Autonomous Test Account Provisioning).

Threat model: protect test-account passwords/sessions at rest on the operator's
disk (engagement directory), with a key that is NOT in the same file.

Stage 8: records are AES-256-GCM (established AEAD via `cryptography`, already a
project dependency) with:
  * a fresh 96-bit random nonce per record (AES-GCM standard; per-record scrypt
    subkey derivation makes nonce reuse cryptographically irrelevant across keys),
  * AAD binding the record version into the authentication tag (tamper with the
    version string → tag fails),
  * fail-closed behavior: wrong key / tampering / unknown format → VaultError,
    never a silent decrypt,
  * versioned records: `atap-vault-v2:aesgcm:<salt>:<nonce>:<ct+tag>`;
    legacy v1 (HMAC-SHA256-CTR) blobs still decrypt (read path) and are
    transparently rewritten as v2 on the next save — no user data is touched
    during migration beyond the re-encryption the operator triggers by saving.

The v1 decrypt path is retained verbatim (private helpers) so no existing
engagement ever becomes unreadable. Decrypted secrets are never logged.

Key material resolution (first match wins):
  1. ATAP_VAULT_KEY environment variable
  2. `<engagement dir>/.vault_key` keyfile (auto-created, chmod 0600)
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import stat
from pathlib import Path

_FORMAT_V1 = b"atap-vault-v1"
_FORMAT_V2 = "atap-vault-v2"
_SCRYPT_N, _SCRYPT_R, _SCRYPT_P = 2**14, 8, 1


class VaultError(Exception):
    pass


def generate_password(length: int = 16) -> str:
    """Generated password with guaranteed class coverage (no look-alike chars)."""
    alphabet = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%^&*-_=+"
    while True:
        pw = "".join(secrets.choice(alphabet) for _ in range(length))
        if (any(c.islower() for c in pw) and any(c.isupper() for c in pw)
                and any(c.isdigit() for c in pw) and any(not c.isalnum() for c in pw)):
            return pw


def _keystream_xor(key: bytes, nonce: bytes, data: bytes) -> bytes:
    """v1 legacy: HMAC-SHA256-CTR keystream XOR (nonce || 64-bit counter blocks)."""
    out = bytearray(len(data))
    for counter, off in enumerate(range(0, len(data), 32)):
        block = hmac.new(key, nonce + counter.to_bytes(8, "big"), hashlib.sha256).digest()
        chunk = data[off:off + 32]
        for i, b in enumerate(chunk):
            out[off + i] = b ^ block[i]
    return bytes(out)


class Vault:
    def __init__(self, path: str | Path, key_material: bytes):
        self.path = Path(path)
        self._key_material = bytes(key_material)
        self._aesgcm = None

    # ---------- key resolution ----------
    @classmethod
    def open(cls, engagement_dir: str | Path) -> "Vault":
        d = Path(engagement_dir)
        d.mkdir(parents=True, exist_ok=True)
        env = os.environ.get("ATAP_VAULT_KEY")
        if env:
            return cls(d / "accounts.json", env.encode())
        keyfile = d / ".vault_key"
        if keyfile.exists():
            return cls(d / "accounts.json", keyfile.read_bytes().strip())
        key = secrets.token_hex(32).encode()
        keyfile.write_bytes(key)
        keyfile.chmod(stat.S_IRUSR | stat.S_IWUSR)  # 0600
        return cls(d / "accounts.json", key)

    # ---------- crypto ----------
    def _derive(self, salt: bytes, fmt: bytes) -> bytes:
        derived = hashlib.scrypt(self._key_material + fmt, salt=salt,
                                 n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P, dklen=32)
        return derived

    def _aead(self, salt: bytes):
        # per-record scrypt subkey — derive per call (never cache across salts)
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        return AESGCM(self._derive(salt, _FORMAT_V2.encode()))

    def encrypt_json(self, obj: dict) -> str:
        salt = secrets.token_bytes(16)
        nonce = secrets.token_bytes(12)             # 96-bit — the AES-GCM standard size
        aead = self._aead(salt)
        pt = json.dumps(obj, ensure_ascii=False).encode()
        ct = aead.encrypt(nonce, pt, _FORMAT_V2.encode())   # AAD binds the version
        return ":".join([_FORMAT_V2, "aesgcm",
                         base64.b64encode(salt).decode(),
                         base64.b64encode(nonce).decode(),
                         base64.b64encode(ct).decode()])

    def decrypt_json(self, blob: str) -> dict:
        blob = blob.strip()
        if blob.startswith(_FORMAT_V1.decode()):
            return self._decrypt_v1(blob)
        if not blob.startswith(_FORMAT_V2):
            raise VaultError("unknown vault format")
        try:
            parts = blob.split(":")
            if len(parts) != 5 or parts[1] != "aesgcm":
                raise VaultError("vault blob malformed")
            salt, nonce, ct = (base64.b64decode(x) for x in parts[2:])
        except VaultError:
            raise
        except Exception as e:
            raise VaultError(f"vault blob malformed: {e}") from e
        try:
            pt = self._aead(salt).decrypt(nonce, ct, _FORMAT_V2.encode())
        except Exception:
            raise VaultError("vault integrity check failed (wrong key or tampered file)")
        try:
            return json.loads(pt)
        except Exception as e:
            raise VaultError(f"vault decrypt failed: {e}") from e

    # ---------- v1 legacy read path (kept verbatim for migration) ----------
    def _derive_v1(self, salt: bytes) -> tuple[bytes, bytes]:
        derived = hashlib.scrypt(self._key_material + _FORMAT_V1, salt=salt,
                                 n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P, dklen=64)
        return derived[:32], derived[32:]

    def _decrypt_v1(self, blob: str) -> dict:
        try:
            parts = blob.strip().split(":")
            if len(parts) != 5 or parts[0] != _FORMAT_V1.decode():
                raise VaultError("unknown vault format")
            salt, nonce, ct, tag = (base64.b64decode(x) for x in parts[1:])
        except VaultError:
            raise
        except Exception as e:
            raise VaultError(f"vault blob malformed: {e}") from e
        k_enc, k_mac = self._derive_v1(salt)
        good = hmac.new(k_mac, _FORMAT_V1 + salt + nonce + ct, hashlib.sha256).digest()
        if not hmac.compare_digest(good, tag):
            raise VaultError("vault integrity check failed (wrong key or tampered file)")
        try:
            return json.loads(_keystream_xor(k_enc, nonce, ct))
        except Exception as e:
            raise VaultError(f"vault decrypt failed: {e}") from e

    # ---------- load/save ----------
    def load(self) -> dict:
        if not self.path.exists():
            return {"accounts": [], "audit": []}
        return self.decrypt_json(self.path.read_text(encoding="utf-8"))

    def save(self, data: dict) -> None:
        # transparent migration: whatever was on disk before is rewritten as v2
        self.path.write_text(self.encrypt_json(data), encoding="utf-8")
        self.path.chmod(stat.S_IRUSR | stat.S_IWUSR)  # 0600

    def needs_migration(self) -> bool:
        """True when the on-disk record is legacy v1 (a load()+save() re-encrypts)."""
        if not self.path.exists():
            return False
        return self.path.read_text(encoding="utf-8").strip().startswith(_FORMAT_V1.decode())
