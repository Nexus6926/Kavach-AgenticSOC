"""Authenticated encryption of small secrets at rest, standard library only.

Used to persist secrets the operator enters at runtime (source API keys and tokens) in
the application's own state store, so they survive a restart without ever being stored
readable. Construction: encrypt-then-MAC with HMAC-SHA256 as the PRF.

* Two sub-keys are derived from the master key (``enc`` and ``mac``), so the
  keystream and the tag never share a key.
* A fresh 16-byte salt per message selects the keystream:
  ``block_i = HMAC(enc_key, salt || i)`` (CTR mode over a PRF).
* The tag is ``HMAC(mac_key, version || salt || ciphertext)`` and is checked in
  constant time before anything is decrypted; a wrong key or any altered byte reads
  as "cannot open", never as garbage.

The master key comes from the environment (see ``Secrets.secret_store_key``), never
from the store it protects, so a copy of the database alone reveals nothing.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct

_VERSION = b"sb1"
_PREFIX = "sb1:"
_SALT_BYTES = 16
_TAG_BYTES = 32


def _subkey(master: str, purpose: bytes) -> bytes:
    return hmac.new(master.encode("utf-8"), b"tlsoc-secret-box/" + purpose, hashlib.sha256).digest()


def _keystream(enc_key: bytes, salt: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        out.extend(hmac.new(enc_key, salt + struct.pack(">Q", counter), hashlib.sha256).digest())
        counter += 1
    return bytes(out[:length])


def seal(plaintext: str, master_key: str) -> str:
    """Encrypt and authenticate ``plaintext`` under ``master_key``."""
    if not master_key:
        raise ValueError("a master key is required")
    data = plaintext.encode("utf-8")
    salt = secrets.token_bytes(_SALT_BYTES)
    ct = bytes(a ^ b for a, b in zip(data, _keystream(_subkey(master_key, b"enc"), salt, len(data))))
    tag = hmac.new(_subkey(master_key, b"mac"), _VERSION + salt + ct, hashlib.sha256).digest()
    return _PREFIX + base64.urlsafe_b64encode(salt + ct + tag).decode("ascii")


def open_sealed(token: str, master_key: str) -> str | None:
    """The plaintext of ``token``, or ``None`` when it cannot be opened (wrong key,
    altered or truncated data, unknown format). Never raises."""
    if not master_key or not isinstance(token, str) or not token.startswith(_PREFIX):
        return None
    try:
        raw = base64.urlsafe_b64decode(token[len(_PREFIX):].encode("ascii"))
    except (ValueError, TypeError):
        return None
    if len(raw) < _SALT_BYTES + _TAG_BYTES:
        return None
    salt, ct, tag = raw[:_SALT_BYTES], raw[_SALT_BYTES:-_TAG_BYTES], raw[-_TAG_BYTES:]
    expected = hmac.new(_subkey(master_key, b"mac"), _VERSION + salt + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        return None
    pt = bytes(a ^ b for a, b in zip(ct, _keystream(_subkey(master_key, b"enc"), salt, len(ct))))
    try:
        return pt.decode("utf-8")
    except UnicodeDecodeError:
        return None
