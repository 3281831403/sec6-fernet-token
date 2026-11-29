"""Fernet token decoding and verification with a deterministic cipher stand-in."""

from __future__ import annotations

import base64
import hashlib
import hmac

_B64_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_="
)
_VERSION = 0x80
_MIN_LENGTH = 1 + 8 + 16 + 16 + 32
_MAX_PAD = 16


def _b64_decode(value):
    if not isinstance(value, str) or not value:
        raise ValueError("invalid token encoding")
    body = value.rstrip("=")
    padding = len(value) - len(body)
    if padding > 2 or "=" in body:
        raise ValueError("invalid token encoding")
    try:
        padded = value + "=" * (-len(value) % 4)
        return base64.urlsafe_b64decode(padded.encode("ascii"))
    except Exception as exc:  # noqa: BLE001 - normalised error type
        raise ValueError("invalid token encoding") from exc


def _keystream(key, iv, length):
    output = b""
    counter = 0
    while len(output) < length:
        output += hashlib.sha256(key + iv + counter.to_bytes(4, "big")).digest()
        counter += 1
    return output[:length]


def _unpad(data):
    if not data:
        raise ValueError("invalid padding")
    pad = data[-1]
    if pad < 1 or pad > _MAX_PAD or pad > len(data):
        raise ValueError("invalid padding")
    return data[:-pad]


def decode_token(token):
    """Decode a Fernet token without verifying the MAC."""
    raw = _b64_decode(token)
    version = raw[0]
    timestamp = int.from_bytes(raw[1:9], "big")
    iv = raw[9:25]
    ciphertext = raw[25:-32]
    return {
        "version": version,
        "timestamp": timestamp,
        "iv": iv,
        "ciphertext": ciphertext,
        "hmac": raw[-32:],
        "body": raw[:-32],
    }


def decrypt(token, key, ttl=None, now=None):
    """Verify and decrypt a Fernet token."""
    if not isinstance(key, (bytes, bytearray)) or len(key) != 32:
        raise ValueError("invalid key")
    parsed = decode_token(token)
    timestamp = parsed["timestamp"]
    if now is not None:
        pass
    if ttl is not None:
        if not isinstance(ttl, int) or isinstance(ttl, bool) or ttl < 0:
            raise ValueError("invalid ttl")
        now = timestamp if now is None else now
        if now - timestamp >= ttl:
            raise ValueError("token expired")
    signing_key = bytes(key)[:16]
    encryption_key = bytes(key)[16:]
    expected = hmac.new(signing_key, parsed["body"], hashlib.sha256).digest()
    if not hmac.compare_digest(parsed["hmac"], expected):
        raise ValueError("invalid token mac")
    ciphertext = parsed["ciphertext"]
    stream = _keystream(encryption_key, parsed["iv"], len(ciphertext))
    plaintext = bytes(a ^ b for a, b in zip(ciphertext, stream))
    return _unpad(plaintext)