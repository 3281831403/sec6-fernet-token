"""Fernet token decoding and verification with a deterministic cipher stand-in."""

from __future__ import annotations

import base64
import hashlib
import hmac

_B64_BODY_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
)
_VERSION = 0x80
_HEADER_LENGTH = 1 + 8 + 16
_MAC_LENGTH = 32
_BLOCK_SIZE = 16
_MIN_LENGTH = _HEADER_LENGTH + _BLOCK_SIZE + _MAC_LENGTH
_MAX_PAD = 16
_FUTURE_TOLERANCE = 60


def _b64_decode(value):
    """Strictly decode the standard base64url alphabet used by Fernet."""
    if not isinstance(value, str) or not value:
        raise ValueError("invalid token encoding")
    if len(value) % 4 != 0:
        raise ValueError("invalid token encoding")
    body = value.rstrip("=")
    padding = len(value) - len(body)
    if padding > 2 or not body:
        raise ValueError("invalid token encoding")
    if any(ch not in _B64_BODY_CHARS for ch in body):
        raise ValueError("invalid token encoding")
    try:
        return base64.b64decode(
            value.encode("ascii"), altchars=b"-_", validate=True
        )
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
    if data[-pad:] != bytes([pad]) * pad:
        raise ValueError("invalid padding")
    return data[:-pad]


def decode_token(token):
    """Decode a Fernet token without verifying the MAC."""
    raw = _b64_decode(token)
    if len(raw) < _MIN_LENGTH:
        raise ValueError("invalid token length")
    if raw[0] != _VERSION:
        raise ValueError("unsupported version")
    ciphertext_length = len(raw) - _HEADER_LENGTH - _MAC_LENGTH
    if ciphertext_length < _BLOCK_SIZE or ciphertext_length % _BLOCK_SIZE != 0:
        raise ValueError("invalid ciphertext length")
    timestamp = int.from_bytes(raw[1:9], "big")
    iv = raw[9:25]
    ciphertext = raw[25:-_MAC_LENGTH]
    return {
        "version": raw[0],
        "timestamp": timestamp,
        "iv": iv,
        "ciphertext": ciphertext,
        "hmac": raw[-_MAC_LENGTH:],
        "body": raw[:-_MAC_LENGTH],
    }


def decrypt(token, key, ttl=None, now=None):
    """Verify and decrypt a Fernet token."""
    if not isinstance(key, (bytes, bytearray)) or len(key) != 32:
        raise ValueError("invalid key")
    if now is not None and (not isinstance(now, int) or isinstance(now, bool)):
        raise ValueError("invalid timestamp")
    if ttl is not None:
        if not isinstance(ttl, int) or isinstance(ttl, bool) or ttl < 0:
            raise ValueError("invalid ttl")
        if now is None:
            raise ValueError("ttl requires a verification time")
    parsed = decode_token(token)
    timestamp = parsed["timestamp"]
    if now is not None and timestamp > now + _FUTURE_TOLERANCE:
        raise ValueError("token timestamp is in the future")
    if ttl is not None and now - timestamp > ttl:
        raise ValueError("token expired")
    key = bytes(key)
    signing_key = key[:16]
    encryption_key = key[16:]
    expected = hmac.new(signing_key, parsed["body"], hashlib.sha256).digest()
    if not hmac.compare_digest(parsed["hmac"], expected):
        raise ValueError("invalid token mac")
    ciphertext = parsed["ciphertext"]
    stream = _keystream(encryption_key, parsed["iv"], len(ciphertext))
    plaintext = bytes(a ^ b for a, b in zip(ciphertext, stream))
    return _unpad(plaintext)
