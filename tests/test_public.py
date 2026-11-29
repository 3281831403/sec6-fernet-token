"""Public contract tests for Fernet token validation."""

from __future__ import annotations

import base64
import hashlib
import hmac

import pytest

from fernet import decode_token

KEY = bytes(range(32))
SIGNING_KEY = KEY[:16]
ENCRYPTION_KEY = KEY[16:]
IV = bytes(range(16))


def _keystream(key, iv, length):
    output = b""
    counter = 0
    while len(output) < length:
        output += hashlib.sha256(key + iv + counter.to_bytes(4, "big")).digest()
        counter += 1
    return output[:length]


def _token(block, timestamp=1000, version=0x80, hmac_len=32, ciphertext=None):
    if ciphertext is None:
        ciphertext = bytes(
            a ^ b for a, b in zip(block, _keystream(ENCRYPTION_KEY, IV, len(block)))
        )
    body = (
        bytes([version])
        + timestamp.to_bytes(8, "big")
        + IV
        + ciphertext
    )
    mac = hmac.new(SIGNING_KEY, body, hashlib.sha256).digest()[:hmac_len]
    return base64.urlsafe_b64encode(body + mac).decode("ascii")


PLAINTEXT = b"hello fernet"
PAD = 16 - len(PLAINTEXT) % 16
BLOCK = PLAINTEXT + bytes([PAD]) * PAD


def test_unsupported_version_is_rejected() -> None:
    with pytest.raises(ValueError):
        decode_token(_token(BLOCK, version=0x81))


def test_ciphertext_length_must_be_a_block_multiple() -> None:
    with pytest.raises(ValueError):
        decode_token(_token(BLOCK, ciphertext=b"\x01" * 17))


def test_truncated_mac_is_rejected() -> None:
    with pytest.raises(ValueError):
        decode_token(_token(BLOCK, hmac_len=16))


def test_missing_base64_padding_is_rejected() -> None:
    token = _token(BLOCK)
    assert token.endswith("==")
    with pytest.raises(ValueError):
        decode_token(token.rstrip("="))


def test_invalid_token_character_is_rejected() -> None:
    token = _token(BLOCK)
    damaged = token[:6] + "!!!!" + token[6:]
    with pytest.raises(ValueError):
        decode_token(damaged)