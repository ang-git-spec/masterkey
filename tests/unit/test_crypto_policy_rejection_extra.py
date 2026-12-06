"""Extra defensive-branch coverage for crypto and policy modules.

These tests exercise documented rejection paths only. They do not change any
cryptographic parameter, encoding rule, or validation order.
"""

from __future__ import annotations

import struct

import pytest

from masterkey.crypto.hkdf import derive_subkey, salt_ctx
from masterkey.errors import NonceError, PolicyError
from masterkey.policy import validation as validation_module
from masterkey.policy.encoding import decode_policy
from masterkey.policy.model import PasswordPolicy
from masterkey.policy.validation import validate_policy
from masterkey.secrets import Passphrase
from masterkey.vault import crypto as vault_crypto
from masterkey.vault.crypto import (
    decrypt_vault_content,
    derive_vault_key,
    encrypt_vault_content,
)
from tests.vault_support import synthetic_keyfile

KEY = bytes.fromhex("00" * 31 + "01")
AAD = b"MasterKey/v1/vault-aad" + b"\x00" * 69
SALT = b"\x11" * 16
PASSPHRASE = Passphrase.from_text("correct horse battery staple")


def test_hkdf_rejects_wrong_label_and_input_types() -> None:
    with pytest.raises(TypeError):
        derive_subkey(b"ikm", SALT, 123)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        salt_ctx(123, b"label")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        derive_subkey("ikm", SALT, b"label")  # type: ignore[arg-type]


def test_vault_crypto_rejects_wrong_nonce_and_buffer_types() -> None:
    with pytest.raises(TypeError):
        decrypt_vault_content(KEY, AAD, 123, b"ct", b"\x00" * 16)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        decrypt_vault_content(KEY, "aad", b"\x00" * 12, b"ct", b"\x00" * 16)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        decrypt_vault_content(KEY, AAD, b"\x00" * 12, "ct", b"\x00" * 16)  # type: ignore[arg-type]


def test_vault_crypto_rejects_short_csprng_nonce(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(vault_crypto.secrets, "token_bytes", lambda size: b"x")
    with pytest.raises(NonceError):
        encrypt_vault_content(KEY, b"plaintext", AAD)


def test_two_secret_derivation_rejects_wrong_types() -> None:
    with pytest.raises(TypeError):
        derive_vault_key(object(), PASSPHRASE)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        derive_vault_key(synthetic_keyfile(), object())  # type: ignore[arg-type]


def test_decode_policy_rejects_count_above_limit_and_length_mismatch() -> None:
    oversized_header = struct.pack(">BBBBBBBH", 16, 0b1111, 1, 1, 1, 1, 1, 300)
    with pytest.raises(PolicyError):
        decode_policy(oversized_header)

    mismatched_header = struct.pack(">BBBBBBBH", 16, 0b1111, 1, 1, 1, 1, 1, 1)
    with pytest.raises(PolicyError):
        decode_policy(mismatched_header)


def test_validate_policy_rejects_non_boolean_flag() -> None:
    policy = PasswordPolicy()
    object.__setattr__(policy, "upper", 1)
    with pytest.raises(PolicyError):
        validate_policy(policy)


def test_validate_policy_rejects_empty_union(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(validation_module, "union_allowed_set", lambda policy: frozenset())
    with pytest.raises(PolicyError):
        validate_policy(PasswordPolicy())
