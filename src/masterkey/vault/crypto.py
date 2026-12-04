"""Vault and backup key derivation and AES-256-GCM helpers.

``K_vault`` and ``K_backup`` are independent HKDF-SHA-256 subkeys of
``K_pw || K_kf``. Encryption always uses a fresh random 12-byte nonce, and decryption
returns plaintext only after ``AESGCM`` has authenticated the tag.
"""

from __future__ import annotations

import hashlib
import secrets
from typing import Final

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from masterkey.constants import (
    AEAD_KEY_SIZE,
    AEAD_NONCE_SIZE,
    AEAD_TAG_SIZE,
    LABEL_BACKUP_ENCRYPTION,
    LABEL_VAULT_ENCRYPTION,
)
from masterkey.crypto.hkdf import derive_subkey
from masterkey.errors import (
    BackupAuthenticationError,
    NonceError,
    VaultAuthenticationError,
)
from masterkey.keyfile.format import Keyfile
from masterkey.keyfile.service import _authenticate
from masterkey.secrets import Passphrase

_USED_NONCES: set[tuple[bytes, bytes]] = set()
"""In-process guard against accidental nonce reuse for the same key."""

_EMPTY_SHA256: Final[bytes] = hashlib.sha256(b"").digest()


def _validate_key(key: bytes) -> bytes:
    """Require a 32-byte AES-256 key."""
    if not isinstance(key, bytes):
        raise TypeError("key must be bytes")
    if len(key) != AEAD_KEY_SIZE:
        raise ValueError("key must be exactly 32 bytes")
    return key


def _validate_nonce(nonce: bytes) -> bytes:
    """Require a 12-byte AES-GCM nonce."""
    if not isinstance(nonce, bytes):
        raise TypeError("nonce must be bytes")
    if len(nonce) != AEAD_NONCE_SIZE:
        raise ValueError("nonce must be exactly 12 bytes")
    return nonce


def _fresh_nonce(key: bytes) -> bytes:
    """Return a fresh nonce and refuse an immediate CSPRNG-level duplicate."""
    try:
        nonce = secrets.token_bytes(AEAD_NONCE_SIZE)
    except Exception as exc:  # pragma: no cover - platform CSPRNG failure
        raise NonceError() from exc
    if not isinstance(nonce, bytes) or len(nonce) != AEAD_NONCE_SIZE:
        raise NonceError()
    ledger_key = hashlib.sha256(key).digest()
    if (ledger_key, nonce) in _USED_NONCES:
        raise NonceError()
    return nonce


def _register_nonce(key: bytes, nonce: bytes) -> None:
    """Record a nonce after successful encryption and reject reuse."""
    ledger_key = hashlib.sha256(key).digest()
    marker = (ledger_key, nonce)
    if marker in _USED_NONCES:
        raise NonceError()
    _USED_NONCES.add(marker)


def _derive_two_secret_key(keyfile: Keyfile, passphrase: Passphrase, label: bytes) -> bytes:
    """Authenticate both secrets and derive one 32-byte subkey."""
    if not isinstance(keyfile, Keyfile):
        raise TypeError("keyfile must be a Keyfile")
    if not isinstance(passphrase, Passphrase):
        raise TypeError("passphrase must be a Passphrase")
    k_pw = _authenticate(keyfile, passphrase)
    return derive_subkey(k_pw + keyfile.key_material, keyfile.salt, label)


def derive_vault_key(keyfile: Keyfile, passphrase: Passphrase) -> bytes:
    """Authenticate both secrets and derive the 32-byte ``K_vault``."""
    return _derive_two_secret_key(keyfile, passphrase, LABEL_VAULT_ENCRYPTION)


def derive_backup_key(keyfile: Keyfile, passphrase: Passphrase) -> bytes:
    """Authenticate both secrets and derive the distinct 32-byte ``K_backup``."""
    return _derive_two_secret_key(keyfile, passphrase, LABEL_BACKUP_ENCRYPTION)


def _encrypt(
    key: bytes,
    plaintext: bytes,
    aad: bytes,
    nonce: bytes | None,
) -> tuple[bytes, bytes, bytes]:
    """Encrypt with AES-256-GCM and return ``(nonce, ciphertext, tag)``."""
    _validate_key(key)
    if not isinstance(plaintext, bytes):
        raise TypeError("plaintext must be bytes")
    if not isinstance(aad, bytes):
        raise TypeError("aad must be bytes")
    selected_nonce = _fresh_nonce(key) if nonce is None else _validate_nonce(nonce)
    sealed = AESGCM(key).encrypt(selected_nonce, plaintext, aad)
    ciphertext = sealed[: -AEAD_TAG_SIZE]
    tag = sealed[-AEAD_TAG_SIZE:]
    _register_nonce(key, selected_nonce)
    return selected_nonce, ciphertext, tag


def _decrypt(
    key: bytes,
    aad: bytes,
    nonce: bytes,
    ciphertext: bytes,
    tag: bytes,
    *,
    error_type: type[VaultAuthenticationError] | type[BackupAuthenticationError],
) -> bytes:
    """Authenticate and decrypt, returning no plaintext on any AEAD failure."""
    _validate_key(key)
    _validate_nonce(nonce)
    if not isinstance(aad, bytes):
        raise TypeError("aad must be bytes")
    if not isinstance(ciphertext, bytes):
        raise TypeError("ciphertext must be bytes")
    if not isinstance(tag, bytes):
        raise TypeError("tag must be bytes")
    if len(tag) != AEAD_TAG_SIZE:
        raise error_type()
    try:
        return AESGCM(key).decrypt(nonce, ciphertext + tag, aad)
    except InvalidTag as exc:
        raise error_type() from exc


def encrypt_vault_content(
    key: bytes,
    plaintext: bytes,
    aad: bytes,
    *,
    nonce: bytes | None = None,
) -> tuple[bytes, bytes, bytes]:
    """Encrypt vault content and return ``(nonce, ciphertext, tag)``."""
    return _encrypt(key, plaintext, aad, nonce)


def decrypt_vault_content(
    key: bytes,
    aad: bytes,
    nonce: bytes,
    ciphertext: bytes,
    tag: bytes,
) -> bytes:
    """Authenticate and decrypt vault content."""
    return _decrypt(
        key,
        aad,
        nonce,
        ciphertext,
        tag,
        error_type=VaultAuthenticationError,
    )


def encrypt_backup_content(
    key: bytes,
    plaintext: bytes,
    aad: bytes,
    *,
    nonce: bytes | None = None,
) -> tuple[bytes, bytes, bytes]:
    """Encrypt backup content and return ``(nonce, ciphertext, tag)``."""
    return _encrypt(key, plaintext, aad, nonce)


def decrypt_backup_content(
    key: bytes,
    aad: bytes,
    nonce: bytes,
    ciphertext: bytes,
    tag: bytes,
) -> bytes:
    """Authenticate and decrypt backup content."""
    return _decrypt(
        key,
        aad,
        nonce,
        ciphertext,
        tag,
        error_type=BackupAuthenticationError,
    )


def clear_nonce_ledger() -> None:
    """Clear the in-process nonce guard (test-only helper)."""
    _USED_NONCES.clear()
