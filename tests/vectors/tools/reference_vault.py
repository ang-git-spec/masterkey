#!/usr/bin/env python3
"""Independent reference implementation for Feature 002 vault/backup vectors.

This file deliberately does not import ``masterkey``. It implements the approved AAD
layouts, strict compact JSON serialization, and AES-256-GCM known-answer operations
using only the cryptography library and the Python standard library.

All values supplied to this tool are synthetic fixtures. Never use real credentials.
"""

from __future__ import annotations

import base64
import json
import struct
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

VAULT_AAD_LABEL = b"MasterKey/v1/vault-aad"
BACKUP_AAD_LABEL = b"MasterKey/v1/backup-aad"
VAULT_FORMAT = "MKEYVAULT"
BACKUP_FORMAT = "MKEYBACKUP"
CIPHER = "AES-256-GCM"


def _id_bytes(value: bytes | str, size: int) -> bytes:
    """Return a fixed-size identifier from bytes or lowercase hexadecimal."""
    if isinstance(value, str):
        if value != value.lower() or len(value) != size * 2:
            raise ValueError("identifier must be lowercase hexadecimal")
        raw = bytes.fromhex(value)
    elif isinstance(value, bytes):
        raw = value
    else:
        raise TypeError("identifier must be bytes or hexadecimal")
    if len(raw) != size:
        raise ValueError("identifier has the wrong length")
    return raw


def build_vault_aad(
    envelope_version: int,
    vault_id: bytes | str,
    generation: int,
    keyfile_id: bytes | str,
    kdf_id: int,
    kdf_version: int,
    time_cost: int,
    memory_cost: int,
    parallelism: int,
) -> bytes:
    """Build the exact 91-byte vault associated data."""
    aad = (
        VAULT_AAD_LABEL
        + struct.pack(">H", envelope_version)
        + _id_bytes(vault_id, 16)
        + struct.pack(">Q", generation)
        + _id_bytes(keyfile_id, 32)
        + struct.pack(">B", kdf_id)
        + struct.pack(">B", kdf_version)
        + struct.pack(">I", time_cost)
        + struct.pack(">I", memory_cost)
        + struct.pack(">B", parallelism)
    )
    assert len(aad) == 91
    return aad


def build_backup_aad(
    envelope_version: int,
    backup_id: bytes | str,
    created_unix: int,
    source_vault_id: bytes | str,
    source_generation: int,
    keyfile_id: bytes | str,
    kdf_id: int,
    kdf_version: int,
    time_cost: int,
    memory_cost: int,
    parallelism: int,
) -> bytes:
    """Build the exact 116-byte backup associated data."""
    aad = (
        BACKUP_AAD_LABEL
        + struct.pack(">H", envelope_version)
        + _id_bytes(backup_id, 16)
        + struct.pack(">Q", created_unix)
        + _id_bytes(source_vault_id, 16)
        + struct.pack(">Q", source_generation)
        + _id_bytes(keyfile_id, 32)
        + struct.pack(">B", kdf_id)
        + struct.pack(">B", kdf_version)
        + struct.pack(">I", time_cost)
        + struct.pack(">I", memory_cost)
        + struct.pack(">B", parallelism)
    )
    assert len(aad) == 116
    return aad


def serialize_strict(value: Any) -> bytes:
    """Serialize compact canonical JSON with sorted keys and no floats."""
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def derive_placeholder_key(label: bytes) -> bytes:
    """Return a deterministic synthetic key for fixtures (never a real key)."""
    import hashlib

    return hashlib.sha256(b"synthetic-fixture-key" + label).digest()


def encrypt_aes_gcm(key: bytes, nonce: bytes, aad: bytes, plaintext: bytes) -> tuple[bytes, bytes]:
    """Return ``(ciphertext, tag)`` for one AES-256-GCM operation."""
    sealed = AESGCM(key).encrypt(nonce, plaintext, aad)
    return sealed[:-16], sealed[-16:]


def decrypt_aes_gcm(
    key: bytes,
    nonce: bytes,
    aad: bytes,
    ciphertext: bytes,
    tag: bytes,
) -> bytes:
    """Authenticate and decrypt one AES-256-GCM operation."""
    return AESGCM(key).decrypt(nonce, ciphertext + tag, aad)


def make_vault_envelope(
    *,
    key: bytes,
    nonce: bytes,
    vault_id: bytes,
    generation: int,
    keyfile_id: bytes,
    kdf_id: int,
    kdf_version: int,
    time_cost: int,
    memory_cost: int,
    parallelism: int,
    content: dict[str, Any],
) -> dict[str, Any]:
    """Build a complete synthetic vault envelope."""
    aad = build_vault_aad(
        envelope_version=1,
        vault_id=vault_id,
        generation=generation,
        keyfile_id=keyfile_id,
        kdf_id=kdf_id,
        kdf_version=kdf_version,
        time_cost=time_cost,
        memory_cost=memory_cost,
        parallelism=parallelism,
    )
    ciphertext, tag = encrypt_aes_gcm(key, nonce, aad, serialize_strict(content))
    return {
        "format": VAULT_FORMAT,
        "envelope_version": 1,
        "cipher": CIPHER,
        "vault_id": vault_id.hex(),
        "generation": generation,
        "keyfile_id": keyfile_id.hex(),
        "kdf": {
            "id": kdf_id,
            "version": kdf_version,
            "time_cost": time_cost,
            "memory_cost": memory_cost,
            "parallelism": parallelism,
        },
        "nonce": nonce.hex(),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
        "tag": tag.hex(),
    }


def make_backup_envelope(
    *,
    key: bytes,
    nonce: bytes,
    backup_id: bytes,
    created_unix: int,
    source_vault_id: bytes,
    source_generation: int,
    keyfile_id: bytes,
    kdf_id: int,
    kdf_version: int,
    time_cost: int,
    memory_cost: int,
    parallelism: int,
    content: dict[str, Any],
) -> dict[str, Any]:
    """Build a complete synthetic backup envelope."""
    aad = build_backup_aad(
        envelope_version=1,
        backup_id=backup_id,
        created_unix=created_unix,
        source_vault_id=source_vault_id,
        source_generation=source_generation,
        keyfile_id=keyfile_id,
        kdf_id=kdf_id,
        kdf_version=kdf_version,
        time_cost=time_cost,
        memory_cost=memory_cost,
        parallelism=parallelism,
    )
    ciphertext, tag = encrypt_aes_gcm(key, nonce, aad, serialize_strict(content))
    return {
        "format": BACKUP_FORMAT,
        "envelope_version": 1,
        "cipher": CIPHER,
        "backup_id": backup_id.hex(),
        "created_unix": created_unix,
        "source": {
            "vault_id": source_vault_id.hex(),
            "generation": source_generation,
        },
        "keyfile_id": keyfile_id.hex(),
        "kdf": {
            "id": kdf_id,
            "version": kdf_version,
            "time_cost": time_cost,
            "memory_cost": memory_cost,
            "parallelism": parallelism,
        },
        "nonce": nonce.hex(),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
        "tag": tag.hex(),
    }


if __name__ == "__main__":
    print("reference_vault.py: import this module from vector generation tests")
