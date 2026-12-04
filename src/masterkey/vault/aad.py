"""Associated-data builders for the vault and backup envelopes.

The AAD is built from typed field values, never from JSON text. The vault layout is
exactly 91 bytes and the backup layout is exactly 116 bytes. Changing a field, width,
or endianness requires a new format version.
"""

from __future__ import annotations

import struct

from masterkey.constants import (
    BACKUP_AAD_SIZE,
    LABEL_BACKUP_AAD,
    LABEL_VAULT_AAD,
    VAULT_AAD_SIZE,
)


def _identifier_bytes(value: bytes | str, *, name: str, size: int) -> bytes:
    """Return a fixed-size identifier from bytes or lowercase hexadecimal text."""
    if isinstance(value, str):
        try:
            raw = bytes.fromhex(value)
        except ValueError as exc:
            raise ValueError(f"{name} must be hexadecimal") from exc
        if value != value.lower() or len(value) != size * 2:
            raise ValueError(f"{name} must be lowercase hexadecimal")
    elif isinstance(value, bytes):
        raw = value
    else:
        raise TypeError(f"{name} must be bytes or hexadecimal text")
    if len(raw) != size:
        raise ValueError(f"{name} must be exactly {size} bytes")
    return raw


def _integer(value: int, *, name: str, maximum: int) -> int:
    """Validate an unsigned integer for a fixed-width AAD field."""
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(f"{name} must be an integer")
    if value < 0 or value > maximum:
        raise ValueError(f"{name} is out of range")
    return value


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
    """Build the exact 91-byte ``vault-format-v1`` associated data."""
    fields = (
        LABEL_VAULT_AAD
        + struct.pack(">H", _integer(envelope_version, name="envelope_version", maximum=0xFFFF))
        + _identifier_bytes(vault_id, name="vault_id", size=16)
        + struct.pack(">Q", _integer(generation, name="generation", maximum=0xFFFFFFFFFFFFFFFF))
        + _identifier_bytes(keyfile_id, name="keyfile_id", size=32)
        + struct.pack(">B", _integer(kdf_id, name="kdf_id", maximum=0xFF))
        + struct.pack(">B", _integer(kdf_version, name="kdf_version", maximum=0xFF))
        + struct.pack(">I", _integer(time_cost, name="time_cost", maximum=0xFFFFFFFF))
        + struct.pack(">I", _integer(memory_cost, name="memory_cost", maximum=0xFFFFFFFF))
        + struct.pack(">B", _integer(parallelism, name="parallelism", maximum=0xFF))
    )
    if len(fields) != VAULT_AAD_SIZE:
        raise AssertionError("vault AAD length invariant violated")
    return fields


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
    """Build the exact 116-byte ``backup-format-v1`` associated data."""
    fields = (
        LABEL_BACKUP_AAD
        + struct.pack(">H", _integer(envelope_version, name="envelope_version", maximum=0xFFFF))
        + _identifier_bytes(backup_id, name="backup_id", size=16)
        + struct.pack(">Q", _integer(created_unix, name="created_unix", maximum=0xFFFFFFFFFFFFFFFF))
        + _identifier_bytes(source_vault_id, name="source_vault_id", size=16)
        + struct.pack(
            ">Q",
            _integer(source_generation, name="source_generation", maximum=0xFFFFFFFFFFFFFFFF),
        )
        + _identifier_bytes(keyfile_id, name="keyfile_id", size=32)
        + struct.pack(">B", _integer(kdf_id, name="kdf_id", maximum=0xFF))
        + struct.pack(">B", _integer(kdf_version, name="kdf_version", maximum=0xFF))
        + struct.pack(">I", _integer(time_cost, name="time_cost", maximum=0xFFFFFFFF))
        + struct.pack(">I", _integer(memory_cost, name="memory_cost", maximum=0xFFFFFFFF))
        + struct.pack(">B", _integer(parallelism, name="parallelism", maximum=0xFF))
    )
    if len(fields) != BACKUP_AAD_SIZE:
        raise AssertionError("backup AAD length invariant violated")
    return fields
