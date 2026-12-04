"""T007: exact 116-byte backup associated-data layout."""

from __future__ import annotations

import struct

import pytest

from masterkey.constants import BACKUP_AAD_SIZE
from masterkey.vault.aad import build_backup_aad

BACKUP_ID = bytes.fromhex("ffeeddccbbaa99887766554433221100")
VAULT_ID = bytes.fromhex("00112233445566778899aabbccddeeff")
KEYFILE_ID = bytes.fromhex("11" * 32)
LABEL = b"MasterKey/v1/backup-aad"


def _aad(**overrides: object) -> bytes:
    values: dict[str, object] = {
        "envelope_version": 1,
        "backup_id": BACKUP_ID,
        "created_unix": 1764835200,
        "source_vault_id": VAULT_ID,
        "source_generation": 42,
        "keyfile_id": KEYFILE_ID,
        "kdf_id": 1,
        "kdf_version": 19,
        "time_cost": 3,
        "memory_cost": 65536,
        "parallelism": 4,
    }
    values.update(overrides)
    return build_backup_aad(**values)  # type: ignore[arg-type]


def expected_bytes() -> bytes:
    return (
        LABEL
        + struct.pack(">H", 1)
        + BACKUP_ID
        + struct.pack(">Q", 1764835200)
        + VAULT_ID
        + struct.pack(">Q", 42)
        + KEYFILE_ID
        + struct.pack(">B", 1)
        + struct.pack(">B", 19)
        + struct.pack(">I", 3)
        + struct.pack(">I", 65536)
        + struct.pack(">B", 4)
    )


def test_backup_aad_has_exact_length_and_label() -> None:
    aad = _aad()
    assert len(aad) == BACKUP_AAD_SIZE == 116
    assert aad.startswith(LABEL)
    assert aad == expected_bytes()


def test_backup_aad_field_offsets_are_fixed() -> None:
    aad = _aad()
    assert aad[0:23] == LABEL
    assert aad[23:25] == b"\x00\x01"
    assert aad[25:41] == BACKUP_ID
    assert aad[41:49] == (1764835200).to_bytes(8, "big")
    assert aad[49:65] == VAULT_ID
    assert aad[65:73] == (42).to_bytes(8, "big")
    assert aad[73:105] == KEYFILE_ID
    assert aad[105:106] == b"\x01"
    assert aad[106:107] == b"\x13"
    assert aad[107:111] == (3).to_bytes(4, "big")
    assert aad[111:115] == (65536).to_bytes(4, "big")
    assert aad[115:116] == b"\x04"


def test_each_backup_field_changes_only_its_own_bytes() -> None:
    base = _aad()
    cases = [
        ("envelope_version", 2, 23, 25),
        ("created_unix", 1764835201, 41, 49),
        ("source_generation", 43, 65, 73),
        ("kdf_id", 2, 105, 106),
        ("kdf_version", 20, 106, 107),
        ("time_cost", 4, 107, 111),
        ("memory_cost", 66560, 111, 115),
        ("parallelism", 5, 115, 116),
    ]
    for field, value, start, end in cases:
        changed = _aad(**{field: value})
        assert len(changed) == 116
        assert changed[:start] == base[:start]
        assert changed[start:end] != base[start:end]
        assert changed[end:] == base[end:]


def test_hexadecimal_identifiers_match_raw_bytes() -> None:
    assert (
        _aad(backup_id=BACKUP_ID.hex(), source_vault_id=VAULT_ID.hex(), keyfile_id=KEYFILE_ID.hex())
        == _aad()
    )


def test_backup_aad_rejects_invalid_values() -> None:
    bad_values = [
        {"envelope_version": 2**16},
        {"created_unix": -1},
        {"created_unix": 2**64},
        {"source_generation": 2**64},
        {"kdf_id": 256},
        {"parallelism": -1},
        {"created_unix": False},
    ]
    for bad in bad_values:
        with pytest.raises(ValueError):
            _aad(**bad)
    with pytest.raises(ValueError):
        _aad(backup_id=b"\x00" * 15)
    with pytest.raises(ValueError):
        _aad(source_vault_id="AA" * 16)
    with pytest.raises(TypeError):
        _aad(backup_id=object())
