"""T007: exact 91-byte vault associated-data layout."""

from __future__ import annotations

import struct

import pytest

from masterkey.constants import VAULT_AAD_SIZE
from masterkey.vault.aad import build_vault_aad

VAULT_ID = bytes.fromhex("00112233445566778899aabbccddeeff")
KEYFILE_ID = bytes.fromhex("11" * 32)
LABEL = b"MasterKey/v1/vault-aad"


def _aad(**overrides: object) -> bytes:
    values: dict[str, object] = {
        "envelope_version": 1,
        "vault_id": VAULT_ID,
        "generation": 42,
        "keyfile_id": KEYFILE_ID,
        "kdf_id": 1,
        "kdf_version": 19,
        "time_cost": 3,
        "memory_cost": 65536,
        "parallelism": 4,
    }
    values.update(overrides)
    return build_vault_aad(**values)  # type: ignore[arg-type]


def expected_bytes() -> bytes:
    return (
        LABEL
        + struct.pack(">H", 1)
        + VAULT_ID
        + struct.pack(">Q", 42)
        + KEYFILE_ID
        + struct.pack(">B", 1)
        + struct.pack(">B", 19)
        + struct.pack(">I", 3)
        + struct.pack(">I", 65536)
        + struct.pack(">B", 4)
    )


def test_vault_aad_has_exact_length_and_label() -> None:
    aad = _aad()
    assert len(aad) == VAULT_AAD_SIZE == 91
    assert aad.startswith(LABEL)
    assert aad == expected_bytes()


def test_vault_aad_field_offsets_are_fixed() -> None:
    aad = _aad()
    assert aad[0:22] == LABEL
    assert aad[22:24] == b"\x00\x01"
    assert aad[24:40] == VAULT_ID
    assert aad[40:48] == (42).to_bytes(8, "big")
    assert aad[48:80] == KEYFILE_ID
    assert aad[80:81] == b"\x01"
    assert aad[81:82] == b"\x13"
    assert aad[82:86] == (3).to_bytes(4, "big")
    assert aad[86:90] == (65536).to_bytes(4, "big")
    assert aad[90:91] == b"\x04"


def test_each_field_changes_only_its_own_bytes() -> None:
    base = _aad()
    cases = [
        ("envelope_version", 2, 22, 24),
        ("generation", 43, 40, 48),
        ("kdf_id", 2, 80, 81),
        ("kdf_version", 20, 81, 82),
        ("time_cost", 4, 82, 86),
        ("memory_cost", 66560, 86, 90),
        ("parallelism", 5, 90, 91),
    ]
    for field, value, start, end in cases:
        changed = _aad(**{field: value})
        assert len(changed) == 91
        assert changed[:start] == base[:start]
        assert changed[start:end] != base[start:end]
        assert changed[end:] == base[end:]


def test_hexadecimal_identifiers_match_raw_bytes() -> None:
    assert _aad(vault_id=VAULT_ID.hex(), keyfile_id=KEYFILE_ID.hex()) == _aad()


def test_out_of_range_and_mistyped_values_are_rejected() -> None:
    bad_values = [
        {"envelope_version": -1},
        {"envelope_version": 2**16},
        {"generation": -1},
        {"generation": 2**64},
        {"kdf_id": -1},
        {"kdf_id": 256},
        {"kdf_version": 256},
        {"time_cost": 2**32},
        {"memory_cost": -1},
        {"parallelism": 256},
        {"envelope_version": True},
        {"generation": "1"},
    ]
    for bad in bad_values:
        with pytest.raises(ValueError):
            _aad(**bad)


def test_wrong_identifier_widths_and_syntax_are_rejected() -> None:
    with pytest.raises(ValueError):
        _aad(vault_id=b"\x00" * 15)
    with pytest.raises(ValueError):
        _aad(keyfile_id=b"\x00" * 31)
    with pytest.raises(ValueError):
        _aad(vault_id=VAULT_ID.hex().upper())
    with pytest.raises(ValueError):
        _aad(keyfile_id="zz" * 32)
    with pytest.raises(TypeError):
        _aad(vault_id=123)


def test_missing_arguments_are_rejected() -> None:
    with pytest.raises(TypeError):
        build_vault_aad(1, VAULT_ID, 1, KEYFILE_ID, 1, 19, 3, 65536)  # type: ignore[call-arg]
