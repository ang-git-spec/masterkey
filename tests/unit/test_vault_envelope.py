"""T013: strict ``vault-format-v1`` envelope parsing and validation."""

from __future__ import annotations

import hashlib
from unittest.mock import patch

import pytest

from masterkey.errors import (
    UnsupportedVersionError,
    VaultFormatError,
)
from masterkey.vault import json_strict
from masterkey.vault.envelope import KdfProfile, VaultEnvelope, parse_vault_envelope
from tests.vault_support import synthetic_keyfile

VAULT_ID = bytes.fromhex("00112233445566778899aabbccddeeff")
NONCE = bytes(range(12))
TAG = bytes(range(16))


def _keyfile_id() -> bytes:
    return hashlib.sha256(synthetic_keyfile().to_bytes()).digest()


def make_envelope(**overrides: object) -> VaultEnvelope:
    values: dict[str, object] = {
        "format": "MKEYVAULT",
        "envelope_version": 1,
        "cipher": "AES-256-GCM",
        "vault_id": VAULT_ID,
        "generation": 7,
        "keyfile_id": _keyfile_id(),
        "kdf": KdfProfile.from_keyfile(synthetic_keyfile()),
        "nonce": NONCE,
        "ciphertext": b"synthetic-ciphertext",
        "tag": TAG,
    }
    values.update(overrides)
    return VaultEnvelope(**values)  # type: ignore[arg-type]


def test_valid_envelope_round_trips_canonically() -> None:
    envelope = make_envelope()
    encoded = envelope.serialize()
    parsed = parse_vault_envelope(encoded)
    assert parsed == envelope
    assert parsed.associated_data() == envelope.associated_data()
    assert len(parsed.associated_data()) == 91
    assert parsed.vault_id_hex == VAULT_ID.hex()
    assert parsed.keyfile_id_hex == _keyfile_id().hex()


def test_envelope_has_exactly_the_contract_fields() -> None:
    payload = make_envelope().to_dict()
    assert set(payload) == {
        "format",
        "envelope_version",
        "cipher",
        "vault_id",
        "generation",
        "keyfile_id",
        "kdf",
        "nonce",
        "ciphertext",
        "tag",
    }
    assert set(payload["kdf"]) == {
        "id",
        "version",
        "time_cost",
        "memory_cost",
        "parallelism",
    }
    assert payload["ciphertext"] == "c3ludGhldGljLWNpcGhlcnRleHQ="


def test_format_cipher_and_identity_failures() -> None:
    for overrides in (
        {"format": "MKEYVAULT2"},
        {"format": 1},
        {"cipher": "CHACHA20"},
        {"vault_id": b"\x00" * 15},
        {"vault_id": "00112233445566778899aabbccddeeff"},
        {"keyfile_id": b"\x00" * 31},
        {"keyfile_id": b"\x00" * 33},
        {"nonce": b"\x00" * 11},
        {"nonce": b"\x00" * 13},
        {"tag": b"\x00" * 15},
        {"tag": b"\x00" * 17},
        {"ciphertext": "text"},
        {"kdf": None},
    ):
        with pytest.raises(VaultFormatError):
            make_envelope(**overrides)


def test_generation_and_version_ranges() -> None:
    for value in (0, 2**32, -1, True):
        with pytest.raises(VaultFormatError):
            make_envelope(generation=value)
    with pytest.raises(UnsupportedVersionError):
        make_envelope(envelope_version=2)


def test_parse_rejects_unknown_missing_and_duplicate_fields() -> None:
    payload = make_envelope().to_dict()
    payload["unknown"] = 1
    with pytest.raises(VaultFormatError):
        parse_vault_envelope(json_strict.serialize_strict(payload))
    payload = make_envelope().to_dict()
    del payload["nonce"]
    with pytest.raises(VaultFormatError):
        parse_vault_envelope(json_strict.serialize_strict(payload))
    with pytest.raises(VaultFormatError):
        parse_vault_envelope(b'{"format":"MKEYVAULT","format":"MKEYVAULT"}')
    with pytest.raises(VaultFormatError):
        parse_vault_envelope(b"[]")


def test_parse_rejects_bad_hex_and_base64_syntax() -> None:
    payload = make_envelope().to_dict()
    payload["vault_id"] = payload["vault_id"].upper()
    with pytest.raises(VaultFormatError):
        parse_vault_envelope(json_strict.serialize_strict(payload))
    payload = make_envelope().to_dict()
    payload["keyfile_id"] = "zz" * 32
    with pytest.raises(VaultFormatError):
        parse_vault_envelope(json_strict.serialize_strict(payload))
    payload = make_envelope().to_dict()
    payload["ciphertext"] = "not base64!"
    with pytest.raises(VaultFormatError):
        parse_vault_envelope(json_strict.serialize_strict(payload))
    payload = make_envelope().to_dict()
    payload["tag"] = "00"
    with pytest.raises(VaultFormatError):
        parse_vault_envelope(json_strict.serialize_strict(payload))


def test_parse_maps_unknown_version_distinctly() -> None:
    payload = make_envelope().to_dict()
    payload["envelope_version"] = 2
    with pytest.raises(UnsupportedVersionError):
        parse_vault_envelope(json_strict.serialize_strict(payload))
    payload = make_envelope().to_dict()
    payload["kdf"]["version"] = 20
    with pytest.raises(UnsupportedVersionError):
        parse_vault_envelope(json_strict.serialize_strict(payload))


def test_keyfile_identity_and_kdf_equality_are_required() -> None:
    keyfile = synthetic_keyfile()
    data = make_envelope().serialize()
    assert parse_vault_envelope(data, keyfile=keyfile) == make_envelope()
    with pytest.raises(VaultFormatError):
        parse_vault_envelope(data, keyfile=synthetic_keyfile(material_byte=0x23))
    with pytest.raises(VaultFormatError):
        parse_vault_envelope(data, keyfile=object())  # type: ignore[arg-type]


def test_kdf_profile_rejects_wrong_identifier_and_parameters() -> None:
    with pytest.raises(VaultFormatError):
        KdfProfile(id=2, version=19, time_cost=3, memory_cost=65536, parallelism=4)
    with pytest.raises(UnsupportedVersionError):
        KdfProfile(id=1, version=18, time_cost=3, memory_cost=65536, parallelism=4)
    with pytest.raises(VaultFormatError):
        KdfProfile(id=1, version=19, time_cost=0, memory_cost=65536, parallelism=4)
    with pytest.raises(VaultFormatError):
        KdfProfile(id=1, version=19, time_cost=3, memory_cost=0, parallelism=4)
    with pytest.raises(VaultFormatError):
        KdfProfile(id=1, version=19, time_cost=3, memory_cost=65536, parallelism=0)


def test_file_and_content_size_limits_are_enforced() -> None:
    with patch("masterkey.vault.envelope.VAULT_MAX_FILE_BYTES", 8):
        with pytest.raises(VaultFormatError):
            make_envelope().serialize()
        with pytest.raises(VaultFormatError):
            parse_vault_envelope(make_envelope().serialize())
