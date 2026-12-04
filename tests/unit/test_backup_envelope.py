"""T025: strict ``backup-format-v1`` envelope parsing and validation."""

from __future__ import annotations

import hashlib
from unittest.mock import patch

import pytest

from masterkey.backup.envelope import (
    BackupEnvelope,
    BackupSource,
    parse_backup_envelope,
)
from masterkey.errors import BackupFormatError, UnsupportedVersionError
from masterkey.vault import json_strict
from masterkey.vault.envelope import KdfProfile
from tests.vault_support import synthetic_keyfile

VAULT_ID = bytes.fromhex("00112233445566778899aabbccddeeff")
BACKUP_ID = bytes.fromhex("ffeeddccbbaa99887766554433221100")
NONCE = bytes(range(12))
TAG = bytes(range(16))


def _keyfile_id() -> bytes:
    return hashlib.sha256(synthetic_keyfile().to_bytes()).digest()


def make_envelope(**overrides: object) -> BackupEnvelope:
    values: dict[str, object] = {
        "format": "MKEYBACKUP",
        "envelope_version": 1,
        "cipher": "AES-256-GCM",
        "backup_id": BACKUP_ID,
        "created_unix": 1764835200,
        "source": BackupSource(vault_id=VAULT_ID, generation=42),
        "keyfile_id": _keyfile_id(),
        "kdf": KdfProfile.from_keyfile(synthetic_keyfile()),
        "nonce": NONCE,
        "ciphertext": b"synthetic-backup-ciphertext",
        "tag": TAG,
    }
    values.update(overrides)
    return BackupEnvelope(**values)  # type: ignore[arg-type]


def test_valid_backup_envelope_round_trips_canonically() -> None:
    envelope = make_envelope()
    parsed = parse_backup_envelope(envelope.serialize())
    assert parsed == envelope
    assert len(parsed.associated_data()) == 116
    assert parsed.backup_id_hex == BACKUP_ID.hex()
    assert parsed.source.vault_id_hex == VAULT_ID.hex()
    assert parsed.source.generation == 42


def test_backup_envelope_has_exactly_the_contract_fields() -> None:
    payload = make_envelope().to_dict()
    assert set(payload) == {
        "format",
        "envelope_version",
        "cipher",
        "backup_id",
        "created_unix",
        "source",
        "keyfile_id",
        "kdf",
        "nonce",
        "ciphertext",
        "tag",
    }
    assert set(payload["source"]) == {"vault_id", "generation"}
    assert set(payload["kdf"]) == {
        "id",
        "version",
        "time_cost",
        "memory_cost",
        "parallelism",
    }


def test_format_cipher_and_field_shape_failures() -> None:
    for overrides in (
        {"format": "MKEYVAULT"},
        {"format": 1},
        {"cipher": "AES-128-GCM"},
        {"backup_id": b"\x00" * 15},
        {"backup_id": "ffeeddccbbaa99887766554433221100"},
        {"keyfile_id": b"\x00" * 31},
        {"nonce": b"\x00" * 11},
        {"tag": b"\x00" * 15},
        {"ciphertext": "text"},
        {"source": {"vault_id": VAULT_ID, "generation": 42}},
        {"kdf": None},
    ):
        with pytest.raises(BackupFormatError):
            make_envelope(**overrides)


def test_created_unix_and_source_generation_ranges() -> None:
    for value in (-1, 2**64, True):
        with pytest.raises(BackupFormatError):
            make_envelope(created_unix=value)
    for value in (0, 2**32, -1, True):
        with pytest.raises(BackupFormatError):
            make_envelope(source=BackupSource(vault_id=VAULT_ID, generation=value))
    with pytest.raises(BackupFormatError):
        BackupSource(vault_id=b"\x00" * 15, generation=1)
    with pytest.raises(BackupFormatError):
        BackupSource(vault_id=bytearray(16), generation=1)  # type: ignore[arg-type]


def test_unknown_version_is_distinct_from_structural_failure() -> None:
    with pytest.raises(UnsupportedVersionError):
        make_envelope(envelope_version=2)
    payload = make_envelope().to_dict()
    payload["envelope_version"] = 2
    with pytest.raises(UnsupportedVersionError):
        parse_backup_envelope(json_strict.serialize_strict(payload))
    payload = make_envelope().to_dict()
    payload["kdf"]["version"] = 20
    with pytest.raises(UnsupportedVersionError):
        parse_backup_envelope(json_strict.serialize_strict(payload))


def test_parse_rejects_unknown_missing_duplicate_and_nested_fields() -> None:
    payload = make_envelope().to_dict()
    payload["unknown"] = 1
    with pytest.raises(BackupFormatError):
        parse_backup_envelope(json_strict.serialize_strict(payload))
    payload = make_envelope().to_dict()
    del payload["source"]
    with pytest.raises(BackupFormatError):
        parse_backup_envelope(json_strict.serialize_strict(payload))
    payload = make_envelope().to_dict()
    payload["source"]["extra"] = 1
    with pytest.raises(BackupFormatError):
        parse_backup_envelope(json_strict.serialize_strict(payload))
    with pytest.raises(BackupFormatError):
        parse_backup_envelope(b'{"format":"MKEYBACKUP","format":"MKEYBACKUP"}')
    with pytest.raises(BackupFormatError):
        parse_backup_envelope(b"[]")


def test_parse_rejects_bad_hex_and_base64_syntax() -> None:
    payload = make_envelope().to_dict()
    payload["backup_id"] = payload["backup_id"].upper()
    with pytest.raises(BackupFormatError):
        parse_backup_envelope(json_strict.serialize_strict(payload))
    payload = make_envelope().to_dict()
    payload["source"]["vault_id"] = "zz" * 16
    with pytest.raises(BackupFormatError):
        parse_backup_envelope(json_strict.serialize_strict(payload))
    payload = make_envelope().to_dict()
    payload["ciphertext"] = "not base64!"
    with pytest.raises(BackupFormatError):
        parse_backup_envelope(json_strict.serialize_strict(payload))


def test_keyfile_identity_and_kdf_equality_are_required() -> None:
    keyfile = synthetic_keyfile()
    data = make_envelope().serialize()
    assert parse_backup_envelope(data, keyfile=keyfile) == make_envelope()
    with pytest.raises(BackupFormatError):
        parse_backup_envelope(data, keyfile=synthetic_keyfile(material_byte=0x23))
    with pytest.raises(BackupFormatError):
        parse_backup_envelope(data, keyfile=object())  # type: ignore[arg-type]


def test_size_limits_are_enforced() -> None:
    with patch("masterkey.backup.envelope.BACKUP_MAX_FILE_BYTES", 8):
        with pytest.raises(BackupFormatError):
            make_envelope().serialize()
        with pytest.raises(BackupFormatError):
            parse_backup_envelope(make_envelope().serialize())
