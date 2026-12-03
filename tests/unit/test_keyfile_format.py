"""T026/T050: MKEYFILE v1 layout, parsing, and tag computation."""

from __future__ import annotations

import struct

import pytest

from masterkey.constants import (
    INTEGRITY_COVERED_BYTES,
    KEYFILE_SIZE,
    TAG_SIZE,
    VERIFICATION_COVERED_BYTES,
)
from masterkey.errors import KeyfileFormatError, UnsupportedVersionError
from masterkey.keyfile.format import (
    KdfParams,
    Keyfile,
    VerificationRecord,
    compute_integrity_tag,
    compute_verification_tag,
    parse_keyfile,
    serialize_keyfile,
)
from tests.support import iter_vectors, load_vector


def _vector_bytes() -> bytes:
    return bytes.fromhex(load_vector("keyfile-001.json")["expected"]["keyfile_hex"])


def _valid_keyfile() -> Keyfile:
    return parse_keyfile(_vector_bytes())


def test_serialized_record_is_exactly_144_bytes() -> None:
    assert KEYFILE_SIZE == 144
    assert len(_valid_keyfile().to_bytes()) == 144


def test_field_offsets_and_values() -> None:
    raw = _vector_bytes()
    assert raw[0:8] == b"MKEYFILE"
    assert struct.unpack_from(">H", raw, 8)[0] == 1
    assert struct.unpack_from(">H", raw, 10)[0] == 0
    assert raw[12] == 1
    assert raw[13] == 19
    assert raw[14:16] == b"\x00\x00"
    assert struct.unpack_from(">I", raw, 16)[0] == 3
    assert struct.unpack_from(">I", raw, 20)[0] == 65536
    assert raw[24] == 4
    assert raw[25:32] == b"\x00" * 7
    assert len(raw[32:48]) == 16
    assert len(raw[48:80]) == 32
    assert len(raw[80:112]) == 32
    assert len(raw[112:144]) == 32


def test_parse_and_serialize_roundtrip() -> None:
    raw = _vector_bytes()
    keyfile = parse_keyfile(raw)
    assert serialize_keyfile(keyfile) == raw
    assert keyfile.to_bytes() == raw
    assert keyfile.kdf_params == KdfParams(time_cost=3, memory_cost=65536, parallelism=4)
    assert keyfile.verification_record.covered_bytes == range(0, 80)


def test_parse_rejects_wrong_lengths_and_marker() -> None:
    good = _vector_bytes()
    for data in (b"", good[:143], good + b"\x00", b"not a masterkey keyfile"):
        with pytest.raises(KeyfileFormatError):
            parse_keyfile(data)
    bad_magic = bytes([good[0] ^ 0xFF]) + good[1:]
    with pytest.raises(KeyfileFormatError):
        parse_keyfile(bad_magic)


def test_parse_rejects_unsupported_versions() -> None:
    good = bytearray(_vector_bytes())
    good[8:10] = struct.pack(">H", 2)
    with pytest.raises(UnsupportedVersionError):
        parse_keyfile(bytes(good))
    good = bytearray(_vector_bytes())
    good[12] = 2
    with pytest.raises(UnsupportedVersionError):
        parse_keyfile(bytes(good))
    good = bytearray(_vector_bytes())
    good[13] = 18
    with pytest.raises(UnsupportedVersionError):
        parse_keyfile(bytes(good))


def test_parse_rejects_flags_reserved_bytes_and_bad_parameters() -> None:
    mutations = [
        (10, 1),
        (14, 1),
        (25, 1),
        (24, 0),
        (24, 9),
    ]
    for offset, value in mutations:
        raw = bytearray(_vector_bytes())
        raw[offset] = value
        with pytest.raises(KeyfileFormatError):
            parse_keyfile(bytes(raw))
    raw = bytearray(_vector_bytes())
    raw[16:20] = struct.pack(">I", 2)
    with pytest.raises(KeyfileFormatError):
        parse_keyfile(bytes(raw))
    raw = bytearray(_vector_bytes())
    raw[20:24] = struct.pack(">I", 65537)
    with pytest.raises(KeyfileFormatError):
        parse_keyfile(bytes(raw))


def test_keyfile_construction_validates_every_field() -> None:
    valid = _valid_keyfile()
    with pytest.raises(KeyfileFormatError):
        Keyfile(salt=b"", key_material=valid.key_material)
    with pytest.raises(KeyfileFormatError):
        Keyfile(salt=b"\x00" * 16, key_material=b"\x00" * 31)
    with pytest.raises(KeyfileFormatError):
        Keyfile(salt=b"\x00" * 16, key_material=b"\x00" * 32, verification_tag=b"\x00" * 31)
    with pytest.raises(KeyfileFormatError):
        Keyfile(flags=1, salt=b"\x00" * 16, key_material=b"\x00" * 32)
    with pytest.raises(UnsupportedVersionError):
        Keyfile(format_version=2, salt=b"\x00" * 16, key_material=b"\x00" * 32)


def test_kdf_parameters_are_validated() -> None:
    assert KdfParams().time_cost == 3
    with pytest.raises(KeyfileFormatError):
        KdfParams(time_cost=2)
    with pytest.raises(KeyfileFormatError):
        KdfParams(memory_cost=65537)
    with pytest.raises(KeyfileFormatError):
        KdfParams(parallelism=9)


def test_verification_record_requires_a_32_byte_tag() -> None:
    with pytest.raises(KeyfileFormatError):
        VerificationRecord(tag=b"\x00" * 31)
    assert "redacted" in repr(VerificationRecord(tag=b"\x00" * TAG_SIZE))


def test_tags_match_the_independent_vector() -> None:
    vector = load_vector("keyfile-001.json")
    raw = bytes.fromhex(vector["expected"]["keyfile_hex"])
    salt = bytes.fromhex(vector["inputs"]["salt_hex"])
    key_material = bytes.fromhex(vector["inputs"]["key_material_hex"])
    k_pw = bytes.fromhex(vector["expected"]["k_pw_hex"])

    verification = compute_verification_tag(
        k_pw,
        key_material,
        salt,
        raw[:VERIFICATION_COVERED_BYTES],
    )
    assert verification.hex() == vector["expected"]["verification_tag_hex"]
    integrity = compute_integrity_tag(key_material, salt, raw[:INTEGRITY_COVERED_BYTES])
    assert integrity.hex() == vector["expected"]["integrity_tag_hex"]


def test_tag_helpers_enforce_covered_lengths() -> None:
    with pytest.raises(ValueError):
        compute_integrity_tag(b"\x00" * 32, b"\x00" * 16, b"\x00" * 111)
    with pytest.raises(ValueError):
        compute_verification_tag(b"\x00" * 32, b"\x00" * 32, b"\x00" * 16, b"\x00" * 81)


def test_repr_redacts_key_material_and_tags() -> None:
    keyfile = _valid_keyfile()
    text = repr(keyfile)
    assert "redacted" in text
    assert keyfile.key_material.hex() not in text
    assert keyfile.salt.hex() not in text
    assert keyfile.integrity_tag.hex() not in text


def test_negative_keyfile_vectors_are_rejected_structurally() -> None:
    for vector in iter_vectors("negative-"):
        raw = bytes.fromhex(vector["inputs"]["keyfile_hex"])
        expected = vector["expected"]["error_code"]
        if expected == "KEYFILE_INTEGRITY":
            parse_keyfile(raw)
            continue
        with pytest.raises((KeyfileFormatError, UnsupportedVersionError)) as caught:
            parse_keyfile(raw)
        assert caught.value.code == expected


def test_non_bytes_parse_input_is_rejected() -> None:
    with pytest.raises(TypeError):
        parse_keyfile("text")  # type: ignore[arg-type]
