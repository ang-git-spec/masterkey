"""T022/T046: policy-encode-v1 bytes, decoding, and the approved symbol set."""

from __future__ import annotations

import struct

import pytest

from masterkey.constants import SYMBOLS_SET
from masterkey.errors import CODE_POLICY_LENGTH, CODE_POLICY_SYMBOL_SET, PolicyError
from masterkey.policy.encoding import decode_policy, encode_policy
from masterkey.policy.model import PasswordPolicy
from tests.support import iter_vectors, policy_from_dict

DEFAULT_POLICY_HEX = "100f01010101010000"


def test_default_policy_encoding_is_the_documented_byte_sequence() -> None:
    encoded = encode_policy(PasswordPolicy.default())
    assert encoded.hex() == DEFAULT_POLICY_HEX
    assert len(encoded) == 9


def test_exclusions_are_deduplicated_and_sorted() -> None:
    policy = PasswordPolicy(
        length=16,
        upper=False,
        lower=False,
        digits=True,
        symbols=False,
        min_upper=0,
        min_lower=0,
        min_digits=1,
        min_symbols=0,
        excluded=("9", "1", "1", "5"),
    )
    encoded = encode_policy(policy)
    assert len(encoded) == 9 + 3 * 4
    assert struct.unpack_from(">H", encoded, 7)[0] == 3
    codepoints = [struct.unpack_from(">I", encoded, 9 + 4 * index)[0] for index in range(3)]
    assert codepoints == [ord("1"), ord("5"), ord("9")]


def test_exclusions_outside_enabled_categories_are_dropped() -> None:
    policy = PasswordPolicy(
        length=16,
        upper=False,
        lower=False,
        digits=True,
        symbols=False,
        min_upper=0,
        min_lower=0,
        min_digits=1,
        min_symbols=0,
        excluded=("A",),
    )
    assert len(encode_policy(policy)) == 9


def test_encode_decode_roundtrip() -> None:
    policies = [
        PasswordPolicy.default(),
        PasswordPolicy(
            length=8,
            upper=False,
            lower=False,
            digits=True,
            symbols=False,
            min_upper=0,
            min_lower=0,
            min_digits=8,
            min_symbols=0,
        ),
        PasswordPolicy(
            length=24,
            upper=True,
            lower=True,
            digits=False,
            symbols=False,
            min_upper=2,
            min_lower=2,
            min_digits=0,
            min_symbols=0,
            excluded=("A", "b"),
        ),
    ]
    for policy in policies:
        assert decode_policy(encode_policy(policy)) == policy


def test_encode_rejects_invalid_policies() -> None:
    with pytest.raises(PolicyError) as caught:
        encode_policy(PasswordPolicy(length=7))
    assert caught.value.code == CODE_POLICY_LENGTH


def test_decode_rejects_malformed_encodings() -> None:
    good = encode_policy(PasswordPolicy.default())
    cases = [
        b"",
        good[:8],
        good + b"\x00",
        bytes([good[0], good[1] | 0xF0]) + good[2:],
        bytes([7]) + good[1:],
        bytes([good[0], good[1], good[2], good[3], good[4], good[5], 2, 0, 0]),
    ]
    for data in cases:
        with pytest.raises(PolicyError):
            decode_policy(data)


def test_decode_rejects_unsorted_duplicate_surrogate_and_out_of_range_codepoints() -> None:
    header = struct.pack(">BBBBBBBH", 16, 0b0100, 0, 0, 1, 0, 1, 2)
    unsorted = header + struct.pack(">II", ord("9"), ord("1"))
    duplicate = header + struct.pack(">II", ord("1"), ord("1"))
    surrogate = struct.pack(">BBBBBBBH", 16, 0b0100, 0, 0, 1, 0, 1, 1) + struct.pack(">I", 0xD800)
    too_high = struct.pack(">BBBBBBBH", 16, 0b0100, 0, 0, 1, 0, 1, 1) + struct.pack(">I", 0x110000)
    for data in (unsorted, duplicate, surrogate, too_high):
        with pytest.raises(PolicyError):
            decode_policy(data)


def test_decode_applies_policy_validation() -> None:
    symbol_two = struct.pack(">BBBBBBBH", 16, 0b0100, 0, 0, 1, 0, 2, 0)
    with pytest.raises(PolicyError) as caught:
        decode_policy(symbol_two)
    assert caught.value.code == CODE_POLICY_SYMBOL_SET


def test_non_bytes_encoding_is_rejected() -> None:
    with pytest.raises(TypeError):
        decode_policy("not bytes")  # type: ignore[arg-type]


def test_approved_symbol_set_is_exact() -> None:
    assert SYMBOLS_SET == "!#$%&()*+,-./:;<=>?@[]^_{|}~"
    assert len(SYMBOLS_SET) == 28
    assert len(set(SYMBOLS_SET)) == 28
    assert list(SYMBOLS_SET) == sorted(SYMBOLS_SET)
    assert all(0x21 <= ord(char) <= 0x7E for char in SYMBOLS_SET)
    for forbidden in (" ", '"', "'", "\\", "`"):
        assert forbidden not in SYMBOLS_SET


def test_policy_encoding_vectors() -> None:
    for vector in iter_vectors("policy-0"):
        policy = policy_from_dict(vector["inputs"]["policy"])
        encoded = encode_policy(policy)
        assert encoded.hex() == vector["expected"]["policy_canonical_hex"]
        decoded = decode_policy(encoded)
        assert encode_policy(decoded) == encoded
        assert decoded.length == policy.length
        assert decoded.categories == policy.categories
        assert decoded.minimums == policy.minimums
