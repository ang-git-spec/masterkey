"""T029: GenerationRequest validation and byte-exact context encoding."""

from __future__ import annotations

import struct

import pytest

from masterkey.errors import UnsupportedVersionError
from masterkey.generation.context import GenerationRequest, encode_context
from masterkey.policy.encoding import encode_policy
from masterkey.policy.model import PasswordPolicy

POLICY_BYTES = encode_policy(PasswordPolicy.default())


def _request(**overrides: object) -> GenerationRequest:
    values: dict[str, object] = {
        "k_gen": b"k" * 32,
        "algorithm_version": 1,
        "service_canonical": b"svc",
        "account_canonical": b"acct",
        "policy_canonical": POLICY_BYTES,
    }
    values.update(overrides)
    return GenerationRequest(**values)  # type: ignore[arg-type]


def test_valid_request_is_accepted_and_redacted() -> None:
    request = _request()
    text = repr(request)
    assert "redacted" in text
    assert "kkkk" not in text


def test_k_gen_must_be_32_bytes() -> None:
    with pytest.raises(ValueError):
        _request(k_gen=b"short")
    with pytest.raises(ValueError):
        _request(k_gen=b"k" * 33)


def test_algorithm_version_must_be_exactly_one() -> None:
    with pytest.raises(UnsupportedVersionError):
        _request(algorithm_version=2)
    with pytest.raises(UnsupportedVersionError):
        _request(algorithm_version=True)


def test_identifier_lengths_are_enforced() -> None:
    with pytest.raises(ValueError):
        _request(service_canonical=b"")
    with pytest.raises(ValueError):
        _request(service_canonical=b"s" * 4097)
    with pytest.raises(ValueError):
        _request(account_canonical=b"")
    with pytest.raises(ValueError):
        _request(account_canonical=b"a" * 4097)


def test_policy_byte_length_is_enforced() -> None:
    with pytest.raises(ValueError):
        _request(policy_canonical=b"\x00" * 8)
    with pytest.raises(ValueError):
        _request(policy_canonical=b"\x00" * 1034)


def test_context_encoding_is_byte_exact() -> None:
    request = _request(
        service_canonical=b"abc",
        account_canonical=b"de",
        policy_canonical=POLICY_BYTES,
    )
    encoded = encode_context(request)
    expected = (
        struct.pack(">I", 3)
        + b"abc"
        + struct.pack(">I", 2)
        + b"de"
        + struct.pack(">I", len(POLICY_BYTES))
        + POLICY_BYTES
        + struct.pack(">H", 1)
    )
    assert encoded == expected
    assert len(encoded) == 4 + 3 + 4 + 2 + 4 + 9 + 2
