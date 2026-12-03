"""T014: HKDF-SHA-256 salt contexts, labels, and output length."""

from __future__ import annotations

import hashlib

import pytest

from masterkey.constants import LABEL_HKDF_SALT_PREFIX
from masterkey.crypto.hkdf import DEFAULT_SUBKEY_LENGTH, derive_subkey, salt_ctx
from tests.vectors.tools import reference_pwdgen as ref


def test_salt_context_matches_documented_formula() -> None:
    keyfile_salt = bytes(range(16))
    label = b"MasterKey/v1/keyfile-integrity"
    expected = hashlib.sha256(LABEL_HKDF_SALT_PREFIX + keyfile_salt + label).digest()
    assert salt_ctx(keyfile_salt, label) == expected
    assert len(expected) == 32


def test_distinct_labels_produce_distinct_salt_contexts() -> None:
    keyfile_salt = bytes(range(16))
    assert salt_ctx(keyfile_salt, b"label-a") != salt_ctx(keyfile_salt, b"label-b")


def test_derive_subkey_is_32_bytes_and_label_separated() -> None:
    ikm = bytes(range(32))
    keyfile_salt = bytes(range(16, 32))
    first = derive_subkey(ikm, keyfile_salt, b"MasterKey/v1/password-generation")
    second = derive_subkey(ikm, keyfile_salt, b"MasterKey/v1/password-stream")
    assert len(first) == DEFAULT_SUBKEY_LENGTH == 32
    assert first != second


def test_derive_subkey_matches_independent_reference() -> None:
    ikm = bytes(range(32))
    keyfile_salt = bytes(range(16))
    label = b"MasterKey/v1/keyfile-verification"
    assert derive_subkey(ikm, keyfile_salt, label) == ref.derive_subkey(ikm, keyfile_salt, label)


def test_derive_subkey_honors_requested_length() -> None:
    result = derive_subkey(b"input", bytes(16), b"label", length=16)
    assert len(result) == 16


def test_invalid_inputs_are_rejected() -> None:
    with pytest.raises(ValueError):
        salt_ctx(b"\x00" * 15, b"label")
    with pytest.raises(ValueError):
        salt_ctx(b"\x00" * 16, b"")
    with pytest.raises(ValueError):
        salt_ctx(b"\x00" * 16, "non-ascii-label-\u00e9")
    with pytest.raises(ValueError):
        derive_subkey(b"", bytes(16), b"label")
    with pytest.raises(ValueError):
        derive_subkey(b"input", bytes(16), b"label", length=0)
    with pytest.raises(ValueError):
        derive_subkey(b"input", b"\x00" * 16, b"label", length=True)  # type: ignore[arg-type]
