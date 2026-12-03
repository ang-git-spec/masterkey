"""T048/T049: generic authentication failures and structural rejection."""

from __future__ import annotations

import tempfile
from pathlib import Path

import pytest

from masterkey.errors import (
    AuthenticationError,
    KeyfileFormatError,
    KeyfileIntegrityError,
    UnsupportedVersionError,
)
from masterkey.keyfile.format import parse_keyfile
from masterkey.keyfile.service import VerificationResult, load_keyfile, verify_keyfile
from masterkey.secrets import Passphrase
from tests.support import load_vector, require_argon2
from tests.vectors.tools import reference_pwdgen as ref

PASSPHRASE = "correct horse battery staple"
OTHER_PASSPHRASE = "another synthetic passphrase 123"
PARAMS = {"time_cost": 3, "memory_cost": 65536, "parallelism": 4}


def _vector_bytes() -> bytes:
    return bytes.fromhex(load_vector("keyfile-001.json")["expected"]["keyfile_hex"])


def _second_keyfile() -> bytes:
    return ref.build_keyfile(
        OTHER_PASSPHRASE,
        bytes(range(16, 32)),
        bytes(range(32, 64)),
        PARAMS,
    )


def test_structural_failures_are_rejected_before_generation() -> None:
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        cases = [
            ("empty.keyfile", b"", KeyfileFormatError),
            ("truncated.keyfile", _vector_bytes()[:143], KeyfileFormatError),
            ("oversized.keyfile", _vector_bytes() + b"\x00", KeyfileFormatError),
            ("arbitrary.keyfile", b"not a masterkey keyfile", KeyfileFormatError),
        ]
        for name, data, error in cases:
            path = root / name
            path.write_bytes(data)
            with pytest.raises(error):
                load_keyfile(path)

        unsupported = bytearray(_vector_bytes())
        unsupported[8:10] = (2).to_bytes(2, "big")
        path = root / "unsupported.keyfile"
        path.write_bytes(bytes(unsupported))
        with pytest.raises(UnsupportedVersionError):
            load_keyfile(path)


def test_corrupted_keyfile_is_detected() -> None:
    corrupted = bytearray(_vector_bytes())
    corrupted[40] ^= 0x01
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "corrupted.keyfile"
        path.write_bytes(bytes(corrupted))
        with pytest.raises(KeyfileIntegrityError):
            load_keyfile(path)


def test_corrupted_keyfile_result_is_generic() -> None:
    corrupted = bytearray(_vector_bytes())
    corrupted[40] ^= 0x01
    result = verify_keyfile(parse_keyfile(bytes(corrupted)), Passphrase.from_text(PASSPHRASE))
    assert result == VerificationResult(ok=False, error="keyfile_integrity")


def test_wrong_passphrase_and_wrong_keyfile_are_indistinguishable() -> None:
    require_argon2()
    keyfile = parse_keyfile(_vector_bytes())
    other_keyfile = parse_keyfile(_second_keyfile())

    wrong_passphrase = verify_keyfile(keyfile, Passphrase.from_text(OTHER_PASSPHRASE))
    wrong_keyfile = verify_keyfile(other_keyfile, Passphrase.from_text(PASSPHRASE))
    assert wrong_passphrase == VerificationResult(ok=False, error="authentication")
    assert wrong_keyfile == wrong_passphrase


def test_correct_pair_succeeds() -> None:
    require_argon2()
    keyfile = parse_keyfile(_vector_bytes())
    assert verify_keyfile(keyfile, Passphrase.from_text(PASSPHRASE)).ok


def test_authentication_message_is_exactly_generic() -> None:
    message = "Authentication failed. The passphrase or keyfile is incorrect."
    assert AuthenticationError().user_message == message
    assert str(AuthenticationError()) == message
    assert "wrong" not in message.lower()
    assert "offset" not in message.lower()
