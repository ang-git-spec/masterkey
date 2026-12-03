"""T026/T042: keyfile lifecycle, atomic writes, permissions, and verification."""

from __future__ import annotations

import os
import stat
import tempfile
from pathlib import Path
from unittest.mock import patch

import pytest

from masterkey.errors import (
    AuthenticationError,
    KeyfileFormatError,
    KeyfileIntegrityError,
    StorageError,
)
from masterkey.keyfile.format import Keyfile, parse_keyfile
from masterkey.keyfile.service import (
    VerificationResult,
    _atomic_write,
    create_keyfile,
    derive_generation_key,
    load_keyfile,
    verify_integrity,
    verify_keyfile,
)
from masterkey.secrets import Passphrase
from tests.support import load_vector, require_argon2

PASSPHRASE = "correct horse battery staple"


def _vector_bytes() -> bytes:
    return bytes.fromhex(load_vector("keyfile-001.json")["expected"]["keyfile_hex"])


def test_load_returns_the_parsed_and_integrity_checked_keyfile() -> None:
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "synthetic.keyfile"
        path.write_bytes(_vector_bytes())
        keyfile = load_keyfile(path)
        assert isinstance(keyfile, Keyfile)
        assert keyfile.to_bytes() == _vector_bytes()


def test_load_rejects_missing_truncated_oversized_and_arbitrary_files() -> None:
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        with pytest.raises(StorageError):
            load_keyfile(root / "absent.keyfile")
        for name, data in (
            ("empty.keyfile", b""),
            ("truncated.keyfile", _vector_bytes()[:143]),
            ("oversized.keyfile", _vector_bytes() + b"\x00"),
            ("arbitrary.keyfile", b"not a masterkey keyfile"),
        ):
            path = root / name
            path.write_bytes(data)
            with pytest.raises(KeyfileFormatError):
                load_keyfile(path)


def test_integrity_failure_is_detected() -> None:
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "corrupted.keyfile"
        raw = bytearray(_vector_bytes())
        raw[40] ^= 0x01
        path.write_bytes(bytes(raw))
        with pytest.raises(KeyfileIntegrityError):
            load_keyfile(path)
        with pytest.raises(KeyfileIntegrityError):
            verify_integrity(parse_keyfile(bytes(raw)))


def test_verify_keyfile_reports_integrity_before_authentication() -> None:
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "corrupted.keyfile"
        raw = bytearray(_vector_bytes())
        raw[40] ^= 0x01
        path.write_bytes(bytes(raw))
        with pytest.raises(KeyfileIntegrityError):
            load_keyfile(path)
        result = verify_keyfile(parse_keyfile(bytes(raw)), Passphrase.from_text(PASSPHRASE))
        assert result == VerificationResult(ok=False, error="keyfile_integrity")


def test_atomic_write_sets_0600_and_leaves_no_temporary_files() -> None:
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "synthetic.keyfile"
        _atomic_write(path, b"first")
        assert path.read_bytes() == b"first"
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        assert list(Path(directory).glob(".masterkey-*")) == []
        _atomic_write(path, b"second")
        assert path.read_bytes() == b"second"
        assert list(Path(directory).glob(".masterkey-*")) == []


def test_atomic_write_rejects_a_missing_directory() -> None:
    with tempfile.TemporaryDirectory() as directory:
        with pytest.raises(StorageError):
            _atomic_write(Path(directory) / "missing" / "keyfile", b"data")


def test_atomic_write_cleans_up_after_a_replace_failure() -> None:
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "synthetic.keyfile"
        with patch("masterkey.keyfile.service.os.replace", side_effect=OSError("synthetic")):
            with pytest.raises(StorageError):
                _atomic_write(path, b"data")
        assert not path.exists()
        assert list(Path(directory).glob(".masterkey-*")) == []


def test_create_failure_removes_a_partially_written_keyfile() -> None:
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "synthetic.keyfile"
        with (
            patch("masterkey.keyfile.service.derive_k_pw", return_value=b"\x00" * 32),
            patch(
                "masterkey.keyfile.service.load_keyfile",
                side_effect=KeyfileIntegrityError(),
            ),
        ):
            with pytest.raises(StorageError):
                create_keyfile(Passphrase.from_text(PASSPHRASE), path)
        assert not path.exists()
        assert list(Path(directory).glob(".masterkey-*")) == []


def test_verification_result_invariants() -> None:
    assert VerificationResult(ok=True, error="none").ok
    with pytest.raises(ValueError):
        VerificationResult(ok=True, error="authentication")
    with pytest.raises(ValueError):
        VerificationResult(ok=False, error="none")


def test_create_load_verify_and_regenerate() -> None:
    require_argon2()
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "synthetic.keyfile"
        passphrase = Passphrase.from_text(PASSPHRASE)
        created = create_keyfile(passphrase, path)
        assert path.stat().st_size == 144
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        assert load_keyfile(path) == created
        assert verify_keyfile(created, passphrase).ok
        assert list(Path(directory).glob(".masterkey-*")) == []

        first_key = derive_generation_key(created, passphrase)
        second_key = derive_generation_key(load_keyfile(path), passphrase)
        assert first_key == second_key
        assert len(first_key) == 32

        wrong = verify_keyfile(created, Passphrase.from_text("another synthetic passphrase 123"))
        assert wrong == VerificationResult(ok=False, error="authentication")

        second = create_keyfile(passphrase, Path(directory) / "second.keyfile")
        assert second.salt != created.salt
        assert second.key_material != created.key_material


def test_create_rejects_a_missing_directory_and_wrong_types() -> None:
    require_argon2()
    with tempfile.TemporaryDirectory() as directory:
        with pytest.raises(StorageError):
            create_keyfile(
                Passphrase.from_text(PASSPHRASE),
                Path(directory) / "missing" / "keyfile",
            )
        with pytest.raises(TypeError):
            # Deliberately wrong type to exercise the runtime guard.
            create_keyfile(  # type: ignore[arg-type]
                "not a passphrase",
                Path(directory) / "keyfile",
            )


def test_tampered_keyfile_is_rejected_on_load() -> None:
    require_argon2()
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "synthetic.keyfile"
        create_keyfile(Passphrase.from_text(PASSPHRASE), path)
        raw = bytearray(path.read_bytes())
        raw[48] ^= 0x01
        path.write_bytes(bytes(raw))
        with pytest.raises(KeyfileIntegrityError):
            load_keyfile(path)


def test_authentication_error_message_is_generic() -> None:
    error = AuthenticationError()
    assert error.user_message == "Authentication failed. The passphrase or keyfile is incorrect."
    assert "passphrase or keyfile" in str(error)


def test_atomic_write_uses_a_unique_temporary_name() -> None:
    with tempfile.TemporaryDirectory() as directory:
        names = []
        original = os.replace

        def capture(source: str, destination: str) -> None:
            names.append(Path(source).name)
            original(source, destination)

        with patch("masterkey.keyfile.service.os.replace", side_effect=capture):
            _atomic_write(Path(directory) / "one.keyfile", b"one")
            _atomic_write(Path(directory) / "two.keyfile", b"two")
        assert len(names) == len(set(names))
        assert all(name.startswith(".masterkey-") and name.endswith(".tmp") for name in names)
