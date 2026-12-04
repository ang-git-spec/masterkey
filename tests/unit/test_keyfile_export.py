"""T042: exact-byte keyfile export and backup verification."""

from __future__ import annotations

import tempfile
from dataclasses import replace
from pathlib import Path

import pytest

from masterkey.backup.keyfile_export import export_keyfile, verify_keyfile_backup
from masterkey.errors import (
    AuthenticationError,
    KeyfileFormatError,
    KeyfileIntegrityError,
    StorageError,
)
from masterkey.keyfile.format import (
    INTEGRITY_COVERED_BYTES,
    Keyfile,
    compute_integrity_tag,
)
from masterkey.keyfile.service import load_keyfile
from masterkey.secrets import Passphrase
from tests.support import require_argon2


def _valid_keyfile() -> Keyfile:
    """Return a structurally valid synthetic keyfile with a correct integrity tag."""
    unsigned = Keyfile(
        salt=bytes([0x11]) * 16,
        key_material=bytes([0x22]) * 32,
    )
    record = unsigned.to_bytes()
    tag = compute_integrity_tag(
        unsigned.key_material,
        unsigned.salt,
        record[:INTEGRITY_COVERED_BYTES],
    )
    return replace(unsigned, integrity_tag=tag)


def _mode(path: Path) -> int:
    return path.stat().st_mode & 0o777


def test_export_copies_exact_144_bytes_with_0600() -> None:
    keyfile = _valid_keyfile()
    with tempfile.TemporaryDirectory() as directory:
        destination = Path(directory) / "nested" / "exported.keyfile"
        export_keyfile(keyfile, destination)
        assert destination.read_bytes() == keyfile.to_bytes()
        assert len(destination.read_bytes()) == 144
        assert _mode(destination) == 0o600
        assert _mode(destination.parent) == 0o700
        assert load_keyfile(destination).to_bytes() == keyfile.to_bytes()


def test_export_verifies_structure_and_integrity_before_success() -> None:
    broken = replace(_valid_keyfile(), integrity_tag=b"\x00" * 32)
    with tempfile.TemporaryDirectory() as directory:
        destination = Path(directory) / "broken.keyfile"
        with pytest.raises(KeyfileIntegrityError):
            export_keyfile(broken, destination)
        assert not destination.exists()


def test_export_rejects_wrong_types_and_bad_destinations() -> None:
    keyfile = _valid_keyfile()
    with tempfile.TemporaryDirectory() as directory:
        with pytest.raises(TypeError):
            export_keyfile(object(), Path(directory) / "x.keyfile")  # type: ignore[arg-type]
        with pytest.raises(StorageError):
            export_keyfile(keyfile, Path("/proc/masterkey-cannot-write.keyfile"))


def test_optional_passphrase_verification_requires_argon2() -> None:
    require_argon2()
    keyfile = _valid_keyfile()
    with tempfile.TemporaryDirectory() as directory:
        destination = Path(directory) / "exported.keyfile"
        with pytest.raises((AuthenticationError, KeyfileFormatError)):
            export_keyfile(
                keyfile,
                destination,
                passphrase=Passphrase.from_text("synthetic passphrase"),
            )


def test_verify_keyfile_backup_checks_structure_without_passphrase() -> None:
    keyfile = _valid_keyfile()
    with tempfile.TemporaryDirectory() as directory:
        destination = Path(directory) / "exported.keyfile"
        export_keyfile(keyfile, destination)
        result = verify_keyfile_backup(destination)
        assert result.ok is True
        corrupt = Path(directory) / "corrupt.keyfile"
        corrupt.write_bytes(b"\x00" * 144)
        with pytest.raises((KeyfileFormatError, KeyfileIntegrityError)):
            verify_keyfile_backup(corrupt)
