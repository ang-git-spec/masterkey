"""T031/T049/T061: interrupted writes, restore crashes, and nonce failures."""

from __future__ import annotations

import tempfile
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import patch

import pytest

from masterkey.backup.service import create_backup, restore_backup
from masterkey.errors import NonceError, StorageError
from masterkey.policy.model import PasswordPolicy
from masterkey.secrets import Passphrase
from masterkey.vault.service import VaultSession
from tests.support import require_argon2
from tests.vault_harness import make_harness

DAY_1 = datetime(2026, 12, 1, 9, 0, 0, tzinfo=UTC)
DAY_2 = datetime(2026, 12, 2, 9, 0, 0, tzinfo=UTC)
DAY_3 = datetime(2026, 12, 3, 9, 0, 0, tzinfo=UTC)
DAY_4 = datetime(2026, 12, 4, 9, 0, 0, tzinfo=UTC)
FIXED_NONCE = b"\x01" * 12


def _constant_temp_name(directory: Path, prefix: str) -> Path:
    """Return a deterministic temporary name so token patches hit only the nonce."""
    return directory / (prefix + "0123456789abcdef")


def _session(harness) -> VaultSession:
    session = VaultSession.create(harness.paths, harness.keyfile, harness.passphrase, now=DAY_1)
    session.add_profile("Example Mail", "alice@example.invalid", PasswordPolicy(), now=DAY_1)
    return session


def test_interrupted_create_leaves_no_vault() -> None:
    require_argon2()
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        harness = make_harness(root)
        with (
            patch(
                "masterkey.vault.service.atomic_write_vault",
                side_effect=StorageError(),
            ),
            pytest.raises(StorageError),
        ):
            VaultSession.create(harness.paths, harness.keyfile, harness.passphrase, now=DAY_1)
        assert not harness.paths.vault_path.exists()
        assert not harness.paths.pre_restore_path.exists()


def test_interrupted_unlock_returns_no_session() -> None:
    require_argon2()
    with tempfile.TemporaryDirectory() as directory:
        harness = make_harness(Path(directory))
        session = _session(harness)
        session.lock()
        with (
            patch(
                "masterkey.vault.service.write_marker",
                side_effect=StorageError(),
            ),
            pytest.raises(StorageError),
        ):
            VaultSession.unlock(
                harness.paths,
                harness.keyfile,
                Passphrase.from_text("synthetic integration passphrase"),
            )


def test_csprng_failure_aborts_without_writing_a_vault() -> None:
    require_argon2()
    with tempfile.TemporaryDirectory() as directory:
        harness = make_harness(Path(directory))
        session = _session(harness)
        before = harness.paths.vault_path.read_bytes()
        with (
            patch(
                "masterkey.vault.storage._random_temp_name",
                _constant_temp_name,
            ),
            patch(
                "masterkey.vault.crypto.secrets.token_bytes",
                side_effect=OSError("no rng"),
            ),
            pytest.raises(NonceError),
        ):
            session.save(now=DAY_2)
        assert harness.paths.vault_path.read_bytes() == before
        session.lock()


def test_duplicate_vault_nonce_aborts_without_writing() -> None:
    require_argon2()
    with tempfile.TemporaryDirectory() as directory:
        harness = make_harness(Path(directory))
        session = _session(harness)
        with (
            patch(
                "masterkey.vault.storage._random_temp_name",
                _constant_temp_name,
            ),
            patch(
                "masterkey.vault.crypto.secrets.token_bytes",
                return_value=FIXED_NONCE,
            ),
        ):
            session.save(now=DAY_2)
            before = harness.paths.vault_path.read_bytes()
            with pytest.raises(NonceError):
                session.save(now=DAY_3)
            assert harness.paths.vault_path.read_bytes() == before
        session.lock()


def test_csprng_failure_aborts_without_writing_a_backup() -> None:
    require_argon2()
    with tempfile.TemporaryDirectory() as directory:
        harness = make_harness(Path(directory))
        session = _session(harness)
        existing = set(harness.paths.backup_dir.glob("*.mkbackup"))
        with (
            patch(
                "masterkey.vault.storage._random_temp_name",
                _constant_temp_name,
            ),
            patch(
                "masterkey.vault.crypto.secrets.token_bytes",
                side_effect=OSError("no rng"),
            ),
            pytest.raises(NonceError),
        ):
            create_backup(session, now=DAY_2)
        assert set(harness.paths.backup_dir.glob("*.mkbackup")) == existing
        session.lock()


def test_duplicate_backup_nonce_aborts_without_writing_a_backup() -> None:
    require_argon2()
    import json

    with tempfile.TemporaryDirectory() as directory:
        harness = make_harness(Path(directory))
        session = _session(harness)
        first = create_backup(session, now=DAY_2)
        first_nonce = bytes.fromhex(json.loads(first.path.read_text(encoding="utf-8"))["nonce"])
        existing = set(harness.paths.backup_dir.glob("*.mkbackup"))
        with (
            patch(
                "masterkey.vault.crypto._fresh_nonce",
                return_value=first_nonce,
            ),
            pytest.raises(NonceError),
        ):
            create_backup(session, now=DAY_3)
        assert set(harness.paths.backup_dir.glob("*.mkbackup")) == existing
        session.lock()


def test_restore_interruption_before_write_keeps_previous_vault() -> None:
    require_argon2()
    with tempfile.TemporaryDirectory() as directory:
        harness = make_harness(Path(directory))
        session = _session(harness)
        info = create_backup(session, now=DAY_2)
        session.add_profile("Temporary Bank", "bob@example.invalid", PasswordPolicy(), now=DAY_3)
        before = harness.paths.vault_path.read_bytes()
        with (
            patch(
                "masterkey.backup.service.VaultSession._write_exact",
                side_effect=StorageError(),
            ),
            pytest.raises(StorageError),
        ):
            restore_backup(session, info.path, confirmed=True, now=DAY_4)
        assert harness.paths.vault_path.read_bytes() == before
        session.lock()


def test_restore_interruption_after_preserving_leaves_pre_restore_copy() -> None:
    require_argon2()
    with tempfile.TemporaryDirectory() as directory:
        harness = make_harness(Path(directory))
        session = _session(harness)
        info = create_backup(session, now=DAY_2)
        session.add_profile("Temporary Bank", "bob@example.invalid", PasswordPolicy(), now=DAY_3)
        before = harness.paths.vault_path.read_bytes()
        with (
            patch(
                "masterkey.vault.service._build_envelope",
                side_effect=StorageError(),
            ),
            pytest.raises(StorageError),
        ):
            restore_backup(session, info.path, confirmed=True, now=DAY_4)
        assert harness.paths.pre_restore_path.read_bytes() == before
        assert harness.paths.vault_path.read_bytes() == before
        session.lock()


def test_interrupted_restore_never_leaves_an_empty_vault() -> None:
    require_argon2()
    with tempfile.TemporaryDirectory() as directory:
        harness = make_harness(Path(directory))
        session = _session(harness)
        info = create_backup(session, now=DAY_2)
        before = harness.paths.vault_path.read_bytes()
        with (
            patch(
                "masterkey.vault.storage.os.replace",
                side_effect=OSError("interrupted"),
            ),
            pytest.raises(StorageError),
        ):
            restore_backup(session, info.path, confirmed=True, now=DAY_3)
        assert harness.paths.vault_path.read_bytes() == before
        assert harness.paths.vault_path.stat().st_size > 0
        session.lock()
