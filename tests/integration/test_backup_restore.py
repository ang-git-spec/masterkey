"""T045/T049: restore with confirmation, pre-restore recovery, and bounds."""

from __future__ import annotations

import tempfile
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest

from masterkey.backup.service import create_backup, restore_backup, verify_backup
from masterkey.constants import MAX_GENERATION
from masterkey.errors import (
    BackupContentError,
    BackupFormatError,
    ConfirmationRequiredError,
    StorageError,
)
from masterkey.keyfile.service import create_keyfile
from masterkey.policy.model import PasswordPolicy
from masterkey.secrets import Passphrase
from masterkey.vault.service import VaultSession
from masterkey.vault.storage import VaultPaths
from tests.support import require_argon2
from tests.vault_harness import make_harness

DAY_1 = datetime(2026, 12, 1, 9, 0, 0, tzinfo=UTC)
DAY_2 = datetime(2026, 12, 2, 9, 0, 0, tzinfo=UTC)
DAY_3 = datetime(2026, 12, 3, 9, 0, 0, tzinfo=UTC)
DAY_4 = datetime(2026, 12, 4, 9, 0, 0, tzinfo=UTC)


def _setup(harness):
    session = VaultSession.create(harness.paths, harness.keyfile, harness.passphrase, now=DAY_1)
    session.add_profile("Example Mail", "alice@example.invalid", PasswordPolicy(), now=DAY_1)
    info = create_backup(session, now=DAY_2)
    return session, info


def test_restore_requires_explicit_confirmation_and_leaves_vault_intact() -> None:
    require_argon2()
    with tempfile.TemporaryDirectory() as directory:
        harness = make_harness(Path(directory))
        session, info = _setup(harness)
        before = harness.paths.vault_path.read_bytes()
        with pytest.raises(ConfirmationRequiredError):
            restore_backup(session, info.path, confirmed=False, now=DAY_3)
        assert harness.paths.vault_path.read_bytes() == before
        session.lock()


def test_restore_replaces_content_and_preserves_identity_and_copy() -> None:
    require_argon2()
    with tempfile.TemporaryDirectory() as directory:
        harness = make_harness(Path(directory))
        session, info = _setup(harness)
        session.add_profile("Temporary Bank", "bob@example.invalid", PasswordPolicy(), now=DAY_3)
        current = session.content
        previous_bytes = harness.paths.vault_path.read_bytes()
        restored = restore_backup(session, info.path, confirmed=True, now=DAY_4)
        assert restored.vault_id == current.vault_id
        assert restored.generation == max(current.generation, info.source_generation) + 1
        assert restored.updated_at == "2026-12-04T09:00:00Z"
        assert restored.created_at == current.created_at
        assert restored.backup_counter == max(current.backup_counter, 1)
        assert [profile.service for profile in restored.profiles] == ["Example Mail"]
        assert harness.paths.pre_restore_path.read_bytes() == previous_bytes
        assert harness.paths.vault_path.read_bytes() != previous_bytes
        session.lock()


def test_restored_vault_reopens_and_continues_generation() -> None:
    require_argon2()
    with tempfile.TemporaryDirectory() as directory:
        harness = make_harness(Path(directory))
        session, info = _setup(harness)
        restored = restore_backup(session, info.path, confirmed=True, now=DAY_3)
        generation = restored.generation
        session.lock()
        reopened = VaultSession.unlock(
            harness.paths,
            harness.keyfile,
            Passphrase.from_text("synthetic integration passphrase"),
        )
        assert reopened.content == restored
        reopened.save(now=DAY_4)
        assert reopened.content.generation == generation + 1
        reopened.lock()


def _other_paths(root: Path, name: str) -> VaultPaths:
    return VaultPaths.from_environment(
        data_home=root / f"{name}-data",
        state_home=root / f"{name}-state",
    )


def test_wrong_keyfile_restore_fails_closed() -> None:
    require_argon2()
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        harness = make_harness(root)
        session, _ = _setup(harness)
        other_keyfile = create_keyfile(harness.passphrase, root / "other.keyfile")
        other = VaultSession.create(
            _other_paths(root, "other"),
            other_keyfile,
            harness.passphrase,
            now=DAY_1,
        )
        foreign = create_backup(other, now=DAY_2)
        before = harness.paths.vault_path.read_bytes()
        with pytest.raises(BackupFormatError):
            restore_backup(session, foreign.path, confirmed=True, now=DAY_3)
        assert harness.paths.vault_path.read_bytes() == before
        session.lock()
        other.lock()
        verify_backup(
            foreign.path, other_keyfile, Passphrase.from_text("synthetic integration passphrase")
        )


def test_restore_keeps_the_live_vault_identity() -> None:
    require_argon2()
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        harness = make_harness(root)
        session, _ = _setup(harness)
        other = VaultSession.create(
            _other_paths(root, "foreign"),
            harness.keyfile,
            harness.passphrase,
            now=DAY_1,
        )
        other.add_profile("Foreign Mail", "eve@example.invalid", PasswordPolicy(), now=DAY_1)
        foreign = create_backup(other, now=DAY_2)
        current = session.content
        restored = restore_backup(session, foreign.path, confirmed=True, now=DAY_3)
        assert restored.vault_id == current.vault_id
        assert restored.generation == max(current.generation, foreign.source_generation) + 1
        assert [profile.service for profile in restored.profiles] == ["Foreign Mail"]
        session.lock()
        other.lock()


def test_generation_overflow_is_refused() -> None:
    require_argon2()
    with tempfile.TemporaryDirectory() as directory:
        harness = make_harness(Path(directory))
        session, info = _setup(harness)
        session._content = replace(session.content, generation=MAX_GENERATION)
        before = harness.paths.vault_path.read_bytes()
        with pytest.raises(BackupContentError) as caught:
            restore_backup(session, info.path, confirmed=True, now=DAY_3)
        assert caught.value.code == "BACKUP_LIMIT"
        assert harness.paths.vault_path.read_bytes() == before
        session.lock()


def test_restore_without_a_current_vault_is_refused() -> None:
    require_argon2()
    with tempfile.TemporaryDirectory() as directory:
        harness = make_harness(Path(directory))
        session, _info = _setup(harness)
        session.lock()
        harness.paths.vault_path.unlink()
        with pytest.raises(StorageError):
            VaultSession.unlock(
                harness.paths,
                harness.keyfile,
                Passphrase.from_text("synthetic integration passphrase"),
            )
        assert harness.paths.pre_restore_path.exists() is False
