"""T031/T061: filesystem permissions and lock contention for every write path."""

from __future__ import annotations

import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path

import pytest

from masterkey.backup.service import create_backup, restore_backup
from masterkey.errors import CODE_VAULT_IN_USE, StorageError
from masterkey.policy.model import PasswordPolicy
from masterkey.vault.migration import migrate_vault
from masterkey.vault.service import VaultSession
from masterkey.vault.storage import (
    acquire_vault_lock,
    fix_permissions,
    permission_warnings,
)
from tests.support import require_argon2
from tests.vault_harness import make_harness

DAY_1 = datetime(2026, 12, 1, 9, 0, 0, tzinfo=timezone.utc)
DAY_2 = datetime(2026, 12, 2, 9, 0, 0, tzinfo=timezone.utc)
DAY_3 = datetime(2026, 12, 3, 9, 0, 0, tzinfo=timezone.utc)


def _mode(path: Path) -> int:
    return path.stat().st_mode & 0o777


def test_create_unlock_profile_backup_and_restore_permissions() -> None:
    require_argon2()
    with tempfile.TemporaryDirectory() as directory:
        harness = make_harness(Path(directory))
        session = VaultSession.create(
            harness.paths, harness.keyfile, harness.passphrase, now=DAY_1
        )
        assert _mode(harness.paths.vault_path) == 0o600
        assert _mode(harness.paths.vault_path.parent) == 0o700
        assert _mode(harness.paths.marker_path) == 0o600
        assert _mode(harness.paths.lock_path) == 0o600

        session.add_profile(
            "Example Mail", "alice@example.invalid", PasswordPolicy(), now=DAY_2
        )
        assert _mode(harness.paths.prior_copy_path) == 0o600

        info = create_backup(session, now=DAY_3)
        assert _mode(info.path) == 0o600
        assert _mode(info.path.parent) == 0o700

        restore_backup(session, info.path, confirmed=True, now=DAY_3)
        assert _mode(harness.paths.pre_restore_path) == 0o600
        assert permission_warnings(harness.paths) == ()
        session.lock()


def test_lock_contention_blocks_writes_without_damaging_the_vault() -> None:
    require_argon2()
    with tempfile.TemporaryDirectory() as directory:
        harness = make_harness(Path(directory))
        session = VaultSession.create(
            harness.paths, harness.keyfile, harness.passphrase, now=DAY_1
        )
        before = harness.paths.vault_path.read_bytes()
        with acquire_vault_lock(harness.paths):
            with pytest.raises(StorageError) as caught:
                session.save(now=DAY_2)
            assert caught.value.code == CODE_VAULT_IN_USE
        assert harness.paths.vault_path.read_bytes() == before
        session.save(now=DAY_2)
        session.lock()


def test_broader_permissions_are_reported_and_explicitly_fixed() -> None:
    require_argon2()
    with tempfile.TemporaryDirectory() as directory:
        harness = make_harness(Path(directory))
        session = VaultSession.create(
            harness.paths, harness.keyfile, harness.passphrase, now=DAY_1
        )
        os.chmod(harness.paths.vault_path, 0o644)
        os.chmod(harness.paths.backup_dir, 0o755)
        warnings = permission_warnings(harness.paths)
        assert harness.paths.vault_path in warnings
        assert harness.paths.backup_dir in warnings
        fix_permissions(harness.paths.vault_path)
        fix_permissions(harness.paths.backup_dir)
        assert permission_warnings(harness.paths) == ()
        session.lock()


def test_migration_leaves_the_vault_private_and_clean() -> None:
    require_argon2()
    with tempfile.TemporaryDirectory() as directory:
        harness = make_harness(Path(directory))
        session = VaultSession.create(
            harness.paths, harness.keyfile, harness.passphrase, now=DAY_1
        )
        vault_id = session.content.vault_id
        session.lock()
        workspace = migrate_vault(
            harness.paths, harness.keyfile, harness.passphrase, confirmed=True
        )
        assert workspace.vault_id == vault_id
        assert _mode(harness.paths.vault_path) == 0o600
        assert _mode(harness.paths.vault_path.parent) == 0o700
        assert permission_warnings(harness.paths) == ()
        assert [
            entry.name
            for entry in harness.paths.vault_path.parent.iterdir()
            if ".tmp." in entry.name
        ] == []
