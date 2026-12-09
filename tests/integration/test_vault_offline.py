"""T030/T060: vault and backup operations make no outbound network attempts."""

from __future__ import annotations

import socket
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import patch

import pytest

from masterkey.backup.keyfile_export import export_keyfile
from masterkey.backup.service import create_backup, restore_backup, verify_backup
from masterkey.errors import StorageError, VaultFormatError
from masterkey.policy.model import PasswordPolicy
from masterkey.secrets import Passphrase
from masterkey.vault.migration import migrate_vault
from masterkey.vault.service import VaultSession
from tests.support import require_argon2
from tests.vault_harness import make_harness

DAY_1 = datetime(2026, 12, 1, 9, 0, 0, tzinfo=UTC)
DAY_2 = datetime(2026, 12, 2, 9, 0, 0, tzinfo=UTC)
DAY_3 = datetime(2026, 12, 3, 9, 0, 0, tzinfo=UTC)
DAY_4 = datetime(2026, 12, 4, 9, 0, 0, tzinfo=UTC)


class _NoNetwork:
    def __init__(self) -> None:
        self.attempts: list[str] = []

    def socket(self, *args, **kwargs):
        self.attempts.append("socket")
        raise AssertionError("network access attempted")

    def create_connection(self, *args, **kwargs):
        self.attempts.append("create_connection")
        raise AssertionError("network access attempted")

    def getaddrinfo(self, *args, **kwargs):
        self.attempts.append("getaddrinfo")
        raise AssertionError("network access attempted")


def test_full_vault_workflow_attempts_no_connections() -> None:
    require_argon2()
    guard = _NoNetwork()
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        harness = make_harness(root)
        with (
            patch.object(socket, "socket", guard.socket),
            patch.object(socket, "create_connection", guard.create_connection),
            patch.object(socket, "getaddrinfo", guard.getaddrinfo),
        ):
            session = VaultSession.create(
                harness.paths, harness.keyfile, harness.passphrase, now=DAY_1
            )
            profile = session.add_profile(
                "Example Mail", "alice@example.invalid", PasswordPolicy(), now=DAY_2
            )
            session.generate(profile.profile_id)
            info = create_backup(session, now=DAY_2)
            verify_backup(info.path, harness.keyfile, harness.passphrase)
            session.save(now=DAY_3)
            restore_backup(session, info.path, confirmed=True, now=DAY_4)
            migrate_vault(harness.paths, harness.keyfile, harness.passphrase, confirmed=True)
            export_keyfile(harness.keyfile, root / "exported.keyfile")
            session.lock()
        assert guard.attempts == []


def test_failure_paths_attempt_no_connections() -> None:
    require_argon2()
    guard = _NoNetwork()
    with tempfile.TemporaryDirectory() as directory:
        harness = make_harness(Path(directory))
        session = VaultSession.create(harness.paths, harness.keyfile, harness.passphrase, now=DAY_1)
        session.lock()
        harness.paths.vault_path.write_bytes(b"corrupt")
        with (
            patch.object(socket, "socket", guard.socket),
            patch.object(socket, "create_connection", guard.create_connection),
        ):
            with pytest.raises(VaultFormatError):
                VaultSession.unlock(
                    harness.paths,
                    harness.keyfile,
                    Passphrase.from_text("synthetic integration passphrase"),
                )
            with pytest.raises(StorageError):
                VaultSession.create(
                    harness.paths,
                    harness.keyfile,
                    Passphrase.from_text("synthetic integration passphrase"),
                    now=DAY_1,
                )
        assert guard.attempts == []
