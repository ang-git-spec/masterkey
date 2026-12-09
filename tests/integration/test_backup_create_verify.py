"""T039/T044: encrypted backup creation, verification, and counter writes."""

from __future__ import annotations

import base64
import json
import stat
import tempfile
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

import pytest

from masterkey.backup.service import create_backup, verify_backup
from masterkey.constants import MAX_BACKUP_COUNTER
from masterkey.errors import (
    AuthenticationError,
    BackupAuthenticationError,
    BackupContentError,
    BackupFormatError,
    MasterKeyError,
    StorageError,
)
from masterkey.keyfile.service import create_keyfile
from masterkey.policy.model import PasswordPolicy
from masterkey.secrets import Passphrase
from masterkey.vault.service import VaultSession
from tests.support import require_argon2
from tests.vault_harness import make_harness


def _populated(harness):
    session = VaultSession.create(harness.paths, harness.keyfile, harness.passphrase)
    session.add_profile("Example Mail", "alice@example.invalid", PasswordPolicy())
    return session


def test_backup_creation_persists_counter_and_generation() -> None:
    require_argon2()
    with tempfile.TemporaryDirectory() as directory:
        harness = make_harness(Path(directory))
        session = _populated(harness)
        before = session.content
        info = create_backup(session)
        after = session.content
        assert after.backup_counter == before.backup_counter + 1
        assert after.generation == before.generation + 1
        assert after.updated_at >= before.updated_at
        assert info.path.is_file()
        assert info.path.stat().st_mode & 0o777 == 0o600
        assert info.path.parent.stat().st_mode & 0o777 == 0o700
        assert info.source_vault_id == after.vault_id
        assert info.source_generation == after.generation
        assert info.backup_id + ".mkbackup" == info.path.name
        session.lock()


def test_backup_verification_reports_metadata_without_touching_live_vault() -> None:
    require_argon2()
    with tempfile.TemporaryDirectory() as directory:
        harness = make_harness(Path(directory))
        session = _populated(harness)
        info = create_backup(session)
        vault_before = harness.paths.vault_path.read_bytes()
        marker_before = harness.paths.marker_path.read_bytes()
        verified = verify_backup(info.path, harness.keyfile, harness.passphrase)
        assert verified == info
        assert harness.paths.vault_path.read_bytes() == vault_before
        assert harness.paths.marker_path.read_bytes() == marker_before
        session.lock()


def test_wrong_secrets_fail_without_modifying_the_live_vault() -> None:
    require_argon2()
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        harness = make_harness(root)
        session = _populated(harness)
        info = create_backup(session)
        vault_before = harness.paths.vault_path.read_bytes()
        marker_before = harness.paths.marker_path.read_bytes()
        with pytest.raises(AuthenticationError):
            verify_backup(
                info.path,
                harness.keyfile,
                Passphrase.from_text("another synthetic passphrase"),
            )
        other_keyfile = create_keyfile(harness.passphrase, root / "other.keyfile")
        with pytest.raises(BackupFormatError):
            verify_backup(info.path, other_keyfile, harness.passphrase)
        assert harness.paths.vault_path.read_bytes() == vault_before
        assert harness.paths.marker_path.read_bytes() == marker_before
        session.lock()


def test_tampered_backup_fails_authentication() -> None:
    require_argon2()
    with tempfile.TemporaryDirectory() as directory:
        harness = make_harness(Path(directory))
        session = _populated(harness)
        info = create_backup(session)
        payload = json.loads(info.path.read_text(encoding="utf-8"))
        raw = base64.b64decode(payload["ciphertext"])
        payload["ciphertext"] = base64.b64encode(bytes([raw[0] ^ 1]) + raw[1:]).decode()
        info.path.write_text(
            json.dumps(payload, separators=(",", ":"), sort_keys=True),
            encoding="utf-8",
        )
        with pytest.raises(BackupAuthenticationError):
            verify_backup(info.path, harness.keyfile, harness.passphrase)
        session.lock()


def test_tampered_metadata_fails_format_or_authentication() -> None:
    require_argon2()
    mutations = [
        lambda payload: payload.__setitem__("backup_id", "00" * 16),
        lambda payload: payload["source"].__setitem__("generation", 1),
        lambda payload: payload.__setitem__("created_unix", payload["created_unix"] + 1),
    ]
    for mutate in mutations:
        with tempfile.TemporaryDirectory() as directory:
            harness = make_harness(Path(directory))
            session = _populated(harness)
            info = create_backup(session)
            payload = json.loads(info.path.read_text(encoding="utf-8"))
            mutate(payload)
            info.path.write_text(
                json.dumps(payload, separators=(",", ":"), sort_keys=True),
                encoding="utf-8",
            )
            with pytest.raises((BackupAuthenticationError, BackupFormatError, BackupContentError)):
                verify_backup(info.path, harness.keyfile, harness.passphrase)
            session.lock()


def test_locked_session_and_invalid_vault_cannot_create_a_backup() -> None:
    require_argon2()
    with tempfile.TemporaryDirectory() as directory:
        harness = make_harness(Path(directory))
        session = _populated(harness)
        session.lock()
        with pytest.raises(StorageError):
            create_backup(session)
        with pytest.raises(TypeError):
            create_backup(object())  # type: ignore[arg-type]


def test_counter_bound_refuses_without_writing() -> None:
    require_argon2()
    with tempfile.TemporaryDirectory() as directory:
        harness = make_harness(Path(directory))
        session = _populated(harness)
        session._content = replace(session.content, backup_counter=MAX_BACKUP_COUNTER)
        vault_before = harness.paths.vault_path.read_bytes()
        with pytest.raises(BackupContentError) as caught:
            create_backup(session)
        assert caught.value.code == "BACKUP_LIMIT"
        assert harness.paths.vault_path.read_bytes() == vault_before
        session.lock()


def test_failed_backup_write_leaves_a_valid_vault_and_prior_backup() -> None:
    require_argon2()
    with tempfile.TemporaryDirectory() as directory:
        harness = make_harness(Path(directory))
        session = _populated(harness)
        first = create_backup(session)
        with (
            patch(
                "masterkey.backup.service.atomic_write_backup",
                side_effect=StorageError(),
            ),
            pytest.raises(StorageError),
        ):
            create_backup(session)
        session.lock()
        reopened = VaultSession.unlock(
            harness.paths,
            harness.keyfile,
            Passphrase.from_text("synthetic integration passphrase"),
        )
        assert reopened.content.backup_counter >= 2
        verify_backup(
            first.path, harness.keyfile, Passphrase.from_text("synthetic integration passphrase")
        )
        reopened.lock()


def test_backup_info_metadata_matches_source_content() -> None:
    require_argon2()
    with tempfile.TemporaryDirectory() as directory:
        harness = make_harness(Path(directory))
        session = _populated(harness)
        info = create_backup(session)
        envelope = json.loads(info.path.read_text(encoding="utf-8"))
        assert envelope["source"]["generation"] == info.source_generation
        assert envelope["source"]["vault_id"] == info.source_vault_id
        assert envelope["backup_id"] == info.backup_id
        with pytest.raises(MasterKeyError):
            verify_backup(
                harness.paths.vault_path,
                harness.keyfile,
                harness.passphrase,
            )
        session.lock()


def test_create_backup_with_explicit_destination() -> None:
    require_argon2()
    with tempfile.TemporaryDirectory() as directory:
        harness = make_harness(Path(directory))
        session = _populated(harness)
        custom = Path(directory) / "custom"
        custom.mkdir(mode=0o700)
        target = custom / "typed-backup"
        info = create_backup(session, destination=target)
        assert info.path == target
        assert target.is_file()
        assert stat.S_IMODE(target.stat().st_mode) == 0o600
        verify_backup(target, harness.keyfile, harness.passphrase)

        with pytest.raises(StorageError):
            create_backup(session, destination=custom)

        missing = Path(directory) / "missing" / "x.mkbackup"
        with pytest.raises(StorageError):
            create_backup(session, destination=missing)
        assert not missing.parent.exists()
        session.lock()
