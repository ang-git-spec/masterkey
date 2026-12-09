"""T051/T055: recovery, rollback warnings, migration, and keyfile changes."""

from __future__ import annotations

import json
import tempfile
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest

from masterkey.backup.service import create_backup, verify_backup
from masterkey.errors import (
    ConfirmationRequiredError,
    MasterKeyError,
    RollbackWarning,
    StorageError,
    UnsupportedVersionError,
    VaultFormatError,
)
from masterkey.keyfile.service import create_keyfile
from masterkey.policy.model import PasswordPolicy
from masterkey.secrets import Passphrase
from masterkey.vault.content import serialize_content
from masterkey.vault.crypto import derive_vault_key, encrypt_vault_content
from masterkey.vault.envelope import parse_vault_envelope
from masterkey.vault.migration import plan_migration
from masterkey.vault.service import VaultSession
from masterkey.vault.storage import cleanup_temporary_files, recovery_candidates
from tests.support import require_argon2
from tests.vault_harness import make_harness

DAY_1 = datetime(2026, 12, 1, 9, 0, 0, tzinfo=UTC)
DAY_2 = datetime(2026, 12, 2, 9, 0, 0, tzinfo=UTC)
DAY_3 = datetime(2026, 12, 3, 9, 0, 0, tzinfo=UTC)


def _session(harness, now=DAY_1) -> VaultSession:
    return VaultSession.create(harness.paths, harness.keyfile, harness.passphrase, now=now)


def test_missing_vault_with_prior_copy_is_offered_then_recovered() -> None:
    require_argon2()
    with tempfile.TemporaryDirectory() as directory:
        harness = make_harness(Path(directory))
        session = _session(harness)
        session.save(now=DAY_2)
        session.lock()
        harness.paths.vault_path.unlink()
        assert recovery_candidates(harness.paths) == (harness.paths.prior_copy_path,)
        fresh_passphrase = Passphrase.from_text("synthetic integration passphrase")
        with pytest.raises(StorageError) as caught:
            VaultSession.unlock(harness.paths, harness.keyfile, fresh_passphrase)
        assert caught.value.code == "VAULT_UNAVAILABLE"
        with pytest.raises(ConfirmationRequiredError):
            VaultSession.recover_prior_copy(harness.paths, harness.keyfile, fresh_passphrase)
        recovered = VaultSession.recover_prior_copy(
            harness.paths,
            harness.keyfile,
            fresh_passphrase,
            confirmed=True,
            rollback_confirmed=True,
        )
        assert recovered.content.generation == 1
        recovered.lock()


def test_missing_vault_without_recovery_never_starts_empty() -> None:
    require_argon2()
    with tempfile.TemporaryDirectory() as directory:
        harness = make_harness(Path(directory))
        with pytest.raises(StorageError):
            VaultSession.unlock(harness.paths, harness.keyfile, harness.passphrase)
        with pytest.raises(StorageError):
            VaultSession.recover_prior_copy(
                harness.paths, harness.keyfile, harness.passphrase, confirmed=True
            )
        assert not harness.paths.vault_path.exists()


def test_interrupted_write_states_leave_a_usable_vault_or_prior_copy() -> None:
    require_argon2()
    with tempfile.TemporaryDirectory() as directory:
        harness = make_harness(Path(directory))
        session = _session(harness)
        session.save(now=DAY_2)
        session.lock()
        fresh_passphrase = Passphrase.from_text("synthetic integration passphrase")
        old_bytes = harness.paths.prior_copy_path.read_bytes()
        new_bytes = harness.paths.vault_path.read_bytes()

        # Crash after the prior-copy rename but before the new-vault rename.
        harness.paths.vault_path.unlink()
        harness.paths.vault_path.with_name(".vault.tmp.0123456789abcdef").write_bytes(new_bytes)
        recovered = VaultSession.recover_prior_copy(
            harness.paths,
            harness.keyfile,
            fresh_passphrase,
            confirmed=True,
            rollback_confirmed=True,
        )
        assert harness.paths.vault_path.read_bytes() == old_bytes
        recovered.lock()
        removed = cleanup_temporary_files(harness.paths)
        assert len(removed) == 1
        assert not (harness.paths.vault_path.parent / ".vault.tmp.0123456789abcdef").exists()

        # Crash after the new-vault rename: the new vault is already usable.
        harness.paths.vault_path.write_bytes(new_bytes)
        reopened = VaultSession.unlock(
            harness.paths,
            harness.keyfile,
            Passphrase.from_text("synthetic integration passphrase"),
            rollback_confirmed=True,
        )
        assert reopened.content.generation == 2
        assert harness.paths.prior_copy_path.read_bytes() == old_bytes
        reopened.lock()


def test_stale_marker_requires_confirmation_before_content() -> None:
    require_argon2()
    with tempfile.TemporaryDirectory() as directory:
        harness = make_harness(Path(directory))
        session = _session(harness)
        session.save(now=DAY_2)
        older_bytes = harness.paths.prior_copy_path.read_bytes()
        session.lock()
        fresh_passphrase = Passphrase.from_text("synthetic integration passphrase")
        harness.paths.vault_path.write_bytes(older_bytes)
        with pytest.raises(RollbackWarning):
            VaultSession.unlock(harness.paths, harness.keyfile, fresh_passphrase)
        confirmed = VaultSession.unlock(
            harness.paths,
            harness.keyfile,
            fresh_passphrase,
            rollback_confirmed=True,
        )
        assert confirmed.content.generation == 1
        confirmed.lock()


def test_missing_or_foreign_marker_makes_no_rollback_claim() -> None:
    require_argon2()
    with tempfile.TemporaryDirectory() as directory:
        harness = make_harness(Path(directory))
        session = _session(harness)
        session.lock()
        fresh_passphrase = Passphrase.from_text("synthetic integration passphrase")
        harness.paths.marker_path.unlink()
        reopened = VaultSession.unlock(harness.paths, harness.keyfile, fresh_passphrase)
        assert harness.paths.marker_path.is_file()
        reopened.lock()

        harness.paths.marker_path.write_text(
            '{"generation":999,"marker_version":1,"updated_unix":0,"vault_id":"' + "ff" * 16 + '"}',
            encoding="utf-8",
        )
        foreign = VaultSession.unlock(
            harness.paths,
            harness.keyfile,
            Passphrase.from_text("synthetic integration passphrase"),
        )
        assert foreign.content.generation == 1
        foreign.lock()


def test_v1_migration_plan_is_a_validated_no_op() -> None:
    require_argon2()
    with tempfile.TemporaryDirectory() as directory:
        harness = make_harness(Path(directory))
        session = _session(harness)
        session.lock()
        plan = plan_migration(harness.paths.vault_path, artifact_kind="vault")
        assert plan.from_version == 1
        assert plan.to_version == 1
        assert plan.requires_confirmation is False


def test_unknown_envelope_and_content_versions_are_refused() -> None:
    require_argon2()
    with tempfile.TemporaryDirectory() as directory:
        harness = make_harness(Path(directory))
        session = _session(harness)
        content = session.content
        session.lock()
        fresh_passphrase = Passphrase.from_text("synthetic integration passphrase")
        original = harness.paths.vault_path.read_bytes()

        payload = json.loads(original)
        payload["envelope_version"] = 2
        harness.paths.vault_path.write_text(
            json.dumps(payload, separators=(",", ":"), sort_keys=True),
            encoding="utf-8",
        )
        with pytest.raises(UnsupportedVersionError):
            VaultSession.unlock(harness.paths, harness.keyfile, fresh_passphrase)
        harness.paths.vault_path.write_bytes(original)

        envelope = parse_vault_envelope(original, keyfile=harness.keyfile)
        k_vault = derive_vault_key(harness.keyfile, fresh_passphrase)
        forged_content = json.loads(serialize_content(content))
        forged_content["content_version"] = 2
        plaintext = json.dumps(forged_content, separators=(",", ":"), sort_keys=True).encode()
        nonce, ciphertext, tag = encrypt_vault_content(
            k_vault, plaintext, envelope.associated_data()
        )
        forged_envelope = replace(envelope, nonce=nonce, ciphertext=ciphertext, tag=tag)
        harness.paths.vault_path.write_bytes(forged_envelope.serialize())
        with pytest.raises(UnsupportedVersionError):
            VaultSession.unlock(harness.paths, harness.keyfile, fresh_passphrase)
        harness.paths.vault_path.write_bytes(original)

        downgrade = Path(directory) / "downgrade"
        downgrade.write_bytes(b'{"envelope_version":2}')
        with pytest.raises(UnsupportedVersionError):
            plan_migration(downgrade, artifact_kind="vault")


def test_algorithm_version_change_requires_supported_versions() -> None:
    require_argon2()
    with tempfile.TemporaryDirectory() as directory:
        harness = make_harness(Path(directory))
        session = _session(harness)
        profile = session.add_profile(
            "Example Mail", "alice@example.invalid", PasswordPolicy(), now=DAY_2
        )
        with pytest.raises(UnsupportedVersionError):
            session.update_profile(
                profile.profile_id, algorithm_version=2, confirmed=True, now=DAY_3
            )
        unchanged = session.update_profile(profile.profile_id, algorithm_version=1, now=DAY_3)
        assert unchanged.profile_version == 1
        session.lock()


def test_derivation_change_alters_the_generated_password() -> None:
    require_argon2()
    with tempfile.TemporaryDirectory() as directory:
        harness = make_harness(Path(directory))
        session = _session(harness)
        profile = session.add_profile(
            "Example Mail", "alice@example.invalid", PasswordPolicy(), now=DAY_2
        )
        first = session.generate(profile.profile_id)
        profile = session.update_profile(
            profile.profile_id,
            service="Example Mail Updated",
            confirmed=True,
            now=DAY_3,
        )
        second = session.generate(profile.profile_id)
        assert profile.profile_version == 2
        assert first.value != second.value
        session.lock()


def test_keyfile_replacement_re_encrypts_and_requires_confirmation() -> None:
    require_argon2()
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        harness = make_harness(root)
        session = _session(harness)
        old_passphrase = harness.passphrase
        old_info = create_backup(session, now=DAY_2)
        # The old backup is readable with the original keyfile + passphrase.
        verify_backup(old_info.path, harness.keyfile, old_passphrase)
        new_passphrase = Passphrase.from_text("replacement synthetic passphrase")
        new_keyfile = create_keyfile(new_passphrase, root / "replacement.keyfile")
        generation = session.content.generation

        with pytest.raises(ConfirmationRequiredError):
            session.replace_keyfile(new_keyfile, new_passphrase, confirmed=False)

        with pytest.warns(UserWarning, match="Old backups require the previous keyfile"):
            replaced = session.replace_keyfile(new_keyfile, new_passphrase, confirmed=True)
        assert replaced.generation == generation + 1

        # replace_keyfile closes the old passphrase; the new passphrase is active.
        assert old_passphrase._closed is True
        assert old_passphrase._buffer == bytearray(len(old_passphrase._buffer))
        assert not new_passphrase._closed

        # New keyfile + new passphrase unlocks the re-encrypted vault.
        reopened = VaultSession.unlock(harness.paths, new_keyfile, new_passphrase)
        assert reopened.content.generation == replaced.generation
        reopened.lock()

        # Old keyfile cannot unlock the re-encrypted vault.
        with pytest.raises(MasterKeyError):
            VaultSession.unlock(
                harness.paths,
                harness.keyfile,
                Passphrase.from_text("synthetic integration passphrase"),
            )

        # Old backups are unreadable under the new keyfile.
        with pytest.raises(MasterKeyError):
            verify_backup(old_info.path, new_keyfile, new_passphrase)


def test_keyfile_replacement_closes_old_passphrase() -> None:
    """Replacing the keyfile overwrites the old passphrase buffer before dropping it."""
    require_argon2()
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        harness = make_harness(root)
        session = _session(harness)
        old_passphrase = harness.passphrase
        assert not old_passphrase._closed
        new_passphrase = Passphrase.from_text("replacement synthetic passphrase")
        new_keyfile = create_keyfile(new_passphrase, root / "replacement.keyfile")
        with pytest.warns(UserWarning, match="Old backups require the previous keyfile"):
            session.replace_keyfile(new_keyfile, new_passphrase, confirmed=True)
        assert old_passphrase._closed is True
        assert old_passphrase._buffer == bytearray(len(old_passphrase._buffer))
        assert not new_passphrase._closed
        session.lock()


def test_in_place_kdf_parameter_change_is_refused() -> None:
    require_argon2()
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        harness = make_harness(root)
        session = _session(harness)
        changed = replace(harness.keyfile, time_cost=harness.keyfile.time_cost + 1)
        with pytest.raises(VaultFormatError):
            session.replace_keyfile(changed, harness.passphrase, confirmed=True)
        session.lock()
