"""T033/T038: persistent profiles, bounded history, duplicates, and limits."""

from __future__ import annotations

import tempfile
from pathlib import Path
from unittest.mock import patch

import pytest

from masterkey.constants import MAX_PROFILE_HISTORY
from masterkey.errors import (
    ConfirmationRequiredError,
    PolicyError,
    VaultContentError,
)
from masterkey.policy.model import PasswordPolicy
from masterkey.vault.content import Preferences
from masterkey.vault.profile_store import DuplicateProfileWarning
from masterkey.vault.service import VaultSession
from tests.support import require_argon2
from tests.vault_harness import make_harness


def _session(harness, now=None) -> VaultSession:
    return VaultSession.create(
        harness.paths,
        harness.keyfile,
        harness.passphrase,
        now=now,
    )


def test_profiles_survive_restart() -> None:
    require_argon2()
    with tempfile.TemporaryDirectory() as directory:
        harness = make_harness(Path(directory))
        session = _session(harness)
        first = session.add_profile(
            "Example Mail", "alice@example.invalid", PasswordPolicy()
        )
        second = session.add_profile(
            "Example Bank", "bob@example.invalid", PasswordPolicy(length=20)
        )
        expected = {first.profile_id, second.profile_id}
        session.lock()
        reopened = VaultSession.unlock(
            harness.paths, harness.keyfile, harness.passphrase
        )
        assert {profile.profile_id for profile in reopened.content.profiles} == expected
        assert [profile.service for profile in reopened.content.profiles] == [
            "Example Mail",
            "Example Bank",
        ]
        reopened.lock()


def test_derivation_edits_increment_versions_and_keep_history() -> None:
    require_argon2()
    with tempfile.TemporaryDirectory() as directory:
        harness = make_harness(Path(directory))
        session = _session(harness)
        profile = session.add_profile(
            "Example Mail", "alice@example.invalid", PasswordPolicy()
        )
        previous_generation = session.content.generation
        with pytest.raises(ConfirmationRequiredError):
            session.update_profile(profile.profile_id, service="Mail A")
        for index, service in enumerate(("Mail A", "Mail B", "Mail C"), start=1):
            profile = session.update_profile(
                profile.profile_id, service=service, confirmed=True
            )
            assert profile.profile_version == index + 1
            assert session.content.generation == previous_generation + index
        assert [snapshot.service for snapshot in profile.history] == [
            "Example Mail",
            "Mail A",
            "Mail B",
        ]
        assert [snapshot.profile_version for snapshot in profile.history] == [1, 2, 3]
        session.lock()
        reopened = VaultSession.unlock(
            harness.paths, harness.keyfile, harness.passphrase
        )
        assert reopened.content.profiles[0].history == profile.history
        reopened.lock()


def test_history_is_capped_at_fifty_snapshots() -> None:
    require_argon2()
    with tempfile.TemporaryDirectory() as directory:
        harness = make_harness(Path(directory))
        session = _session(harness)
        profile = session.add_profile(
            "Example Mail", "alice@example.invalid", PasswordPolicy()
        )
        total = MAX_PROFILE_HISTORY + 3
        for index in range(total):
            profile = session.update_profile(
                profile.profile_id,
                service=f"Mail {index}",
                confirmed=True,
            )
        assert profile.profile_version == total + 1
        assert len(profile.history) == MAX_PROFILE_HISTORY
        assert profile.history[0].profile_version == total - MAX_PROFILE_HISTORY + 1
        assert profile.history[-1].profile_version == total
        session.lock()


def test_preference_only_change_does_not_touch_profile_versions() -> None:
    require_argon2()
    with tempfile.TemporaryDirectory() as directory:
        harness = make_harness(Path(directory))
        session = _session(harness)
        profile = session.add_profile(
            "Example Mail", "alice@example.invalid", PasswordPolicy()
        )
        generation = session.content.generation
        session.set_preferences(Preferences(5, 10, 20))
        assert session.content.preferences == Preferences(5, 10, 20)
        assert session.content.generation == generation + 1
        assert session.content.profiles[0].profile_version == profile.profile_version
        assert session.content.profiles[0].history == ()
        session.lock()


def test_profile_limit_refusal_is_atomic() -> None:
    require_argon2()
    with tempfile.TemporaryDirectory() as directory:
        harness = make_harness(Path(directory))
        session = _session(harness)
        session.add_profile("Example Mail", "alice@example.invalid", PasswordPolicy())
        before = session.content
        with patch("masterkey.vault.profile_store.MAX_PROFILES", 1):
            with pytest.raises(VaultContentError):
                session.add_profile(
                    "Example Bank", "bob@example.invalid", PasswordPolicy()
                )
        assert session.content == before
        reopened = VaultSession.unlock(
            harness.paths, harness.keyfile, harness.passphrase
        )
        assert reopened.content == before
        reopened.lock()


def test_canonical_duplicate_warning_preserves_display_text() -> None:
    require_argon2()
    with tempfile.TemporaryDirectory() as directory:
        harness = make_harness(Path(directory))
        session = _session(harness)
        session.add_profile("Example Mail", "alice@example.invalid", PasswordPolicy())
        with pytest.warns(DuplicateProfileWarning):
            duplicate = session.add_profile(
                "  example mail ",
                "ALICE@example.invalid",
                PasswordPolicy(),
            )
        assert duplicate.service == "  example mail "
        assert duplicate.account == "ALICE@example.invalid"
        session.lock()


def test_invalid_policy_is_refused_before_any_write() -> None:
    require_argon2()
    with tempfile.TemporaryDirectory() as directory:
        harness = make_harness(Path(directory))
        session = _session(harness)
        before = session.content
        with pytest.raises(PolicyError):
            session.add_profile(
                "Example Mail",
                "alice@example.invalid",
                PasswordPolicy(symbols=False),
            )
        assert session.content == before
        session.lock()


def test_removal_deletes_profile_and_history() -> None:
    require_argon2()
    with tempfile.TemporaryDirectory() as directory:
        harness = make_harness(Path(directory))
        session = _session(harness)
        profile = session.add_profile(
            "Example Mail", "alice@example.invalid", PasswordPolicy()
        )
        session.update_profile(profile.profile_id, service="Mail B", confirmed=True)
        session.remove_profile(profile.profile_id)
        assert session.content.profiles == ()
        with pytest.raises(KeyError):
            session.remove_profile(profile.profile_id)
        reopened = VaultSession.unlock(
            harness.paths, harness.keyfile, harness.passphrase
        )
        assert reopened.content.profiles == ()
        reopened.lock()


def test_generation_uses_the_stored_policy_deterministically() -> None:
    require_argon2()
    with tempfile.TemporaryDirectory() as directory:
        harness = make_harness(Path(directory))
        session = _session(harness)
        profile = session.add_profile(
            "Example Mail",
            "alice@example.invalid",
            PasswordPolicy(length=24, symbols=False, min_symbols=0),
        )
        first = session.generate(profile.profile_id)
        second = session.generate(profile.profile_id)
        assert first.value == second.value
        assert len(first.value) == 24
        assert not any(char in "!@#$%^&*()" for char in first.value)
        session.lock()
