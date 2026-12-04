"""T017: profile CRUD, derivation relevance, history, and limits."""

from __future__ import annotations

import contextlib
import uuid
from unittest.mock import patch

import pytest

from masterkey.errors import (
    ConfirmationRequiredError,
    UnsupportedVersionError,
    VaultContentError,
)
from masterkey.policy.model import PasswordPolicy
from masterkey.vault import profile_store
from masterkey.vault.content import Preferences, VaultContent
from masterkey.vault.profile_store import (
    DuplicateProfileWarning,
    add_profile,
    find_duplicate_profiles,
    remove_profile,
    stored_profile_to_service,
    update_profile,
    warn_if_duplicate,
)
from masterkey.vault.content import StoredProfile
from tests.vault_support import synthetic_content, synthetic_profile

CREATED = "2026-12-01T09:00:00Z"
LATER = "2026-12-01T10:00:00Z"
LATEST = "2026-12-01T11:00:00Z"
PROFILE_ID = "6f1c2a9e-3b4d-4c8a-9e2f-1a2b3c4d5e6f"


@contextlib.contextmanager
def unicode_gate_open():
    """Bypass the Feature 001 Unicode runtime gate for ASCII-only profile logic."""
    with patch("masterkey.identity.canonicalize.check_unicode_version", lambda: None):
        yield


def _content_with_profile() -> VaultContent:
    profile = synthetic_profile(profile_id=PROFILE_ID, created_at=CREATED, updated_at=CREATED)
    return synthetic_content(profiles=(profile,), created_at=CREATED, updated_at=CREATED)


def test_add_profile_creates_version_one_without_history() -> None:
    content = synthetic_content(created_at=CREATED, updated_at=CREATED)
    updated, profile = add_profile(
        content,
        "Example Mail",
        "alice@example.invalid",
        PasswordPolicy(),
        now=CREATED,
    )
    assert profile.profile_version == 1
    assert profile.history == ()
    assert profile.created_at == CREATED
    assert profile.updated_at == CREATED
    assert profile.algorithm_version == 1
    assert profile.policy == profile_store.PolicyRecord.from_policy(PasswordPolicy())
    assert updated.profiles == (profile,)
    assert updated.generation == content.generation
    assert updated.updated_at == content.updated_at


def test_add_profile_supports_explicit_identifier_and_rejects_bad_types() -> None:
    content = synthetic_content()
    identifier = str(uuid.uuid4())
    _, profile = add_profile(
        content,
        "Example Mail",
        "alice@example.invalid",
        PasswordPolicy(),
        now=CREATED,
        profile_id=identifier,
    )
    assert profile.profile_id == identifier
    with pytest.raises(TypeError):
        add_profile(object(), "s", "a", PasswordPolicy(), now=CREATED)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        add_profile(content, "s", "a", object(), now=CREATED)  # type: ignore[arg-type]


def test_profile_limit_is_enforced() -> None:
    content = synthetic_content(profiles=(synthetic_profile(),))
    with patch("masterkey.vault.profile_store.MAX_PROFILES", 1):
        with pytest.raises(VaultContentError):
            add_profile(
                content,
                "Another",
                "bob@example.invalid",
                PasswordPolicy(),
                now=CREATED,
            )


def test_duplicate_detection_uses_canonical_bytes_and_keeps_display_text() -> None:
    with unicode_gate_open():
        content, profile = add_profile(
            synthetic_content(),
            "Example Mail",
            "alice@example.invalid",
            PasswordPolicy(),
            now=CREATED,
        )
        assert find_duplicate_profiles(content, "Example Mail", "alice@example.invalid") == (
            profile.profile_id,
        )
        assert find_duplicate_profiles(content, "  example mail ", "ALICE@example.invalid") == (
            profile.profile_id,
        )
        assert find_duplicate_profiles(content, "Example Mail", "bob@example.invalid") == ()
        assert (
            find_duplicate_profiles(
                content,
                "Example Mail",
                "alice@example.invalid",
                exclude_profile_id=profile.profile_id,
            )
            == ()
        )
        assert content.profiles[0].service == "Example Mail"
        with pytest.warns(DuplicateProfileWarning):
            warn_if_duplicate(content, "example mail", "alice@example.invalid")


def test_derivation_relevant_update_needs_confirmation_and_bumps_version() -> None:
    with unicode_gate_open():
        content = _content_with_profile()
        with pytest.raises(ConfirmationRequiredError):
            update_profile(
                content,
                PROFILE_ID,
                service="Other Mail",
                account=None,
                policy=None,
                algorithm_version=None,
                confirmed=False,
                now=LATER,
            )
        updated, profile = update_profile(
            content,
            PROFILE_ID,
            service="Other Mail",
            account=None,
            policy=None,
            algorithm_version=None,
            confirmed=True,
            now=LATER,
        )
        assert profile.profile_version == 2
        assert profile.service == "Other Mail"
        assert profile.updated_at == LATER
        assert len(profile.history) == 1
        snapshot = profile.history[0]
        assert snapshot.profile_version == 1
        assert snapshot.service == "Example Mail"
        assert snapshot.updated_at == CREATED
        assert updated.profiles[0] == profile


def test_display_only_update_keeps_version_and_history() -> None:
    with unicode_gate_open():
        content = _content_with_profile()
        updated, profile = update_profile(
            content,
            PROFILE_ID,
            service="example mail",
            account=None,
            policy=None,
            algorithm_version=None,
            confirmed=False,
            now=LATER,
        )
        assert profile.profile_version == 1
        assert profile.service == "example mail"
        assert profile.history == ()
        assert profile.updated_at == LATER


def test_identical_update_is_a_no_op() -> None:
    with unicode_gate_open():
        content = _content_with_profile()
        updated, profile = update_profile(
            content,
            PROFILE_ID,
            service="Example Mail",
            account="alice@example.invalid",
            policy=PasswordPolicy(),
            algorithm_version=1,
            confirmed=False,
            now=LATER,
        )
        assert updated is content
        assert profile == content.profiles[0]


def test_backward_clock_update_is_refused() -> None:
    with unicode_gate_open():
        content = _content_with_profile()
        with pytest.raises(VaultContentError):
            update_profile(
                content,
                PROFILE_ID,
                service="Other Mail",
                account=None,
                policy=None,
                algorithm_version=None,
                confirmed=True,
                now="2026-11-30T00:00:00Z",
            )


def test_history_is_oldest_first_and_bounded() -> None:
    with unicode_gate_open():
        content = _content_with_profile()
        with patch("masterkey.vault.profile_store.MAX_PROFILE_HISTORY", 2):
            content, profile = update_profile(
                content,
                PROFILE_ID,
                service="Mail A",
                account=None,
                policy=None,
                algorithm_version=None,
                confirmed=True,
                now=LATER,
            )
            content, profile = update_profile(
                content,
                PROFILE_ID,
                service="Mail B",
                account=None,
                policy=None,
                algorithm_version=None,
                confirmed=True,
                now=LATEST,
            )
            content, profile = update_profile(
                content,
                PROFILE_ID,
                service="Mail C",
                account=None,
                policy=None,
                algorithm_version=None,
                confirmed=True,
                now="2026-12-01T12:00:00Z",
            )
        assert len(profile.history) == 2
        assert [item.service for item in profile.history] == ["Mail A", "Mail B"]
        assert [item.profile_version for item in profile.history] == [2, 3]
        assert profile.profile_version == 4


def test_algorithm_version_change_is_explicit() -> None:
    with unicode_gate_open():
        content = _content_with_profile()
        with pytest.raises(UnsupportedVersionError):
            update_profile(
                content,
                PROFILE_ID,
                service=None,
                account=None,
                policy=None,
                algorithm_version=2,
                confirmed=True,
                now=LATER,
            )


def test_update_missing_profile_and_remove_semantics() -> None:
    with unicode_gate_open():
        content = _content_with_profile()
        with pytest.raises(KeyError):
            update_profile(
                content,
                str(uuid.uuid4()),
                service="Mail",
                account=None,
                policy=None,
                algorithm_version=None,
                confirmed=True,
                now=LATER,
            )
        removed = remove_profile(content, PROFILE_ID)
        assert removed.profiles == ()
        with pytest.raises(KeyError):
            remove_profile(removed, PROFILE_ID)
        with pytest.raises(TypeError):
            remove_profile(object(), PROFILE_ID)  # type: ignore[arg-type]


def test_stored_profile_maps_to_service_profile() -> None:
    stored: StoredProfile = synthetic_profile(profile_id=PROFILE_ID)
    service = stored_profile_to_service(stored)
    assert service.service == stored.service
    assert service.account == stored.account
    assert service.policy == stored.policy.to_policy()
    assert service.algorithm_version == 1
    assert service.profile_version == 1
    with pytest.raises(TypeError):
        stored_profile_to_service(object())  # type: ignore[arg-type]
