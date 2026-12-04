"""T035: preference defaults, ranges, and non-derivation behavior."""

from __future__ import annotations

import pytest

from masterkey.errors import VaultContentError
from masterkey.vault.content import (
    Preferences,
    VaultContent,
    increment_content_for_write,
    parse_content,
    serialize_content,
)
from tests.vault_support import synthetic_content, synthetic_profile

CREATED = "2026-12-01T09:00:00Z"
LATER = "2026-12-01T10:00:00Z"


def test_defaults_match_the_approved_values() -> None:
    assert Preferences() == Preferences(
        clipboard_clear_seconds=30,
        lock_timeout_seconds=300,
        reveal_timeout_seconds=15,
    )


def test_every_range_boundary_is_accepted() -> None:
    assert Preferences(0, 0, 0)
    assert Preferences(3600, 86400, 3600)
    assert Preferences(3600, 86400, 0)
    assert Preferences(0, 86400, 3600)


def test_out_of_range_and_non_integer_values_are_rejected() -> None:
    cases = [
        (-1, 0, 0),
        (3601, 0, 0),
        (0, -1, 0),
        (0, 86401, 0),
        (0, 0, -1),
        (0, 0, 3601),
        (True, 0, 0),
        (0, True, 0),
        (0, 0, True),
        (1.0, 0, 0),
        ("30", 0, 0),
    ]
    for values in cases:
        with pytest.raises(VaultContentError):
            Preferences(*values)


def test_preference_values_round_trip_through_content() -> None:
    preferences = Preferences(10, 20, 5)
    content = VaultContent(
        content_version=1,
        vault_id="00112233445566778899aabbccddeeff",
        generation=1,
        backup_counter=0,
        created_at=CREATED,
        updated_at=CREATED,
        profiles=(),
        preferences=preferences,
    )
    parsed = parse_content(serialize_content(content))
    assert parsed.preferences == preferences


def test_preference_change_does_not_touch_profiles_or_history() -> None:
    profile = synthetic_profile(profile_version=3)
    content = synthetic_content(
        profiles=(profile,),
        created_at=CREATED,
        updated_at=CREATED,
    )
    updated = increment_content_for_write(
        content,
        updated_at=LATER,
        preferences=Preferences(1, 2, 3),
    )
    assert updated.generation == content.generation + 1
    assert updated.updated_at == LATER
    assert updated.preferences == Preferences(1, 2, 3)
    assert updated.profiles == content.profiles
    assert updated.profiles[0].profile_version == profile.profile_version
    assert updated.profiles[0].history == profile.history


def test_preference_only_content_change_is_validated() -> None:
    content = synthetic_content(created_at=CREATED, updated_at=CREATED)
    with pytest.raises(VaultContentError):
        increment_content_for_write(
            content,
            updated_at=LATER,
            preferences=Preferences(0, 0, 3601),
        )
