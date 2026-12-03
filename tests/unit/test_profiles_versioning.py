"""T033/T053: in-memory profiles and derivation-relevant change handling."""

from __future__ import annotations

import pytest

from masterkey.errors import (
    CODE_ID_CONTROL,
    CODE_ID_EMPTY,
    CODE_ID_TOO_LONG,
    ConfirmationRequiredError,
    IdentifierError,
    PolicyError,
    UnsupportedVersionError,
)
from masterkey.policy.model import PasswordPolicy
from masterkey.profiles.model import ServiceProfile
from masterkey.profiles.versioning import (
    apply_profile_change,
    plan_profile_change,
)
from tests.support import require_unicode_15


def _profile(**overrides: object) -> ServiceProfile:
    values: dict[str, object] = {
        "service": "Example Mail",
        "account": "alice@example.invalid",
        "policy": PasswordPolicy.default(),
    }
    values.update(overrides)
    return ServiceProfile(**values)  # type: ignore[arg-type]


def test_profile_defaults_and_validation() -> None:
    profile = _profile()
    assert profile.algorithm_version == 1
    assert profile.profile_version == 1

    with pytest.raises(IdentifierError) as caught:
        _profile(service="   ")
    assert caught.value.code == CODE_ID_EMPTY
    with pytest.raises(IdentifierError) as caught:
        _profile(account="bad\x00name")
    assert caught.value.code == CODE_ID_CONTROL
    with pytest.raises(IdentifierError) as caught:
        _profile(service="s" * 257)
    assert caught.value.code == CODE_ID_TOO_LONG
    with pytest.raises(IdentifierError) as caught:
        _profile(account="a" * 321)
    assert caught.value.code == CODE_ID_TOO_LONG
    with pytest.raises(TypeError):
        _profile(service=b"bytes")  # type: ignore[arg-type]


def test_profile_policy_and_version_validation() -> None:
    with pytest.raises(PolicyError):
        _profile(policy=PasswordPolicy(length=7))
    with pytest.raises(UnsupportedVersionError):
        _profile(algorithm_version=2)
    with pytest.raises(ValueError):
        _profile(profile_version=0)
    with pytest.raises(ValueError):
        _profile(profile_version=True)


def test_no_change_does_not_require_confirmation() -> None:
    require_unicode_15()
    profile = _profile()
    change = plan_profile_change(profile)
    assert change.requires_confirmation is False
    assert change.new_profile_version == 1
    assert apply_profile_change(profile, change, confirmed=False) == profile


def test_display_only_change_is_not_derivation_relevant() -> None:
    require_unicode_15()
    profile = _profile()
    change = plan_profile_change(
        profile,
        service="  EXAMPLE MAIL  ",
        account="ALICE@EXAMPLE.INVALID",
    )
    assert change.requires_confirmation is False
    assert change.new_profile_version == 1
    updated = apply_profile_change(profile, change, confirmed=False)
    assert updated.service == "  EXAMPLE MAIL  "
    assert updated.profile_version == 1


def test_derivation_relevant_change_requires_confirmation_and_increments_once() -> None:
    require_unicode_15()
    profile = _profile()
    change = plan_profile_change(profile, service="Example Bank")
    assert change.requires_confirmation is True
    assert change.new_profile_version == 2
    with pytest.raises(ConfirmationRequiredError):
        apply_profile_change(profile, change, confirmed=False)
    updated = apply_profile_change(profile, change, confirmed=True)
    assert updated.service == "Example Bank"
    assert updated.profile_version == 2


def test_policy_and_algorithm_changes_are_derivation_relevant() -> None:
    require_unicode_15()
    profile = _profile()
    policy_change = plan_profile_change(profile, policy=PasswordPolicy(length=20))
    assert policy_change.requires_confirmation is True
    assert policy_change.new_profile_version == 2

    version_change = plan_profile_change(profile, algorithm_version=1)
    assert version_change.requires_confirmation is False

    with pytest.raises(UnsupportedVersionError):
        plan_profile_change(profile, algorithm_version=2)


def test_repeated_changes_increment_by_exactly_one() -> None:
    require_unicode_15()
    profile = _profile()
    for expected in (2, 3, 4):
        change = plan_profile_change(profile, service=f"Example Service {expected}")
        profile = apply_profile_change(profile, change, confirmed=True)
        assert profile.profile_version == expected


def test_change_plan_type_checks() -> None:
    with pytest.raises(TypeError):
        plan_profile_change({"service": "x"})  # type: ignore[arg-type]
    profile = _profile()
    with pytest.raises(TypeError):
        # Deliberately wrong type to exercise the runtime guard.
        apply_profile_change(  # type: ignore[arg-type]
            profile,
            {"requires_confirmation": False},
            confirmed=True,
        )
