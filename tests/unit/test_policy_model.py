"""T022: PasswordPolicy value object shape and immutability."""

from __future__ import annotations

import dataclasses

import pytest

from masterkey.constants import CATEGORY_ORDER
from masterkey.policy.model import PasswordPolicy


def test_default_policy_matches_the_documented_defaults() -> None:
    policy = PasswordPolicy.default()
    assert policy.length == 16
    assert policy.upper
    assert policy.lower
    assert policy.digits
    assert policy.symbols
    minimums = (policy.min_upper, policy.min_lower, policy.min_digits, policy.min_symbols)
    assert minimums == (1, 1, 1, 1)
    assert policy.excluded == ()
    assert policy.symbol_set_id == 1


def test_category_flags_and_views() -> None:
    policy = PasswordPolicy(
        upper=True,
        lower=False,
        digits=True,
        symbols=False,
        min_upper=1,
        min_lower=0,
        min_digits=1,
        min_symbols=0,
    )
    assert policy.category_flag_bits == 0b0101
    assert dict(policy.categories) == {
        "upper": True,
        "lower": False,
        "digits": True,
        "symbols": False,
    }
    assert dict(policy.minimums) == {"upper": 1, "lower": 0, "digits": 1, "symbols": 0}
    assert policy.enabled_categories == ("upper", "digits")
    assert set(policy.categories) == set(CATEGORY_ORDER)


def test_excluded_is_normalized_to_a_tuple() -> None:
    policy = PasswordPolicy(excluded=["A", "B"])  # type: ignore[arg-type]
    assert policy.excluded == ("A", "B")


def test_policy_is_frozen() -> None:
    policy = PasswordPolicy.default()
    with pytest.raises(dataclasses.FrozenInstanceError):
        policy.length = 20  # type: ignore[misc]
