"""T022/T047: policy rejection order, codes, and actionable messages."""

from __future__ import annotations

import pytest

from masterkey.constants import (
    CATEGORY_DIGITS,
    CATEGORY_LOWER,
    CATEGORY_SYMBOLS,
    CATEGORY_UPPER,
)
from masterkey.errors import (
    CODE_POLICY_DISABLED_MIN,
    CODE_POLICY_EMPTY_CATEGORY,
    CODE_POLICY_INVALID_CODEPOINT,
    CODE_POLICY_LENGTH,
    CODE_POLICY_MIN_AVAILABLE,
    CODE_POLICY_MIN_NEGATIVE,
    CODE_POLICY_MIN_RANGE,
    CODE_POLICY_MIN_SUM,
    CODE_POLICY_NO_CATEGORY,
    CODE_POLICY_SYMBOL_SET,
    CODE_POLICY_TOO_MANY_EXCLUSIONS,
    CODE_POLICY_TYPE,
    PolicyError,
)
from masterkey.policy.model import PasswordPolicy
from masterkey.policy.validation import (
    allowed_set,
    effective_exclusions,
    union_allowed_set,
    validate_policy,
)
from tests.support import iter_vectors, policy_from_dict


def _digits_only(**overrides: object) -> PasswordPolicy:
    values: dict[str, object] = {
        "length": 16,
        "upper": False,
        "lower": False,
        "digits": True,
        "symbols": False,
        "min_upper": 0,
        "min_lower": 0,
        "min_digits": 1,
        "min_symbols": 0,
    }
    values.update(overrides)
    return PasswordPolicy(**values)  # type: ignore[arg-type]


def _assert_code(policy: PasswordPolicy, code: str) -> None:
    with pytest.raises(PolicyError) as caught:
        validate_policy(policy)
    assert caught.value.code == code
    assert caught.value.user_message
    assert caught.value.user_message == str(caught.value)


def test_default_policy_is_valid() -> None:
    validate_policy(PasswordPolicy.default())


def test_length_rule() -> None:
    _assert_code(_digits_only(length=7), CODE_POLICY_LENGTH)
    _assert_code(_digits_only(length=129), CODE_POLICY_LENGTH)
    _assert_code(_digits_only(length=True), CODE_POLICY_LENGTH)
    validate_policy(_digits_only(length=8))
    validate_policy(_digits_only(length=128, min_digits=1))


def test_symbol_set_rule() -> None:
    _assert_code(_digits_only(symbol_set_id=2), CODE_POLICY_SYMBOL_SET)


def test_at_least_one_category() -> None:
    _assert_code(
        PasswordPolicy(
            upper=False,
            lower=False,
            digits=False,
            symbols=False,
            min_upper=0,
            min_lower=0,
            min_digits=0,
            min_symbols=0,
        ),
        CODE_POLICY_NO_CATEGORY,
    )


def test_minimum_rules() -> None:
    _assert_code(_digits_only(min_digits=-1), CODE_POLICY_MIN_NEGATIVE)
    _assert_code(_digits_only(min_digits=129, length=128), CODE_POLICY_MIN_RANGE)
    _assert_code(_digits_only(min_upper=1), CODE_POLICY_DISABLED_MIN)
    _assert_code(_digits_only(length=8, min_digits=9), CODE_POLICY_MIN_SUM)


def test_exclusion_codepoint_rules() -> None:
    _assert_code(_digits_only(excluded=("ab",)), CODE_POLICY_INVALID_CODEPOINT)
    _assert_code(_digits_only(excluded=("\x00",)), CODE_POLICY_INVALID_CODEPOINT)
    _assert_code(_digits_only(excluded=("\x7f",)), CODE_POLICY_INVALID_CODEPOINT)
    _assert_code(_digits_only(excluded=("\ud800",)), CODE_POLICY_INVALID_CODEPOINT)
    # Deliberately wrong type to exercise the runtime guard.
    _assert_code(
        _digits_only(excluded="AB"),  # type: ignore[arg-type]
        CODE_POLICY_INVALID_CODEPOINT,
    )


def test_too_many_exclusions() -> None:
    excluded = tuple(chr(0x100 + index) for index in range(257))
    _assert_code(_digits_only(excluded=excluded), CODE_POLICY_TOO_MANY_EXCLUSIONS)


def test_empty_allowed_category() -> None:
    _assert_code(_digits_only(excluded=tuple("0123456789")), CODE_POLICY_EMPTY_CATEGORY)


def test_minimum_exceeding_allowed_set() -> None:
    _assert_code(
        _digits_only(length=16, min_digits=11, excluded=tuple("012345678")),
        CODE_POLICY_MIN_AVAILABLE,
    )


def test_rejection_order_is_documented_order() -> None:
    # Length is checked before the symbol set.
    _assert_code(_digits_only(length=7, symbol_set_id=2), CODE_POLICY_LENGTH)
    # Symbol set is checked before category presence.
    _assert_code(
        PasswordPolicy(
            upper=False,
            lower=False,
            digits=False,
            symbols=False,
            min_upper=0,
            min_lower=0,
            min_digits=0,
            min_symbols=0,
            symbol_set_id=2,
        ),
        CODE_POLICY_SYMBOL_SET,
    )
    # Category presence is checked before negative minimums.
    _assert_code(
        PasswordPolicy(
            upper=False,
            lower=False,
            digits=False,
            symbols=False,
            min_upper=-1,
            min_lower=0,
            min_digits=0,
            min_symbols=0,
        ),
        CODE_POLICY_NO_CATEGORY,
    )


def test_non_policy_is_rejected() -> None:
    with pytest.raises(PolicyError) as caught:
        validate_policy({"length": 16})  # type: ignore[arg-type]
    assert caught.value.code == CODE_POLICY_TYPE


def test_effective_exclusions_drop_out_of_category_values() -> None:
    policy = PasswordPolicy(excluded=("A", "!", "\u00e9", "A"))
    assert effective_exclusions(policy) == (ord("!"), ord("A"))
    assert "A" not in allowed_set(policy, CATEGORY_UPPER)
    assert "!" not in allowed_set(policy, CATEGORY_SYMBOLS)
    assert "\u00e9" not in union_allowed_set(policy)


def test_allowed_sets_are_sorted_and_union_is_deduplicated() -> None:
    policy = PasswordPolicy.default()
    assert list(allowed_set(policy, CATEGORY_UPPER)) == sorted(allowed_set(policy, CATEGORY_UPPER))
    union = union_allowed_set(policy)
    assert len(union) == len(set(union)) == 90
    assert set(allowed_set(policy, CATEGORY_DIGITS)).issubset(union)
    assert set(allowed_set(policy, CATEGORY_LOWER)).issubset(union)


def test_policy_rejection_vectors() -> None:
    for vector in iter_vectors("policy-reject-"):
        policy = policy_from_dict(vector["inputs"]["policy"])
        with pytest.raises(PolicyError) as caught:
            validate_policy(policy)
        assert caught.value.code == vector["expected"]["error_code"]


def test_policy_messages_are_actionable_and_secret_free() -> None:
    for vector in iter_vectors("policy-reject-"):
        policy = policy_from_dict(vector["inputs"]["policy"])
        with pytest.raises(PolicyError) as caught:
            validate_policy(policy)
        message = caught.value.user_message
        assert message.endswith(".")
        assert "None" not in message
        assert "Traceback" not in message
