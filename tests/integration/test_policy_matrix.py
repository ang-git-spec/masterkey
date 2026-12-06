"""T044: policy matrix compliance and rejection before generation."""

from __future__ import annotations

import pytest

from masterkey.constants import CATEGORY_SETS
from masterkey.errors import (
    CODE_POLICY_DISABLED_MIN,
    CODE_POLICY_EMPTY_CATEGORY,
    CODE_POLICY_LENGTH,
    CODE_POLICY_MIN_AVAILABLE,
    CODE_POLICY_MIN_NEGATIVE,
    CODE_POLICY_MIN_RANGE,
    CODE_POLICY_MIN_SUM,
    CODE_POLICY_NO_CATEGORY,
    CODE_POLICY_SYMBOL_SET,
    CODE_POLICY_TOO_MANY_EXCLUSIONS,
    PolicyError,
)
from masterkey.generation.context import GenerationRequest
from masterkey.generation.generator import _generate_from_request
from masterkey.policy.encoding import encode_policy
from masterkey.policy.model import PasswordPolicy
from masterkey.policy.validation import union_allowed_set


def _policy(**overrides: object) -> PasswordPolicy:
    values: dict[str, object] = {
        "length": 16,
        "upper": True,
        "lower": True,
        "digits": True,
        "symbols": True,
        "min_upper": 1,
        "min_lower": 1,
        "min_digits": 1,
        "min_symbols": 1,
    }
    values.update(overrides)
    return PasswordPolicy(**values)  # type: ignore[arg-type]


def _generate(policy: PasswordPolicy, index: int = 0) -> str:
    request = GenerationRequest(
        k_gen=bytes([index]) * 32,
        algorithm_version=1,
        service_canonical=b"policy matrix service",
        account_canonical=b"policy matrix account",
        policy_canonical=encode_policy(policy),
    )
    return _generate_from_request(request).value


def _assert_compliant(password: str, policy: PasswordPolicy) -> None:
    assert len(password) == policy.length
    assert password.isascii()
    assert set(password).issubset(set(union_allowed_set(policy)))
    assert set(password).isdisjoint(set(policy.excluded))
    for name in policy.enabled_categories:
        count = sum(1 for char in password if char in CATEGORY_SETS[name])
        assert count >= policy.minimums[name], (name, count, policy.minimums[name])


def test_valid_policy_matrix_is_fully_compliant() -> None:
    policies = [
        PasswordPolicy.default(),
        _policy(
            length=8,
            upper=False,
            lower=False,
            digits=True,
            symbols=False,
            min_upper=0,
            min_lower=0,
            min_digits=8,
            min_symbols=0,
        ),
        _policy(length=128, min_upper=10, min_lower=10, min_digits=10, min_symbols=10),
        _policy(
            length=24,
            upper=True,
            lower=True,
            digits=False,
            symbols=False,
            min_upper=3,
            min_lower=3,
            min_digits=0,
            min_symbols=0,
        ),
        _policy(
            length=20,
            upper=False,
            lower=False,
            digits=True,
            symbols=True,
            min_upper=0,
            min_lower=0,
            min_digits=2,
            min_symbols=2,
            excluded=("0", "1", "!", "~"),
        ),
        _policy(
            length=12,
            upper=True,
            lower=True,
            digits=True,
            symbols=True,
            min_upper=1,
            min_lower=1,
            min_digits=1,
            min_symbols=1,
            excluded=tuple("AEIOUaeiou"),
        ),
        _policy(length=64, min_upper=20, min_lower=20, min_digits=10, min_symbols=10),
    ]
    for index, policy in enumerate(policies):
        for attempt in range(5):
            _assert_compliant(_generate(policy, index * 10 + attempt), policy)


def _assert_rejected(policy: PasswordPolicy, code: str) -> None:
    produced = None
    with pytest.raises(PolicyError) as caught:
        encode_policy(policy)
        produced = "unreachable"
    assert caught.value.code == code
    assert produced is None
    assert caught.value.user_message


def test_rejection_classes_produce_no_password() -> None:
    cases = [
        (_policy(length=7), CODE_POLICY_LENGTH),
        (_policy(length=129), CODE_POLICY_LENGTH),
        (_policy(symbol_set_id=2), CODE_POLICY_SYMBOL_SET),
        (
            _policy(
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
        ),
        (_policy(min_digits=-1), CODE_POLICY_MIN_NEGATIVE),
        (_policy(min_digits=129, length=128), CODE_POLICY_MIN_RANGE),
        (_policy(min_upper=1, upper=False), CODE_POLICY_DISABLED_MIN),
        (_policy(length=8, min_digits=9), CODE_POLICY_MIN_SUM),
        (
            _policy(excluded=tuple(chr(0x100 + index) for index in range(257))),
            CODE_POLICY_TOO_MANY_EXCLUSIONS,
        ),
        (_policy(excluded=tuple("ABCDEFGHIJKLMNOPQRSTUVWXYZ")), CODE_POLICY_EMPTY_CATEGORY),
        (
            _policy(
                length=16,
                upper=False,
                lower=False,
                symbols=False,
                digits=True,
                min_upper=0,
                min_lower=0,
                min_symbols=0,
                min_digits=11,
                excluded=tuple("012345678"),
            ),
            CODE_POLICY_MIN_AVAILABLE,
        ),
    ]
    for policy, code in cases:
        _assert_rejected(policy, code)


def test_exclusions_never_appear_in_output() -> None:
    excluded = ("A", "z", "0", "!", "\u00e9")
    policy = _policy(
        length=32, min_upper=4, min_lower=4, min_digits=4, min_symbols=4, excluded=excluded
    )
    for attempt in range(10):
        password = _generate(policy, attempt)
        _assert_compliant(password, policy)
        for char in ("A", "z", "0", "!"):
            assert char not in password
