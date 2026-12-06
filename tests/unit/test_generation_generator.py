"""T029/T032: deterministic generation, policy compliance, and redaction."""

from __future__ import annotations

import pytest

import masterkey
from masterkey.constants import CATEGORY_SETS
from masterkey.errors import UnsupportedVersionError
from masterkey.generation.context import GenerationRequest
from masterkey.generation.generator import (
    GeneratedPassword,
    _generate_from_request,
    _generate_with_trace,
)
from masterkey.policy.encoding import encode_policy
from masterkey.policy.model import PasswordPolicy
from masterkey.policy.validation import allowed_set, union_allowed_set
from tests.support import iter_vectors, request_from_generation_vector


def _digits_policy(length: int = 8) -> PasswordPolicy:
    return PasswordPolicy(
        length=length,
        upper=False,
        lower=False,
        digits=True,
        symbols=False,
        min_upper=0,
        min_lower=0,
        min_digits=1,
        min_symbols=0,
    )


def _request(policy: PasswordPolicy, k_gen: bytes = b"k" * 32) -> GenerationRequest:
    return GenerationRequest(
        k_gen=k_gen,
        algorithm_version=1,
        service_canonical=b"example mail",
        account_canonical=b"alice@example.invalid",
        policy_canonical=encode_policy(policy),
    )


def test_generation_vectors_match_exactly() -> None:
    for vector in iter_vectors("generation-"):
        trace = _generate_with_trace(request_from_generation_vector(vector))
        assert trace.password == vector["expected"]["password"]
        assert trace.pre_shuffle == vector["expected"]["pre_shuffle"]


def test_generation_is_deterministic() -> None:
    policy = PasswordPolicy.default()
    first = _generate_from_request(_request(policy))
    second = _generate_from_request(_request(policy))
    assert first == second


def test_changed_inputs_change_the_password() -> None:
    policy = PasswordPolicy.default()
    baseline = _generate_from_request(_request(policy)).value
    assert _generate_from_request(_request(policy, k_gen=b"z" * 32)).value != baseline
    changed_policy = PasswordPolicy(length=20)
    assert _generate_from_request(_request(changed_policy)).value != baseline


def test_output_length_and_character_constraints() -> None:
    for policy in (
        PasswordPolicy.default(),
        _digits_policy(8),
        PasswordPolicy(length=128),
        PasswordPolicy(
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
    ):
        password = _generate_from_request(_request(policy)).value
        assert len(password) == policy.length
        assert password.isascii()
        allowed = set(union_allowed_set(policy))
        assert set(password).issubset(allowed)
        excluded = set(policy.excluded)
        assert set(password).isdisjoint(excluded)
        for name in policy.enabled_categories:
            count = sum(1 for char in password if char in CATEGORY_SETS[name])
            assert count >= policy.minimums[name]


def test_pre_shuffle_fills_category_slots_in_order() -> None:
    policy = PasswordPolicy.default()
    trace = _generate_with_trace(_request(policy))
    first_four = trace.pre_shuffle[:4]
    assert first_four[0] in allowed_set(policy, "upper")
    assert first_four[1] in allowed_set(policy, "lower")
    assert first_four[2] in allowed_set(policy, "digits")
    assert first_four[3] in allowed_set(policy, "symbols")
    assert sorted(trace.pre_shuffle) == sorted(trace.password)


def test_digits_only_policy_produces_digits_only() -> None:
    password = _generate_from_request(_request(_digits_policy(16))).value
    assert password.isdigit()


def test_generated_password_repr_is_redacted_and_value_is_validated() -> None:
    password = GeneratedPassword("Abcdef12")
    assert password.value == "Abcdef12"
    assert "Abcdef12" not in repr(password)
    with pytest.raises(ValueError):
        GeneratedPassword("short")
    with pytest.raises(ValueError):
        GeneratedPassword("x" * 129)
    with pytest.raises(TypeError):
        GeneratedPassword(b"bytes")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        GeneratedPassword("\u00e9" * 8)


def test_internal_seam_is_not_exported() -> None:
    assert not hasattr(masterkey, "_generate_from_request")
    assert "_generate_from_request" not in masterkey.__all__


def test_request_type_is_enforced() -> None:
    with pytest.raises(TypeError):
        _generate_from_request({"k_gen": b"k" * 32})  # type: ignore[arg-type]


def test_unsupported_algorithm_version_is_refused() -> None:
    request = _request(PasswordPolicy.default())
    with pytest.raises(UnsupportedVersionError):
        GenerationRequest(
            k_gen=request.k_gen,
            algorithm_version=2,
            service_canonical=request.service_canonical,
            account_canonical=request.account_canonical,
            policy_canonical=request.policy_canonical,
        )
