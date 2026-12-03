"""T013: Argon2id parameter validation and derivation behavior."""

from __future__ import annotations

import pytest

from masterkey.constants import SALT_SIZE
from masterkey.crypto.kdf import DERIVED_KEY_LENGTH, derive_k_pw, validate_kdf_parameters
from masterkey.errors import KeyfileFormatError
from tests.support import load_vector, require_argon2


def test_default_parameters_are_accepted() -> None:
    validate_kdf_parameters(3, 65536, 4)


def test_parameter_bounds_are_inclusive() -> None:
    validate_kdf_parameters(3, 65536, 1)
    validate_kdf_parameters(10, 1048576, 8)
    validate_kdf_parameters(3, 66560, 4)


def test_out_of_range_parameters_are_rejected() -> None:
    cases = [
        (2, 65536, 4),
        (11, 65536, 4),
        (3, 64512, 4),
        (3, 1058816, 4),
        (3, 65537, 4),
        (3, 65536, 0),
        (3, 65536, 9),
    ]
    for time_cost, memory_cost, parallelism in cases:
        with pytest.raises(KeyfileFormatError):
            validate_kdf_parameters(time_cost, memory_cost, parallelism)


def test_boolean_and_non_integer_parameters_are_rejected() -> None:
    with pytest.raises(KeyfileFormatError):
        validate_kdf_parameters(True, 65536, 4)  # type: ignore[arg-type]
    with pytest.raises(KeyfileFormatError):
        validate_kdf_parameters(3, 65536.0, 4)  # type: ignore[arg-type]


def test_derive_rejects_bad_inputs_before_loading_argon2() -> None:
    with pytest.raises(TypeError):
        # Deliberately wrong type to exercise the runtime guard.
        derive_k_pw(  # type: ignore[arg-type]
            "not bytes",
            b"\x00" * SALT_SIZE,
            time_cost=3,
            memory_cost=65536,
            parallelism=4,
        )
    with pytest.raises(ValueError):
        derive_k_pw(b"", b"\x00" * SALT_SIZE, time_cost=3, memory_cost=65536, parallelism=4)
    with pytest.raises(KeyfileFormatError):
        derive_k_pw(b"secret", b"\x00" * 15, time_cost=3, memory_cost=65536, parallelism=4)
    with pytest.raises(KeyfileFormatError):
        derive_k_pw(b"secret", b"\x00" * SALT_SIZE, time_cost=2, memory_cost=65536, parallelism=4)


def test_derive_matches_independent_argon2id_vector() -> None:
    require_argon2()
    vector = load_vector("keyfile-001.json")
    expected = bytes.fromhex(vector["expected"]["k_pw_hex"])
    derived = derive_k_pw(
        vector["inputs"]["passphrase"].encode("utf-8"),
        bytes.fromhex(vector["inputs"]["salt_hex"]),
        time_cost=vector["inputs"]["kdf_parameters"]["time_cost"],
        memory_cost=vector["inputs"]["kdf_parameters"]["memory_cost"],
        parallelism=vector["inputs"]["kdf_parameters"]["parallelism"],
    )
    assert len(derived) == DERIVED_KEY_LENGTH == 32
    assert derived == expected


def test_derivation_is_deterministic_and_salt_sensitive() -> None:
    require_argon2()
    salt_a = bytes(range(16))
    salt_b = bytes(range(16, 32))
    first = derive_k_pw(b"synthetic secret", salt_a, time_cost=3, memory_cost=65536, parallelism=4)
    second = derive_k_pw(b"synthetic secret", salt_a, time_cost=3, memory_cost=65536, parallelism=4)
    other = derive_k_pw(b"synthetic secret", salt_b, time_cost=3, memory_cost=65536, parallelism=4)
    assert first == second
    assert first != other
